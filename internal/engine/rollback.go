package engine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

// rollback preserves base compensation for earlier successful steps. Only
// a qualified failed step with classified acknowledgment gains compensation.
func (e *Engine) rollback(ctx context.Context, transport api.Transport, applyResults []api.StepResult, preStates []api.PreState, sourceName string) []api.RollbackResult {
	x := executionOf(ctx)
	source := e.completionSource(transport)
	results := make([]api.RollbackResult, 0, len(applyResults))
	for i := len(applyResults) - 1; i >= 0; i-- {
		ar := applyResults[i]
		if !ar.Capturable {
			continue
		}
		var state *attemptedStep
		if x != nil {
			x.mu.Lock()
			state = x.steps[ar.StepIndex]
			eligible := compensable(ar, state)
			x.mu.Unlock()
			if !eligible {
				continue
			}
		} else if !ar.Success {
			continue
		}
		h := e.mustLookupHandler(ar.Mechanism)
		rh, ok := h.(api.RollbackHandler)
		if !ok {
			results = append(results, api.RollbackResult{StepIndex: ar.StepIndex, Mechanism: ar.Mechanism, Success: false, Detail: "handler does not implement RollbackHandler despite Capturable() returning true", Source: sourceName})
			continue
		}
		var pre *api.PreState
		for j := range preStates {
			if preStates[j].StepIndex == ar.StepIndex {
				p := preStates[j]
				pre = &p
				break
			}
		}
		if pre == nil {
			results = append(results, api.RollbackResult{StepIndex: ar.StepIndex, Mechanism: ar.Mechanism, Success: false, Detail: "no captured pre-state for this step", Source: sourceName})
			continue
		}
		var detect func(error)
		if x != nil {
			detect = func(err error) { x.detect(ar.StepIndex, err) }
		}
		if x != nil {
			x.mu.Lock()
			left := 0
			for j := i; j >= 0; j-- {
				if s := applyResults[j]; s.Capturable && compensable(s, x.steps[s.StepIndex]) {
					left++
				}
			}
			x.rollbackLeft = left
			x.mu.Unlock()
		}
		owned, done := compensationContext(ctx)
		rr, ack, unknown, err := invoke(owned, source, detect, func(call context.Context) (*api.RollbackResult, error) { return rh.Rollback(call, transport, pre) })
		done()
		if err != nil || unknown || (!ar.Success && !ack) {
			detail := "restoration completion was not acknowledged"
			if err != nil {
				detail = err.Error()
			}
			rr = &api.RollbackResult{Success: false, Detail: detail}
		}
		if rr == nil {
			rr = &api.RollbackResult{Success: true}
		}
		rr.StepIndex = ar.StepIndex
		rr.Mechanism = ar.Mechanism
		if rr.Source == "" {
			rr.Source = sourceName
		}
		results = append(results, *rr)
		if state != nil {
			x.mu.Lock()
			state.restored = rr.Success && !rr.PartialRestore && !unknown
			x.mu.Unlock()
		}
	}
	return results
}

// RollbackTransaction implements manual rollback from a persisted
// [api.TransactionRecord]. It satisfies the RollbackTransaction method
// added to the [api.Engine] interface.
//
// The record must have its Steps field populated with the original
// apply results and its PreStates field populated with the captured
// pre-state bundle. Both are available from [api.LogQuery.Get] with
// the default options.
func (e *Engine) RollbackTransaction(ctx context.Context, transport api.Transport, record *api.TransactionRecord) (*api.RollbackResult, error) {
	// Cross-process fence: a rollback mutates the host too, so hold the store's
	// recover lock SHARED so a concurrent `kensa recover` can't fight it (#14).
	// No-op on a bare engine; api.ErrRecoverActive if a recover holds exclusive.
	recRelease, rerr := e.acquireRecoverShared()
	if rerr != nil {
		return nil, rerr
	}
	defer recRelease()
	// A manual rollback passes only the idle restoration gates of
	// transactions prepared before this one, by the start order its
	// journal entry or transactions row records: recovery's newest-first
	// refusal names kensa rollback --txn for a newer run's own failed
	// outcome, and the older entry waiting on it holds such a gate. A newer
	// transaction's idle gate refuses it with a plain kensa recover and
	// then this rollback again; its own, with the plain recover that
	// finishes it; one whose order is not recorded, saying the order is
	// unknown. Running gates and recorded timers refuse it.
	if err := e.manualRollbackRefusal(ctx, hostKeys(transport, record.HostID), record.ID); err != nil {
		return nil, fmt.Errorf("manual rollback refused: %w", err)
	}

	var resolution *store.Resolution
	if rs, ok := e.store.(resolutionStore); ok {
		marker, err := rs.LoadResolution(ctx, record.ID)
		if err != nil {
			return nil, fmt.Errorf("load rollback safety: %w", err)
		}
		resolution = marker
		if marker != nil && marker.QuiescenceUnknown {
			command := fmt.Sprintf("kensa recover --txn %s --acknowledge-quiescence", record.ID)
			if record.HostID != "" {
				command = fmt.Sprintf("kensa recover --host %s --txn %s --acknowledge-quiescence", record.HostID, record.ID)
			}
			return nil, fmt.Errorf("manual rollback refused: remote quiescence unknown; %s, then use %s", store.QuiescenceAcknowledgmentPrecondition, command)
		}
	}

	// Build a slice of StepResult from the record's step outcomes.
	applyResults := make([]api.StepResult, len(record.Steps))
	copy(applyResults, record.Steps)

	preStates := record.PreStates

	rbResults := e.rollback(ctx, transport, applyResults, preStates, "manual")

	// Aggregate: return the first failure if any steps failed, otherwise
	// return a synthetic success result for the transaction. A partial
	// rollback is NOT persisted as rolled-back — the host is in a mixed
	// state and the transaction stays committed for the operator to inspect.
	for i := range rbResults {
		if !rbResults[i].Success || rbResults[i].PartialRestore {
			return &rbResults[i], nil
		}
	}

	rolledBackAt := time.Now().UTC()
	if len(rbResults) == 0 {
		if incomplete := incompleteManualRollback(resolution, rolledBackAt, nil); incomplete != nil {
			return incomplete, nil
		}
	}

	// Record the rollback outcome durably so the transaction log reflects
	// reality: the row is marked rolled-back, per-step events are written,
	// and the owning session stops showing as rollback-able. Without this
	// the host is reverted but the store still reports the transaction
	// committed (the pre-fix bug). Only stores that implement the optional
	// capability persist; the host reversal above already succeeded either
	// way.
	//
	// Recording is best-effort: the host is already reverted, and that is
	// the source of truth. A failure to write the audit record must NOT
	// report the rollback as failed — a downstream orchestrator would
	// otherwise mark a genuinely-reverted host as un-rolled-back and act on
	// a false negative. The gap is surfaced as a WARNING in the result
	// detail (which callers carry into their own evidence), not propagated
	// as an error.
	// A rollback that reverted nothing (no capturable steps — e.g. a
	// non-transactional transaction reached via the legacy `--txn` path,
	// which unlike --start applies no status/capturable filter) must NOT be
	// recorded as rolled-back: writing a rolled_back status with zero events
	// for a no-op would misrepresent the host. Leaving the transaction as-is
	// is the honest state.
	if len(rbResults) == 0 {
		return &api.RollbackResult{
			StepIndex:  -1,
			Success:    true,
			Detail:     "no capturable steps to roll back; host unchanged, transaction status left as-is",
			Source:     "manual",
			ExecutedAt: rolledBackAt,
		}, nil
	}

	detail := "all rollback steps succeeded"
	var persistErr error
	if rs, ok := e.store.(RollbackStore); ok {
		pc, done := ownedPhase(ctx, persistBudget)
		defer done()
		if err := rs.PersistRollback(pc, record.ID, rbResults, rolledBackAt); err != nil {
			persistErr = err
			detail = fmt.Sprintf("all rollback steps succeeded; WARNING: host reverted but recording the rollback outcome to the transaction log failed: %v", err)
		}
	}
	if persistErr == nil {
		if rs, ok := e.store.(resolutionStore); ok {
			marker, err := rs.LoadResolution(ctx, record.ID)
			if err != nil {
				persistErr = fmt.Errorf("reload rollback safety: %w", err)
			} else {
				resolution = marker
			}
		}
	}
	if incomplete := incompleteManualRollback(resolution, rolledBackAt, persistErr); incomplete != nil {
		return incomplete, nil
	}

	return &api.RollbackResult{
		StepIndex:  -1, // transaction-level result, not step-level
		Mechanism:  "",
		Success:    true,
		Detail:     detail,
		Source:     "manual",
		ExecutedAt: rolledBackAt,
	}, nil
}

// compensable reports whether a step is restored by compensation: not of
// unknown completion, and either successful or a qualified failed step with
// a classified acknowledgment. The caller holds x.mu, since a late handler
// return marks a step unknown under it.
func compensable(ar api.StepResult, state *attemptedStep) bool {
	if state != nil && state.unknown {
		return false
	}
	return ar.Success || (state != nil && state.qualified && state.classified && state.ack)
}

func incompleteManualRollback(marker *store.Resolution, at time.Time, recordingErr error) *api.RollbackResult {
	if marker == nil || (len(marker.Pending) == 0 && !marker.Unrestorable) {
		return nil
	}
	detail := "manual rollback incomplete; " + unresolvedReason(marker) + "; original transaction status retained"
	if recordingErr != nil {
		detail += fmt.Sprintf("; recording warning: %v", recordingErr)
	}
	return &api.RollbackResult{
		StepIndex:  -1,
		Success:    false,
		Detail:     detail,
		Source:     "manual",
		ExecutedAt: at,
	}
}

// CompletionUnknownReason is the part of an incomplete manual rollback's
// detail that says a restoration's completion was lost: whether it ran is
// not known.
const CompletionUnknownReason = "its completion is unknown"

// unresolvedReason names what keeps a restoration's record unresolved:
// pending steps, a residual status no restoration can undo, recorded legs,
// or an unknown completion. It never prints an empty pending list.
func unresolvedReason(marker *store.Resolution) string {
	var parts []string
	if len(marker.Pending) > 0 {
		parts = append(parts, fmt.Sprintf("pending step indices %v remain unrestored", marker.Pending))
	}
	if marker.Unrestorable {
		parts = append(parts, fmt.Sprintf("residual status %s is unrestorable", marker.Residual))
	}
	if len(marker.DeadmanLegs) > 0 {
		parts = append(parts, fmt.Sprintf("%d recorded deadman or restoration-gate legs remain", len(marker.DeadmanLegs)))
	}
	if marker.QuiescenceUnknown {
		parts = append(parts, CompletionUnknownReason)
	}
	if len(parts) == 0 {
		return "its safety record is unresolved"
	}
	return strings.Join(parts, "; ")
}
