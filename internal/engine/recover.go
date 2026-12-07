package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/internal/store"

	"github.com/Hanalyx/kensa/api"
)

// Recover compensates only interrupted entries with no terminal row.
// Detected unknown quiescence refuses default replay. A terminal outcome is
// never selected, even when private pending metadata remains.
// Recover returns compensated results and a *RecoveryRefusedError when an
// open entry is refused; see RecoverReport.
//
// // hostID scopes recovery to one host (empty = every open entry). The caller
// supplies the transport — recovery runs in a separate process (kensa
// recover) that reconnects to the host. Recover returns one result per
// recovered transaction.
//
// Concurrency: the recover CLI takes the recover.lock EXCLUSIVE, which fences
// concurrent recover runs AND a live engine on the same store — the live
// remediate/rollback path holds the lock SHARED (via engine.WithRecoverLock,
// wired by the Default* constructors), so an exclusive recover fails fast with
// ErrRecoverLocked rather than racing an in-flight transaction. Recover
// itself never calls Run/RollbackTransaction (it drives each
// handler's Rollback directly), so it does not self-fence against its own
// exclusive lock.
func (e *Engine) Recover(ctx context.Context, transport api.Transport, hostID string) ([]*api.TransactionResult, error) {
	report, err := e.RecoverReport(ctx, transport, hostID)
	if err != nil {
		return nil, err
	}
	if len(report.Refusals) > 0 {
		return report.Results, &RecoveryRefusedError{Refusals: report.Refusals}
	}
	return report.Results, nil
}

// RecoveryRefusedError reports that Recover declined one or more entries.
// Recover returns it alongside the results of the entries it did
// compensate, so a caller that only checks the error still learns that
// the run was incomplete. RecoverReport returns the same information as
// data instead.
type RecoveryRefusedError struct {
	Refusals []RecoveryRefusal
}

func (e *RecoveryRefusedError) Error() string {
	return fmt.Sprintf("refused %d interrupted transaction(s); inspect the reported identity or quiescence findings", len(e.Refusals))
}

// RecoverReport compensates open journal entries like Recover, and returns
// both the compensated results and the refused entries.
//
// Before anything is dispatched for an entry, recovery checks that the
// journal's intent and the loaded pre-states agree one to one: every step
// index appears once on each side, mechanisms match, each mechanism is
// registered, and each pre-state's capturable flag matches its handler.
// An entry that fails any check is refused whole. No handler runs for it,
// no terminal record is written, and its journal entry and pre-states stay
// intact, so a later run can recover it once the cause is fixed. Keeping
// that evidence preserves the opportunity to recover; it does not
// guarantee it, since a missing or ambiguous pre-state cannot be rebuilt.
//
// Refusing the whole entry, rather than restoring the steps that do check
// out, is deliberate. Steps can depend on each other, so restoring some
// and not others can leave a combination the host was never in.
func (e *Engine) RecoverReport(ctx context.Context, transport api.Transport, hostID string) (*RecoveryReport, error) {
	return e.recoverReport(ctx, transport, hostID, uuid.Nil)
}

// RecoverAcknowledged clears detected uncertainty for exactly one host-bound
// transaction after validating its identity. The operator, not Kensa, asserts
// quiescence. This does not waive any identity or restoration check.
func (e *Engine) RecoverAcknowledged(ctx context.Context, transport api.Transport, hostID string, id uuid.UUID) (*RecoveryReport, error) {
	if id == uuid.Nil {
		return nil, fmt.Errorf("acknowledgment requires one transaction")
	}
	return e.recoverReport(ctx, transport, hostID, id)
}

func (e *Engine) recoverReport(ctx context.Context, transport api.Transport, hostID string, selected uuid.UUID) (*RecoveryReport, error) {
	report := &RecoveryReport{}
	js, ok := e.store.(JournalStore)
	if !ok {
		// No journaling capability: nothing to recover.
		return report, nil
	}
	entries, err := js.LoadOpenJournalEntries(ctx)
	if selected != uuid.Nil {
		lookup, ok := e.store.(interface {
			LoadJournalEntry(context.Context, uuid.UUID) (api.JournalEntry, error)
		})
		if !ok {
			return nil, fmt.Errorf("store cannot resolve transaction-ID acknowledgment")
		}
		entry, readErr := lookup.LoadJournalEntry(ctx, selected)
		if readErr != nil {
			return nil, fmt.Errorf("load selected transaction: %w", readErr)
		}
		entries = []api.JournalEntry{entry}
		err = nil
	}
	if err != nil {
		return nil, fmt.Errorf("load open journal entries: %w", err)
	}

	report.Results = make([]*api.TransactionResult, 0, len(entries))
	found := false
	for _, entry := range entries {
		if hostID != "" && entry.HostID != hostID && (selected == uuid.Nil || entry.HostID != "") {
			continue
		}
		if selected != uuid.Nil && entry.TxnID != selected {
			continue
		}
		found = true
		refuse := func(findings []RecoveryFinding) {
			report.Refusals = append(report.Refusals, RecoveryRefusal{
				TransactionID: entry.TxnID, HostID: entry.HostID, RuleID: entry.RuleID, Findings: findings,
			})
		}
		preStates, err := e.store.LoadPreStates(ctx, entry.TxnID)
		if err != nil {
			// The bundle cannot be read, so nothing can be compensated
			// safely. Leave the entry open for a later attempt.
			refuse([]RecoveryFinding{{Code: FindingPreStatesUnloadable, StepIndex: -1, Detail: err.Error()}})
			continue
		}
		if findings := e.validateRecoveryIdentity(entry.Intent, preStates); len(findings) > 0 {
			refuse(findings)
			continue
		}
		var marker *store.Resolution
		if rs, ok := e.store.(resolutionStore); ok {
			marker, err = rs.LoadResolution(ctx, entry.TxnID)
			if err != nil {
				refuse([]RecoveryFinding{{Code: FindingResolutionInvalid, StepIndex: -1, Detail: err.Error()}})
				continue
			}
		}
		terminal := false
		if reader, ok := e.store.(interface {
			Get(context.Context, uuid.UUID, ...api.GetOption) (*api.TransactionRecord, error)
		}); ok {
			_, readErr := reader.Get(ctx, entry.TxnID)
			if readErr == nil {
				terminal = true
			} else if !errors.Is(readErr, sql.ErrNoRows) {
				refuse([]RecoveryFinding{{Code: FindingResolutionInvalid, StepIndex: -1, Detail: readErr.Error()}})
				continue
			}
		}
		if terminal && selected == uuid.Nil {
			continue
		}
		// Validate private pending indices before an explicit clearance, too.
		pending := map[int]bool{}
		if marker != nil && marker.Pending != nil {
			valid := true
			for _, index := range marker.Pending {
				ps := findState(preStates, index)
				if pending[index] || ps == nil || !ps.Capturable {
					valid = false
					break
				}
				pending[index] = true
			}
			if !valid {
				refuse([]RecoveryFinding{{Code: FindingResolutionInvalid, StepIndex: -1, Detail: "pending restoration indices do not match the captured bundle"}})
				continue
			}
		}
		if !terminal && entry.HostID == "" {
			refuse([]RecoveryFinding{{Code: FindingResolutionInvalid, StepIndex: -1, Detail: "interrupted transaction has no stored host identity; an operator-supplied target cannot establish it"}})
			continue
		}
		if !terminal && transport == nil {
			return nil, fmt.Errorf("interrupted transaction needs a transport before restoration")
		}
		if marker != nil && !marker.QuiescenceUnknown && len(marker.DeadmanLegs) > 0 && selected == uuid.Nil && !terminal {
			// The entry's own recorded legs are its only obstacle. Cancel
			// them over this connection; restoration goes on only when every
			// one is confirmed gone.
			if detail := e.cancelRecordedLegs(ctx, transport, entry, marker, report, false); detail != "" {
				refuse([]RecoveryFinding{{Code: FindingQuiescenceUnknown, StepIndex: -1, Detail: detail}})
				continue
			}
			if rs, ok := e.store.(retainedDeadmanStore); ok {
				pc, done := safetyContext(ctx)
				clearErr := rs.ClearDeadman(pc, entry.TxnID)
				done()
				if clearErr != nil {
					refuse([]RecoveryFinding{{Code: FindingQuiescenceUnknown, StepIndex: -1, Detail: "the retained deadman legs were confirmed gone but their record could not be cleared; the gate stays: " + clearErr.Error()}})
					continue
				}
			}
			marker.DeadmanLegs = nil
		}
		if marker != nil && (marker.QuiescenceUnknown || len(marker.DeadmanLegs) > 0) {
			if selected == uuid.Nil {
				detail := "remote completion is unknown; " + store.QuiescenceAcknowledgmentPrecondition + ", then use --txn with --acknowledge-quiescence for this transaction only"
				if len(marker.DeadmanLegs) > 0 {
					detail += "; retained deadman work: " + describeRetained(store.RetainedDeadman{
						TransactionID: entry.TxnID, HostID: entry.HostID, FiresAt: marker.DeadmanFiresAt, Legs: marker.DeadmanLegs,
					})
				}
				refuse([]RecoveryFinding{{Code: FindingQuiescenceUnknown, StepIndex: -1, Detail: detail}})
				continue
			}
			if len(marker.DeadmanLegs) > 0 {
				// The legs are canceled, and confirmed gone, before the
				// acknowledgment drops them from the record.
				if detail := e.cancelRecordedLegs(ctx, transport, entry, marker, report, true); detail != "" {
					refuse([]RecoveryFinding{{Code: FindingQuiescenceUnknown, StepIndex: -1, Detail: detail}})
					continue
				}
			}
			pc, done := ownedPhase(ctx, persistBudget)
			err = e.store.(resolutionStore).AcknowledgeQuiescence(pc, entry.TxnID, hostID)
			done()
			if err != nil {
				return nil, err
			}
			marker.QuiescenceUnknown = false
			report.Acknowledged = append(report.Acknowledged, entry.TxnID)
		} else if selected != uuid.Nil {
			return nil, fmt.Errorf("%s is not marked quiescence unknown", selected)
		}
		if terminal {
			continue
		}
		if gateErr := e.retainedDeadmanRefusal(ctx, hostKeys(transport, entry.HostID), uuid.Nil); gateErr != nil {
			refuse([]RecoveryFinding{{Code: FindingQuiescenceUnknown, StepIndex: -1, Detail: gateErr.Error()}})
			continue
		}
		sort.SliceStable(preStates, func(i, j int) bool { return preStates[i].StepIndex < preStates[j].StepIndex })
		txn := &api.Transaction{ID: entry.TxnID, RuleID: entry.RuleID, HostID: entry.HostID, Transactional: entry.Transactional, Steps: entry.Intent, StartedAt: entry.CreatedAt}
		rc := e.withExecution(ctx, txn)
		x := executionOf(rc)
		x.recovery = true
		if marker != nil {
			x.residual = marker.Residual
		}
		var attempted []api.StepResult
		for _, ps := range preStates {
			if !ps.Capturable {
				continue
			}
			if marker != nil && marker.Pending != nil && !pending[ps.StepIndex] {
				continue
			}
			s := api.StepResult{StepIndex: ps.StepIndex, Mechanism: ps.Mechanism, Capturable: true, Success: true}
			attempted = append(attempted, s)
			x.steps[ps.StepIndex] = &attemptedStep{result: s, classified: e.completionSource(transport) != nil, ack: true}
		}
		rb := e.rollback(rc, transport, attempted, preStates, "recovery")
		status := api.StatusRecovered
		if !rollbackClean(rb) {
			status = api.StatusRollbackFailed
		}
		result := e.finalize(rc, transport, txn, entry.CreatedAt, status, nil, preStates, nil, rb)
		report.Results = append(report.Results, result)
	}
	if selected != uuid.Nil && !found {
		return nil, fmt.Errorf("no unknown unresolved transaction %s for host %q", selected, hostID)
	}
	return report, nil
}
