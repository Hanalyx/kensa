package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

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
	// A manual rollback is refused while its host has another unfinished
	// transaction, naming the command that finishes that one; while the
	// transaction waits on its own idle restoration gate, naming the plain
	// recover that finishes it; and beside running gates or recorded
	// timers. The unfinished transaction itself passes.
	if err := e.manualRollbackRefusal(ctx, hostKeys(transport, record.HostID), record.ID); err != nil {
		return nil, fmt.Errorf("manual rollback refused: %w", err)
	}

	var resolution *store.Resolution
	if rs, ok := e.store.(resolutionStore); ok {
		marker, err := rs.LoadResolution(ctx, record.ID)
		if err != nil {
			return nil, fmt.Errorf("manual rollback refused before any change: load rollback safety: %w%s", err, rollbackFault(err))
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

	// A run's own outcome whose safety record still lists pending steps
	// also restores those steps, from their captured pre-states, with the
	// handler's own Rollback: the restoration its deadman, or recovery,
	// would have run. A step the run reported failed is one of them when
	// its deadman covered it or its completion was lost and then
	// acknowledged. Every pending step must pass recovery's identity check,
	// with the step the run recorded as its intent, and be restorable, or
	// nothing runs. The run's other applied steps are dispatched as in any
	// manual rollback, without that check.
	var pending map[int]bool
	if ownPending(record, resolution) {
		problem, err := e.pendingProblem(ctx, record, resolution)
		if err != nil {
			return nil, fmt.Errorf("manual rollback refused before any change: the pending steps could not be checked: %w; nothing was changed; run it again, and if the read keeps failing, check the store", err)
		}
		if problem != "" {
			return nil, fmt.Errorf("manual rollback refused before any change: %s", problem)
		}
		pending, _ = pendingSet(resolution.Pending, preStates)
		applyResults = withPending(applyResults, preStates, pending)
	}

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
		persist := rs.PersistRollback
		// Every recorded step restored from its pre-state leaves none of
		// the run's effects on the host, so its residual goes too.
		if ws, ok := rs.(interface {
			PersistWholeRollback(context.Context, uuid.UUID, []api.RollbackResult, time.Time) error
		}); ok && pending != nil && restoredWhole(applyResults, rbResults) {
			persist = ws.PersistWholeRollback
		}
		if err := persist(pc, record.ID, rbResults, rolledBackAt); err != nil {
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
		parts = append(parts, "its completion is unknown")
	}
	if len(parts) == 0 {
		return "its safety record is unresolved"
	}
	return strings.Join(parts, "; ")
}

// ownPending reports whether a manual rollback of record also restores its
// safety record's pending steps: a run's own outcome, not a recovery that
// did not finish (recovery resumes that one), whose record is unresolved
// and lists pending steps. Only the host's unfinished transaction has
// such a record, and the admission gate refuses a manual rollback of any
// other transaction beside it.
func ownPending(record *api.TransactionRecord, marker *store.Resolution) bool {
	return marker != nil && !marker.Resolved && len(marker.Pending) > 0 && !ResumableRestoration(record, marker)
}

// pendingProblem says why a manual rollback cannot restore every pending
// step of record, or returns "". The pending steps and their pre-states
// must pass recovery's identity check against the controller's own registry
// (never the agent-mode lookup, which reports any mechanism as present),
// with the step the run recorded as intent and the journal's intent step
// only where it recorded none; where the journal entry has a step for a
// recorded pending step, the two must agree on mechanism and capturability,
// as recovery checks its journal; each recorded step must have been
// captured; and each mechanism must have a registered handler that can
// restore it. The run's other applied steps are not checked here.
//
// err reports a read that failed before the check could finish, or a
// missing safety record: nothing is decided, and the caller should refuse
// as retryable. A stored value that cannot be decoded is permanent, so it is
// a problem, with the by-hand route.
func (e *Engine) pendingProblem(ctx context.Context, record *api.TransactionRecord, marker *store.Resolution) (problem string, err error) {
	if record == nil || marker == nil {
		return "", errors.New("the transaction's record or safety record was not found")
	}
	cannot := fmt.Sprintf("pending step indices %v cannot all be restored by Kensa", marker.Pending)
	tail := "; restore them by hand from the transaction's captured pre-states, which kensa history --txn shows" + timerClause + "; no command in this release clears the record, so this store keeps refusing new work on the host"
	if _, valid := pendingSet(marker.Pending, record.PreStates); !valid {
		return cannot + ": they do not match the captured pre-states" + tail, nil
	}
	intent, pre, disagreement, err := e.pendingBundle(ctx, record, marker.Pending)
	if errors.Is(err, store.ErrUndecodable) {
		return fmt.Sprintf("%s: the journal entry their check needs cannot be decoded: %v%s", cannot, err, tail), nil
	}
	if err != nil {
		return "", err
	}
	var why []string
	if disagreement != "" {
		why = append(why, disagreement)
	}
	if findings := e.validateIdentity(intent, pre, pendingIntentSource); len(findings) > 0 {
		parts := make([]string, 0, len(findings))
		for _, f := range findings {
			parts = append(parts, fmt.Sprintf("%s at step %d (%q): %s", f.Code, f.StepIndex, f.Mechanism, f.Detail))
		}
		why = append(why, "recovery's identity check refuses them: "+strings.Join(parts, "; "))
	}
	if len(why) > 0 {
		return fmt.Sprintf("%s: %s%s", cannot, strings.Join(why, "; and "), tail), nil
	}
	for _, index := range marker.Pending {
		for _, step := range record.Steps {
			if step.StepIndex == index && !step.Capturable {
				return fmt.Sprintf("%s: step %d was not captured%s", cannot, index, tail), nil
			}
		}
		mechanism := findState(pre, index).Mechanism
		h, ok := e.registry.Get(mechanism)
		if !ok {
			return fmt.Sprintf("%s: step %d's mechanism %q has no handler%s", cannot, index, mechanism, tail), nil
		}
		if _, ok := h.(api.RollbackHandler); !ok {
			return fmt.Sprintf("%s: step %d's mechanism %q cannot restore%s", cannot, index, mechanism, tail), nil
		}
	}
	return "", nil
}

// rollbackFault is the route after a manual rollback refused because a
// record of the transaction could not be read: the transaction may be
// finished, so the permanent route does not say it holds its host.
func rollbackFault(err error) string {
	if errors.Is(err, store.ErrUndecodable) {
		return UndecodableRoute
	}
	return "; run it again; if the read keeps failing, check the store"
}

// pendingIntentSource names, in identity findings, where a manual
// rollback's intent comes from.
const pendingIntentSource = "the intent checked (the steps the run recorded, and the journal's intent where it recorded none)"

// pendingBundle is what the pending steps are checked with: as intent, the
// steps the run recorded at those indices (what the rollback dispatches)
// and, only at an index the run recorded no step for, the journal entry's
// intent step; and every pre-state the record holds at those indices,
// duplicates included. disagreement says where the journal entry's intent
// differs from a recorded pending step's mechanism, or lists one index more
// than once, or a recorded step's capturable flag differs from its
// handler's. A failed read is returned; one that
// cannot be decoded wraps store.ErrUndecodable.
func (e *Engine) pendingBundle(ctx context.Context, record *api.TransactionRecord, pending []int) (intent []api.Step, pre []api.PreState, disagreement string, err error) {
	want := map[int]bool{}
	for _, index := range pending {
		want[index] = true
	}
	recorded := map[int]api.StepResult{}
	for _, step := range record.Steps {
		if want[step.StepIndex] {
			intent = append(intent, api.Step{Index: step.StepIndex, Mechanism: step.Mechanism})
			recorded[step.StepIndex] = step
		}
	}
	if js, ok := e.store.(interface {
		LoadJournalEntry(context.Context, uuid.UUID) (api.JournalEntry, error)
	}); ok {
		entry, err := js.LoadJournalEntry(ctx, record.ID)
		if err != nil {
			return nil, nil, "", fmt.Errorf("read the journal entry of %s: %w", record.ID, err)
		}
		journal := map[int][]api.Step{}
		for _, step := range entry.Intent {
			if want[step.Index] {
				journal[step.Index] = append(journal[step.Index], step)
			}
		}
		var problems []string
		for _, index := range pending {
			steps := journal[index]
			if len(steps) > 1 {
				problems = append(problems, fmt.Sprintf("the journal's intent names step %d %d times", index, len(steps)))
				continue
			}
			rec, isRecorded := recorded[index]
			switch {
			case !isRecorded && len(steps) == 1:
				intent = append(intent, api.Step{Index: index, Mechanism: steps[0].Mechanism})
			case !isRecorded:
			case len(steps) == 0:
				problems = append(problems, fmt.Sprintf("the journal's intent has no step %d, which the run recorded as %q", index, rec.Mechanism))
			case steps[0].Mechanism != rec.Mechanism:
				problems = append(problems, fmt.Sprintf("the journal's intent names step %d as %q, and the run recorded it as %q", index, steps[0].Mechanism, rec.Mechanism))
			}
		}
		if len(problems) > 0 {
			disagreement = "the journal's intent does not agree with the steps the run recorded: " + strings.Join(problems, "; ")
		}
	}
	// The journal's step names the recorded step's mechanism, so its
	// capturability is that mechanism's handler's; the recorded flag must
	// agree with it. The identity check compares the same handler with the
	// pre-state.
	for _, index := range pending {
		rec, isRecorded := recorded[index]
		if !isRecorded {
			continue
		}
		if h, ok := e.registry.Get(rec.Mechanism); ok && h.Capturable() != rec.Capturable {
			if disagreement != "" {
				disagreement += "; "
			}
			disagreement += fmt.Sprintf("the run recorded step %d as capturable=%v, and its mechanism %q is capturable=%v", index, rec.Capturable, rec.Mechanism, h.Capturable())
		}
	}
	for _, ps := range record.PreStates {
		if want[ps.StepIndex] {
			pre = append(pre, ps)
		}
	}
	return intent, pre, disagreement, nil
}

// withPending returns steps with every pending step marked for
// restoration: a recorded step keeps its outcome but is restored, and a
// pending step the run never recorded is added from its pre-state. The
// result is in step order, so the rollback restores newest first.
func withPending(steps []api.StepResult, preStates []api.PreState, pending map[int]bool) []api.StepResult {
	out := make([]api.StepResult, 0, len(steps)+len(pending))
	seen := map[int]bool{}
	for _, step := range steps {
		if pending[step.StepIndex] {
			step.Success = true
		}
		seen[step.StepIndex] = true
		out = append(out, step)
	}
	for index := range pending {
		if !seen[index] {
			ps := findState(preStates, index)
			out = append(out, api.StepResult{StepIndex: index, Mechanism: ps.Mechanism, Capturable: true, Success: true})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].StepIndex < out[j].StepIndex })
	return out
}

// restoredWhole reports whether a rollback restored every step it was
// given, each completely: then none of the run's effects is left.
func restoredWhole(steps []api.StepResult, results []api.RollbackResult) bool {
	done := map[int]bool{}
	for _, r := range results {
		if !r.Success || r.PartialRestore {
			return false
		}
		done[r.StepIndex] = true
	}
	for _, step := range steps {
		if !step.Capturable || !done[step.StepIndex] {
			return false
		}
	}
	return true
}
