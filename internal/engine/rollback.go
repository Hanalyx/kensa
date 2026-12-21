package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/restoration"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/internal/targetid"
)

// rollback preserves base compensation for earlier successful steps. Only
// a qualified failed step with classified acknowledgment gains compensation.
func (e *Engine) rollback(ctx context.Context, transport api.Transport, applyResults []api.StepResult, preStates []api.PreState, sourceName string) []api.RollbackResult {
	results, _, _, _ := e.rollbackSteps(ctx, transport, applyResults, preStates, sourceName)
	return results
}

// rollbackSteps is rollback, and also reports, by step index, the steps
// whose handler said only running state is left (see package
// restoration), and the steps whose handler said only the audit outputs
// were kept; a step it does not name may have left state on disk
// unrestored. It also reports what became of each step's inverse, in the
// order of the results.
func (e *Engine) rollbackSteps(ctx context.Context, transport api.Transport, applyResults []api.StepResult, preStates []api.PreState, sourceName string) ([]api.RollbackResult, map[int]bool, map[int]bool, []rollbackoutcome.Class) {
	runningOnly := map[int]bool{}
	keptOnly := map[int]bool{}
	var classes []rollbackoutcome.Class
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
			classes = append(classes, rollbackoutcome.NotSent)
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
			classes = append(classes, rollbackoutcome.NotSent)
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
		owned, onlyRunning := restoration.Begin(owned)
		// Only a rollback or compensation call's refusal before sending
		// is not sent; an Apply call's stays unknown.
		owned = completion.ForRestoration(owned)
		var obs observedCall
		rr, ack, unknown, err := invoke(owned, source, detect, func(call context.Context) (*api.RollbackResult, error) {
			obs.set(call)
			return rh.Rollback(call, transport, pre)
		})
		runningOnly[ar.StepIndex] = onlyRunning()
		keptOnly[ar.StepIndex] = restoration.KeptOutputsOnly(owned)
		done()
		var class rollbackoutcome.Class
		rr, class = classifyStep(rr, err, unknown, !ar.Success && !ack, source != nil, &obs)
		// A partial whose handler said only running state is left, of a
		// mechanism that can say so, restored its files.
		if class == rollbackoutcome.Partial && runningOnly[ar.StepIndex] && runtimeResidueMechanisms[ar.Mechanism] {
			class = rollbackoutcome.RuntimePending
		}
		classes = append(classes, class)
		rr.StepIndex = ar.StepIndex
		rr.Mechanism = ar.Mechanism
		rr.Detail = e.fillRollbackAgain(ctx, rr.Detail)
		if rr.Source == "" {
			rr.Source = sourceName
		}
		results = append(results, *rr)
		if state != nil {
			x.mu.Lock()
			state.restored = rr.Success && !rr.PartialRestore && !unknown
			state.rollbackDetail = rr.Detail
			x.mu.Unlock()
		}
	}
	return results, runningOnly, keptOnly, classes
}

// observedCall keeps the ctx a rollback handler was called with, which
// carries the transport's observation of its calls.
type observedCall struct {
	mu  sync.Mutex
	ctx context.Context
}

func (o *observedCall) set(ctx context.Context) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.ctx = ctx
}

// calls reports how many of the handler's calls started and how many the
// transport refused before sending; observed is false when the transport
// does not observe its calls, or the handler was never called.
func (o *observedCall) calls() (started, refused int, observed bool) {
	o.mu.Lock()
	ctx := o.ctx
	o.mu.Unlock()
	if ctx == nil {
		return 0, 0, false
	}
	return completion.Calls(ctx)
}

// classifyStep decides what became of one step's inverse, and the result
// to report for it. unacknowledged is a failed Apply's compensation that
// the transport did not acknowledge; classified is a transport that
// observes its calls. A call counts as not sent only when no byte of it
// left the controller.
func classifyStep(rr *api.RollbackResult, err error, unknown, unacknowledged, classified bool, obs *observedCall) (*api.RollbackResult, rollbackoutcome.Class) {
	started, refused, observed := obs.calls()
	noneSent := classified && observed && started == 0
	switch {
	case unknown:
		detail := "restoration completion was not acknowledged"
		if err != nil {
			detail = err.Error()
		}
		return &api.RollbackResult{Success: false, Detail: detail}, rollbackoutcome.Unknown
	case err != nil:
		res := &api.RollbackResult{Success: false, Detail: err.Error()}
		switch {
		case noneSent:
			return res, rollbackoutcome.NotSent
		case !classified:
			// An embedder transport's error means the call did not run or
			// its answer was lost; which one cannot be told.
			return res, rollbackoutcome.Unknown
		}
		return res, rollbackoutcome.Failed
	case unacknowledged:
		res := &api.RollbackResult{Success: false, Detail: "restoration completion was not acknowledged"}
		if noneSent {
			return res, rollbackoutcome.NotSent
		}
		return res, rollbackoutcome.Unknown
	case rr == nil:
		return &api.RollbackResult{Success: false, Detail: "the rollback handler returned no result and no error"}, rollbackoutcome.Failed
	case refused > 0:
		// What the handler says it restored, wholly or in part, may never
		// have reached the host: the result is neither a success nor a
		// partial, so no runtime residue is recorded.
		// A restoration the handler reported is named as its report, not
		// confirmed.
		out := *rr
		out.Success, out.PartialRestore = false, false
		const refusedNote = "a command of this rollback was refused before it was sent"
		switch {
		case (rr.Success || rr.PartialRestore) && rr.Detail != "":
			out.Detail = "the handler reported: " + rr.Detail + "; " + refusedNote + ", so that report is not confirmed"
		case rr.Success || rr.PartialRestore:
			out.Detail = refusedNote + ", so the handler's report of a restoration is not confirmed"
		case rr.Detail != "":
			out.Detail = rr.Detail + "; " + refusedNote
		default:
			out.Detail = refusedNote
		}
		if started == 0 {
			return &out, rollbackoutcome.NotSent
		}
		return &out, rollbackoutcome.Failed
	case rr.PartialRestore:
		return rr, rollbackoutcome.Partial
	case rr.Success:
		return rr, rollbackoutcome.Restored
	case noneSent:
		return rr, rollbackoutcome.NotSent
	}
	return rr, rollbackoutcome.Failed
}

// RollbackTransaction implements manual rollback from a persisted
// [api.TransactionRecord]. It satisfies the RollbackTransaction method
// added to the [api.Engine] interface.
//
// The record must have its Steps field populated with the original
// apply results and its PreStates field populated with the captured
// pre-state bundle. Both are available from [api.LogQuery.Get] with
// the default options.
//
// It waits for the locks of every host name and host id its hold checks
// use (the record's, the transport's and a library caller's; see
// rollbackKeys), as Run takes them, so a manual rollback never interleaves
// with a same-process Run that shares one of them (ExecutePlan takes no
// host lock).
// The wait ends with ctx's error, before any host work, when ctx ends.
// It does not check target identity; see [Engine.RollbackTransactionChecked].
func (e *Engine) RollbackTransaction(ctx context.Context, transport api.Transport, record *api.TransactionRecord) (*api.RollbackResult, error) {
	release, err := e.locks.acquireContext(ctx, lockKeys(rollbackKeys(ctx, transport, record)))
	if err != nil {
		return nil, err
	}
	defer release()
	return e.rollbackTransaction(ctx, transport, record, nil)
}

// RollbackTransactionChecked implements [api.TargetCheckedRollbacker]. Under
// the host lock and the recover fence, and before any other refusal check,
// store write or host work, it reads the target's identity read-only and
// compares it with record.TargetIdentity. A refusal is a
// [*api.TargetIdentityError] and leaves the store and the host unchanged.
// opts.AcceptTarget overrides identity only, never the refusals of a
// manual rollback that follow. The identity it observes is the one another
// transaction's gate clearance may admit (manualRollbackRefusal).
func (e *Engine) RollbackTransactionChecked(ctx context.Context, transport api.Transport, record *api.TransactionRecord, opts api.RollbackTargetOptions) (*api.RollbackResult, error) {
	if record == nil {
		return nil, fmt.Errorf("manual rollback: nil record")
	}
	release, err := e.locks.acquireContext(ctx, lockKeys(rollbackKeys(ctx, transport, record)))
	if err != nil {
		return nil, err
	}
	defer release()
	check := func() (*api.TargetIdentity, error) {
		return targetid.CheckObserved(ctx, transport, record.ID, record.TargetIdentity, opts.AcceptTarget)
	}
	return e.rollbackTransaction(ctx, transport, record, check)
}

// rollbackTransaction is the manual rollback body. The caller holds the host
// lock. check, when non-nil, runs after the recover fence is taken and
// before every other refusal, any store write and any host mutation, and
// returns the identity it observed; without it no gate clearance applies.
func (e *Engine) rollbackTransaction(ctx context.Context, transport api.Transport, record *api.TransactionRecord, check func() (*api.TargetIdentity, error)) (res *api.RollbackResult, err error) {
	// Cross-process fence: a rollback mutates the host too, so hold the store's
	// recover lock SHARED so a concurrent `kensa recover` can't fight it (#14).
	// No-op on a bare engine; api.ErrRecoverActive if a recover holds exclusive.
	recRelease, rerr := e.acquireRecoverShared()
	if rerr != nil {
		return nil, rerr
	}
	defer recRelease()
	var observed *api.TargetIdentity
	if check != nil {
		var err error
		if observed, err = check(); err != nil {
			return nil, err
		}
	}
	if e.agentRequired && e.agentClient == nil {
		return nil, fmt.Errorf("manual rollback of %s refused: %s", record.ID, agentNotStartedDetail)
	}
	resolution, pending, applyResults, accepted, leftInPlace, err := e.rollbackStoreChecks(ctx, transport, record, observed)
	if err != nil {
		return nil, err
	}
	if len(leftInPlace) > 0 {
		return e.notRestoredOutcome(ctx, record.ID, nil, leftInPlace, time.Now().UTC(), true), nil
	}
	preStates := record.PreStates

	if len(accepted) > 0 {
		note := UnrestorableAcceptedNote(accepted)
		ctx = store.WithUnrestorableAcceptedNote(ctx, note)
		defer func() { res = unrestorableAcceptedOutcome(res, note) }()
	}

	rbResults, runningOnly, keptOnly, classes := e.rollbackSteps(withRollbackTarget(ctx, record.ID.String(), record.HostID), transport, applyResults, preStates, "manual")
	e.verifyPartialFiles(ctx, transport, preStates, rbResults, classes, keptOnly)
	e.verifyManualRestoration(ctx, transport, record, rbResults, classes, resolution != nil && !resolution.Resolved)
	unrestored := notRestorable(record)
	// The caller's report, if any, learns what became of every step,
	// whichever result is returned.
	defer func() {
		steps := make([]rollbackoutcome.Step, len(rbResults))
		for i, r := range rbResults {
			steps[i] = rollbackoutcome.Step{Index: r.StepIndex, Mechanism: r.Mechanism, Class: classes[i], Detail: r.Detail}
		}
		rollbackoutcome.Record(ctx, steps...)
	}()

	// Aggregate. A step that is not restored and not partial outranks any
	// partial one; among them the worst class is returned (unknown, then
	// failed, then not sent), the first of it in the order the steps ran.
	// A partial is runtime residue only when all three hold: its
	// handler marked that only running state is left (runningOnly), its
	// mechanism is in runtimeResidueMechanisms, the safety record is
	// clear, and the transaction has no step that no rollback restores. When every partial is runtime residue, the outcome is persisted
	// as final (runtimeResidueOutcome). An audit_rule_set partial whose
	// handler marked only that it kept the augenrules outputs, with every
	// other partial runtime residue, the record clear and no step that no
	// rollback restores, is recorded so the operator can accept it, and with that acceptance it is persisted as
	// final (keptOutputsOutcome). A failure, or any other partial, is
	// returned as it is and not persisted: the host may hold a mix of
	// states, and the transaction stays as it was for the operator to
	// inspect and retry.
	worst := -1
	for i := range rbResults {
		if rbResults[i].Success || rbResults[i].PartialRestore {
			continue
		}
		if worst < 0 || rollbackoutcome.Worst(classes[worst], classes[i]) != classes[worst] {
			worst = i
		}
	}
	if worst >= 0 {
		return &rbResults[worst], nil
	}
	// A partial is runtime residue only when its handler said the step's
	// state on disk is restored and only running state is left, its
	// mechanism is one that can say so, and the rollback is otherwise
	// complete: the transaction's safety record has nothing pending,
	// unrestorable or unresolved. Otherwise it is returned as it is, and
	// the transaction keeps holding older rollbacks back.
	var residue, kept []api.RollbackResult
	for i := range rbResults {
		if !rbResults[i].PartialRestore {
			continue
		}
		if !runtimeResidueMechanisms[rbResults[i].Mechanism] || !resolutionClear(resolution) || len(unrestored) > 0 {
			return &rbResults[i], nil
		}
		switch idx := rbResults[i].StepIndex; {
		case runningOnly[idx]:
			residue = append(residue, rbResults[i])
		case keptOnly[idx] && keptOutputsMechanisms[rbResults[i].Mechanism]:
			kept = append(kept, rbResults[i])
		default:
			return &rbResults[i], nil
		}
	}
	if len(kept) > 0 {
		return e.keptOutputsOutcome(ctx, record, rbResults, kept), nil
	}
	if len(residue) > 0 {
		return e.runtimeResidueOutcome(ctx, record.ID, rbResults, residue), nil
	}

	rolledBackAt := time.Now().UTC()
	if len(rbResults) == 0 {
		if incomplete := incompleteManualRollback(resolution, rolledBackAt, nil); incomplete != nil {
			return incomplete, nil
		}
	}
	// A step no rollback restores is left in place: the rollback is
	// partial, never a success, and the transaction keeps its status. A
	// safety record that is not clear goes on below, to be named as
	// incomplete.
	if len(unrestored) > 0 && incompleteManualRollback(resolution, rolledBackAt, nil) == nil {
		return e.notRestoredOutcome(ctx, record.ID, rbResults, unrestored, rolledBackAt, false), nil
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
	// The safety read shares the write's cancellation budget. A store can
	// expose resolution records even when it has no rollback writer.
	pc, done := ownedPhase(ctx, persistBudget)
	defer done()
	if rs, ok := e.store.(RollbackStore); ok {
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
			marker, err := rs.LoadResolution(pc, record.ID)
			if err != nil {
				rollbackoutcome.RecordResolutionError(ctx, err)
				return &api.RollbackResult{
					StepIndex: -1, Success: false, Source: "manual", ExecutedAt: rolledBackAt,
					Detail: fmt.Sprintf("manual rollback outcome cannot be confirmed; reload rollback safety: %v", err),
				}, nil
			}
			resolution = marker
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

// verifyManualRestoration holds each step a manual rollback reported
// restored to a read-back of its state, where the read-back can be made: the
// step's capture parameters are in the transaction's journal entry, which is
// kept while the transaction is unresolved (journalKept). A step whose state
// read back differs from its captured pre-state, or could not be read back,
// did not restore: its result is made a failure, so the rollback is not
// recorded as done and the transaction keeps its status. While the entry is
// kept, a journal that cannot be read makes every step it would have read
// back unobserved, so they fail too, as does a step the read-back returned
// nothing for. A step whose entry holds no parameters (the entry of a
// resolved transaction is removed with its parameters) is not read back;
// its result keeps the handler's report. While the journal is kept, a
// restored step its entry does not hold exactly once with parameters fails
// as unobserved.
func (e *Engine) verifyManualRestoration(ctx context.Context, transport api.Transport, record *api.TransactionRecord, results []api.RollbackResult, classes []rollbackoutcome.Class, journalKept bool) {
	restored := map[int]bool{}
	for _, r := range results {
		if r.Success && !r.PartialRestore {
			restored[r.StepIndex] = true
		}
	}
	if len(restored) == 0 {
		return
	}
	unobserved := func(read func(int) bool) {
		for i := range results {
			r := &results[i]
			if r.Success && !r.PartialRestore && read(r.StepIndex) {
				r.Success = false
				r.Detail += notRestoredDetail(notRestoredCause(false))
				classes[i] = rollbackoutcome.Failed
			}
		}
	}
	all := func(int) bool { return true }
	js, ok := e.store.(interface {
		LoadJournalEntry(context.Context, uuid.UUID) (api.JournalEntry, error)
	})
	if !ok {
		if journalKept {
			unobserved(all)
		}
		return
	}
	pc, done := ownedPhase(ctx, persistBudget)
	entry, err := js.LoadJournalEntry(pc, record.ID)
	done()
	if err != nil {
		unobserved(all)
		return
	}
	txn := &api.Transaction{ID: record.ID, RuleID: record.RuleID, HostID: record.HostID}
	seen := map[int]int{}
	withParams := map[int]bool{}
	for _, step := range entry.Intent {
		seen[step.Index]++
		if len(step.Params) > 0 {
			withParams[step.Index] = true
		}
		if restored[step.Index] && len(step.Params) > 0 {
			txn.Steps = append(txn.Steps, step)
		}
	}
	readable := map[int]bool{}
	for _, step := range txn.Steps {
		readable[step.Index] = seen[step.Index] == 1
	}
	if journalKept {
		// The kept journal is the record of what to read back: a restored
		// step it does not hold exactly once with its parameters cannot be
		// read back, so it is not taken as restored.
		unobserved(func(index int) bool { return seen[index] != 1 || !withParams[index] })
	}
	if len(txn.Steps) == 0 {
		return
	}
	post := e.recapture(ctx, transport, txn)
	for i := range results {
		r := &results[i]
		if !r.Success || r.PartialRestore || !readable[r.StepIndex] || (!journalKept && findState(post, r.StepIndex) == nil) {
			continue
		}
		matched, observed := postMatchesPre(record.PreStates, post, r.StepIndex, r.Detail)
		if matched && observed {
			continue
		}
		r.Success = false
		r.Detail += notRestoredDetail(notRestoredCause(observed))
		classes[i] = rollbackoutcome.Failed
	}
}

// rollbackStoreChecks makes a manual rollback's refusals of record that
// the store decides, after its target check, with observed the identity
// that check established: another transaction's unfinished work or gates
// on the host, a safety record that cannot be read, unknown quiescence, a
// transaction already restored or with a runtime-residue outcome, pending
// steps that cannot be checked or restored, every restorable step already
// restored, and a newer transaction on the host that may still hold a
// change, or a newer change no rollback restores that the rollback may
// write over and that is not accepted. It returns the safety record, the
// set of the record's pending steps when the rollback also restores them,
// the steps to roll back, and the accepted newer changes it may write over.
// When an earlier rollback restored every restorable step and recorded the
// steps no rollback restores as left in place, it returns those steps as
// leftInPlace, and nothing else, for the rollback to report partial again.
// The rollback and its pre-write check ([Engine.RollbackPreWriteRefusal])
// both call it, so they refuse alike.
func (e *Engine) rollbackStoreChecks(ctx context.Context, transport api.Transport, record *api.TransactionRecord, observed *api.TargetIdentity) (resolution *store.Resolution, pending map[int]bool, applyResults []api.StepResult, accepted []store.NewerUnrestorable, leftInPlace []api.RollbackResult, err error) {
	// A manual rollback is refused while its host has another unfinished
	// transaction, naming the command that finishes that one; while the
	// transaction waits on its own idle restoration gate, naming the plain
	// recover that finishes it; and beside running gates or recorded
	// timers. The unfinished transaction itself passes. The newer-transaction
	// check comes later, after the refusals about this transaction's own
	// state, so a transaction already restored is told so rather than sent
	// to undo a newer change.
	keys := rollbackKeys(ctx, transport, record)
	if err := e.manualRollbackRefusal(ctx, keys, record.ID, observed); err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("manual rollback refused: %w", err)
	}

	if rs, ok := e.store.(resolutionStore); ok {
		marker, err := rs.LoadResolution(ctx, record.ID)
		if err != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("manual rollback refused before any change: load rollback safety: %w%s", err, rollbackFault(err))
		}
		resolution = marker
		if marker != nil && marker.QuiescenceUnknown {
			command := fmt.Sprintf("%s --txn %s --acknowledge-quiescence", e.kensaCommand("recover"), record.ID)
			if record.HostID != "" {
				command = fmt.Sprintf("%s --host %s --txn %s --acknowledge-quiescence", e.kensaCommand("recover"), record.HostID, record.ID)
			}
			// The transaction holds its own host until recover acknowledges
			// it, as an unfinished one holds new work.
			return nil, nil, nil, nil, nil, &UnfinishedTransactionError{msg: fmt.Sprintf("manual rollback refused: remote quiescence unknown; %s, then use %s", store.QuiescenceAcknowledgmentPrecondition, command),
				kind: api.HoldUnfinished, holders: []api.HostHolder{{TransactionID: record.ID, Host: record.HostID, HostUUID: record.HostUUID}}}
		}
	}

	// A transaction already rolled back or recovered, with nothing left on
	// its safety record, has had its pre-state written back. Rollbacks of
	// older transactions on the host may have run since, so writing that
	// pre-state again could put their changes back. Nothing is run. A
	// record that still lists pending steps, or is not clear, goes on: the
	// rollback that restores them is the one the operator is told to run.
	if (record.Status == api.StatusRolledBack || record.Status == api.StatusRecovered) && resolutionClear(resolution) {
		return nil, nil, nil, nil, nil, &AlreadyRestoredError{TransactionID: record.ID, Status: record.Status}
	}

	// A refused transaction changed nothing: its handler declined before any
	// change, and the engine's read-back confirmed the host unchanged or,
	// for a step Kensa cannot capture, the status rests on the handler
	// refusing before any change. There is nothing to roll back, and a rollback that restored nothing must not read as a
	// success, so it is refused before any change.
	if record.Status == api.StatusRefused {
		return nil, nil, nil, nil, nil, &NothingAppliedError{TransactionID: record.ID}
	}

	// A runtime-residue outcome is final; see ResidueRecordedError.
	if rs, ok := e.store.(runtimeResidueStore); ok {
		standing, err := rs.RuntimeResidueStanding(ctx, record.ID)
		if err != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("manual rollback refused before any change: read the outcome of an earlier rollback of %s: %w%s", record.ID, err, rollbackFault(err))
		}
		if standing {
			return nil, nil, nil, nil, nil, &ResidueRecordedError{TransactionID: record.ID}
		}
	}
	// An accepted kept-outputs outcome is final too, and an acceptance is
	// refused unless a rollback of this transaction recorded that partial.
	if err := e.keptOutputsChecks(ctx, record); err != nil {
		return nil, nil, nil, nil, nil, err
	}

	// Build a slice of StepResult from the record's step outcomes.
	applyResults = make([]api.StepResult, len(record.Steps))
	copy(applyResults, record.Steps)

	// A run's own outcome whose safety record still lists pending steps
	// also restores those steps, from their captured pre-states, with the
	// handler's own Rollback: the restoration its deadman, or recovery,
	// would have run. A step the run reported failed is one of them when
	// its deadman covered it or its completion was lost and then
	// acknowledged. Every pending step must pass recovery's identity check,
	// with the step the run recorded as its intent, and be restorable, or
	// nothing runs. The run's other applied steps are dispatched as in any
	// manual rollback, without that check.
	if ownPending(record, resolution) {
		problem, err := e.pendingProblem(ctx, record, resolution)
		if err != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("manual rollback refused before any change: the pending steps could not be checked: %w; nothing was changed; run it again, and if the read keeps failing, check the store", err)
		}
		if problem != "" {
			return nil, nil, nil, nil, nil, fmt.Errorf("manual rollback refused before any change: %s", problem)
		}
		pending, _ = pendingSet(resolution.Pending, record.PreStates)
		applyResults = withPending(applyResults, record.PreStates, pending)
	}

	// A step its run's own rollback, or an earlier manual rollback, already
	// restored is not run again: the newer-transaction check treats it as
	// restored and lets older rollbacks run under it, so its pre-state may
	// now hold their changes. Both decide with the store's RestoredSteps. A
	// step still pending on the safety record is run. When nothing is left,
	// the rollback is refused before any change.
	if rs, ok := e.store.(restoredStepsStore); ok {
		restored, err := rs.RestoredSteps(ctx, record.ID)
		if err != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("manual rollback refused before any change: read which steps of %s are already restored: %w%s", record.ID, err, rollbackFault(err))
		}
		kept := applyResults[:0:0]
		skipped := false
		for _, step := range applyResults {
			if step.Capturable && step.Success && restored[step.StepIndex] && !pending[step.StepIndex] {
				skipped = true
				continue
			}
			kept = append(kept, step)
		}
		if skipped {
			left := false
			for _, step := range kept {
				if step.Capturable && step.Success {
					left = true
				}
			}
			if !left {
				// An earlier rollback restored the rest and recorded the
				// steps no rollback restores as left in place: partial
				// again, never already restored. The caller reports it.
				if unrestored := notRestorable(record); len(unrestored) > 0 && e.notRestoredRecorded(ctx, record.ID) {
					// Nothing is restored, so no newer change can be
					// written over, and an acceptance given here is one
					// given when none is needed: refused, as elsewhere.
					// Without one there is nothing to check.
					if len(api.AcceptedUnrestorable(ctx)) > 0 {
						if _, err := e.unrestorableNewerCheck(ctx, keys, record.ID, nil); err != nil {
							return nil, nil, nil, nil, nil, fmt.Errorf("manual rollback refused: %w", err)
						}
					}
					return resolution, pending, nil, nil, unrestored, nil
				}
				return nil, nil, nil, nil, nil, &AlreadyRestoredError{TransactionID: record.ID, Status: record.Status, ByStep: true,
					Unrestorable: resolution != nil && resolution.Unrestorable}
			}
			applyResults = kept
		}
	}

	// Last, the newer-transaction check: refuse while another transaction on
	// the host still holds a change made over this one.
	if err := e.newerRevertibleRefusal(ctx, keys, record.ID); err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("manual rollback refused: %w", err)
	}
	// Then newer changes no rollback restores that restoring this one may
	// write over: refused unless accepted by name, and a rollback that
	// proceeds past them is partial, never a success.
	accepted, err = e.unrestorableNewerCheck(ctx, keys, record.ID, RestoreTargetsOf(applyResults, record.PreStates))
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("manual rollback refused: %w", err)
	}

	return resolution, pending, applyResults, accepted, nil, nil
}

// RollbackPreWriteRefusal makes, writing nothing, the refusals of
// [Engine.RollbackTransactionChecked] for record that
// [Engine.rollbackStoreChecks] decides, with observed standing for the
// identity its target check will establish. It returns that refusal, or
// nil. The target check itself, the host lock, the recover fence, races
// with another process, and the outcome of a rollback with no step to
// restore (incompleteManualRollback) or with only steps an earlier rollback
// left in place (leftInPlace) are not covered: neither is a refusal. A caller about to write the instance
// marker runs it first. record must be read with its pre-states, as the
// rollback reads it.
func (e *Engine) RollbackPreWriteRefusal(ctx context.Context, transport api.Transport, record *api.TransactionRecord, observed *api.TargetIdentity) error {
	if record == nil || observed == nil {
		return fmt.Errorf("manual rollback pre-write check: no record or no observation")
	}
	_, _, _, _, _, err := e.rollbackStoreChecks(ctx, transport, record, observed)
	return err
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
// and lists pending steps. Such a record is the host's unfinished
// transaction. The admission gate refuses a manual rollback of another
// transaction beside it, except on a replacement machine that a gate
// clearance for it admits, where two unfinished transactions share the
// host name.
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
	tail := "; restore them by hand from the transaction's captured pre-states, which " + e.kensaCommand("history") + " --txn shows" + timerClause + "; no command in this release clears the record, so this store keeps refusing new work on the host"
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

// resolutionClear reports whether a transaction's safety record leaves its
// manual rollback nothing beyond its steps: no record, or a resolved one
// with nothing pending, no unrestorable residual, no recorded legs and a
// known quiescence.
func resolutionClear(marker *store.Resolution) bool {
	return marker == nil || (marker.Resolved && len(marker.Pending) == 0 && !marker.Unrestorable &&
		len(marker.DeadmanLegs) == 0 && !marker.QuiescenceUnknown && !marker.WorkQuiescenceUnknown)
}

// AlreadyRestoredError refuses a manual rollback of a transaction whose
// status is rolled_back or recovered and whose safety record is clear.
type AlreadyRestoredError struct {
	TransactionID uuid.UUID
	Status        api.TransactionStatus
	// ByStep is set when the status alone did not decide it: every step the
	// transaction applied was restored by its run's own rollback or an
	// earlier manual rollback.
	ByStep bool
	// Unrestorable is set when the safety record lists a step Kensa cannot
	// restore, whose effect remains on the host.
	Unrestorable bool
}

func (e *AlreadyRestoredError) Error() string {
	if e.ByStep {
		remains := ""
		if e.Unrestorable {
			remains = "; the effect of a step Kensa cannot restore remains on the host"
		}
		return fmt.Sprintf("manual rollback refused before any change: transaction %s (%s) has every restorable step it applied already restored, by its run's own rollback or an earlier manual rollback%s; rollbacks of older transactions may have run since, and restoring those steps again could put their changes back; nothing was changed; check the host with kensa check, and remediate it again if it needs this change", e.TransactionID, e.Status, remains)
	}
	return fmt.Sprintf("manual rollback refused before any change: transaction %s is already %s, so its pre-state was written back; rollbacks of older transactions may have run since, and writing it again could put their changes back; nothing was changed; check the host with kensa check, and remediate it again if it needs this change", e.TransactionID, e.Status)
}

// NothingAppliedError refuses a manual rollback of a refused transaction:
// it was refused before it changed the host, so there is nothing to roll
// back.
type NothingAppliedError struct {
	TransactionID uuid.UUID
}

func (e *NothingAppliedError) Error() string {
	return fmt.Sprintf("manual rollback refused before any change: transaction %s was refused before it changed the host, so there is nothing to roll back; nothing was changed", e.TransactionID)
}

// ResidueRecordedError refuses, before any change, a manual rollback of a
// transaction whose earlier rollback recorded a runtime-residue outcome.
// That rollback restored the files the transaction wrote; rollbacks of older
// transactions may have run since, so its pre-state may hold their changes.
type ResidueRecordedError struct {
	TransactionID uuid.UUID
}

func (e *ResidueRecordedError) Error() string {
	return fmt.Sprintf("manual rollback refused before any change: an earlier rollback of transaction %s restored the files it wrote and left its running state for a reboot or the remedy that rollback named; Kensa does not restore those files again, since older transactions may have been rolled back underneath it since, and nothing was changed", e.TransactionID)
}

// runtimeResidueMechanisms are the mechanisms whose handler may say, at a
// partial restore, that it restored the step's state on disk (see package
// restoration): the audit rules file or staged drop-in (audit_rule_set),
// the persist file (sysctl_set), the fstab line (mount_option_set), and
// the blacklist drop-in (kernel_module_disable). What is then left is
// runtime state, and files the system rebuilds from the restored ones at
// boot (augenrules regenerates /etc/audit/audit.rules when auditd starts),
// which the next boot, or the remedy the detail names, reconciles. A
// partial of one of them whose handler did not say so, such as an
// audit_rule_set rollback that kept audit.rules.prev, is not runtime
// residue. dconf_set is not one: its partial leaves the compiled database
// stale, and nothing rebuilds it at boot. A partial of a mechanism not
// listed here is treated as possibly leaving its state on disk unrestored,
// whatever its handler says.
var runtimeResidueMechanisms = map[string]bool{
	"audit_rule_set":        true,
	"sysctl_set":            true,
	"mount_option_set":      true,
	"kernel_module_disable": true,
}

// runtimeResidueStore records and reads the runtime-residue outcome of a
// manual rollback.
// restoredStepsStore reports which steps of a transaction a rollback
// already restored completely.
type restoredStepsStore interface {
	RestoredSteps(context.Context, uuid.UUID) (map[int]bool, error)
}

type runtimeResidueStore interface {
	RuntimeResidueStanding(context.Context, uuid.UUID) (bool, error)
	PersistRuntimeResidue(context.Context, uuid.UUID, []api.RollbackResult, time.Time) error
}

// runtimeResidueOutcome records a manual rollback whose every step restored
// its state on disk, residue being the steps that left runtime state, and
// returns the partial result for the transaction. The transaction keeps
// its status. When the outcome cannot be recorded, the result says so, and
// a rollback of an older transaction on the host keeps waiting for this
// one.
func (e *Engine) runtimeResidueOutcome(ctx context.Context, id uuid.UUID, all, residue []api.RollbackResult) *api.RollbackResult {
	at := time.Now().UTC()
	details := make([]string, 0, len(residue))
	for _, r := range residue {
		details = append(details, r.Detail)
	}
	detail := "the files this change wrote are restored; running state, and files rebuilt from them at boot, are not reconciled until reboot or the named remedy: " + strings.Join(details, "; ")
	var recordErr error
	if rs, ok := e.store.(runtimeResidueStore); ok {
		pc, done := ownedPhase(ctx, persistBudget)
		defer done()
		if err := rs.PersistRuntimeResidue(pc, id, all, at); err != nil {
			recordErr = err
			detail += fmt.Sprintf("; WARNING: recording this outcome failed (%v), so rollbacks of older transactions on this host wait until this one is rolled back again", err)
		}
	} else {
		recordErr = errors.New("this store cannot record it")
		detail += "; this outcome is not recorded, so rollbacks of older transactions on this host wait until this one is rolled back again"
	}
	if a, ok := keptOutputsAcceptedFor(ctx); ok && a.id == id {
		a.report.Residue, a.report.ResidueErr = true, recordErr
	}
	return &api.RollbackResult{
		StepIndex:      -1,
		Success:        false,
		PartialRestore: true,
		Detail:         detail,
		Source:         "manual",
		ExecutedAt:     at,
	}
}

// unrestorableAcceptedOutcome turns the result of a rollback that proceeded
// past accepted newer changes no rollback restores into a partial carrying
// note, which names them: the rollback may have written over those changes,
// so it is never a success. The note is recorded with the rollback's own
// outcome, in the same write (see [store.WithUnrestorableAcceptedNote]).
func unrestorableAcceptedOutcome(res *api.RollbackResult, note string) *api.RollbackResult {
	if res == nil {
		return nil
	}
	out := *res
	if out.Success {
		out.Success, out.PartialRestore = false, true
		out.Detail = "this transaction's own steps were restored; " + note + "; check the host with kensa check"
		if w := strings.Index(res.Detail, "; WARNING:"); w >= 0 {
			out.Detail += res.Detail[w:]
		}
	} else {
		out.Detail = out.Detail + "; " + note
	}
	return &out
}

type notRestoredStore interface {
	NotRestored(context.Context, uuid.UUID) ([]string, error)
	PersistNotRestored(context.Context, uuid.UUID, []api.RollbackResult, []api.RollbackResult, time.Time) error
}

// notRestorable returns, as results, the steps of record that a manual
// rollback leaves in place because no rollback restores them, in step
// order: the steps of a mechanism Kensa cannot restore (see
// [store.IsHostUnrestorable]), whatever their outcome, since each may have
// changed the host. A manual step runs nothing on the host and is not one of
// them. A capturable step recorded as failed is not one of them either: its
// transaction's rollback already ends as already restored, incomplete or
// rolled back, and a newer such step counts against older rollbacks (see
// [store.SQLite.NewerUnrestorableOn]).
func notRestorable(record *api.TransactionRecord) []api.RollbackResult {
	var out []api.RollbackResult
	for _, step := range record.Steps {
		if step.Capturable || !store.IsHostUnrestorable(step.Mechanism) {
			continue
		}
		out = append(out, api.RollbackResult{
			StepIndex: step.StepIndex,
			Mechanism: step.Mechanism,
			Detail:    fmt.Sprintf("step %d (%s) was not restored: no rollback restores it", step.StepIndex, step.Mechanism),
			Source:    store.SourceNotRestorable,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StepIndex < out[j].StepIndex })
	return out
}

// notRestoredRecorded reports whether an earlier rollback of id recorded
// steps it left in place because no rollback restores them. A read that
// fails counts as not.
func (e *Engine) notRestoredRecorded(ctx context.Context, id uuid.UUID) bool {
	rs, ok := e.store.(notRestoredStore)
	if !ok {
		return false
	}
	left, err := rs.NotRestored(ctx, id)
	return err == nil && len(left) > 0
}

// notRestoredOutcome returns the partial result of a manual rollback of id
// that restored the steps in restored and left the steps in unrestored, and
// records it when it restored a step or no earlier rollback recorded the
// steps left in place (see [store.SQLite.PersistNotRestored]). earlier is
// set when the other steps were restored by an earlier rollback and none is
// restored again. The transaction keeps its status. When
// the outcome cannot be recorded the result says so: the restored steps are
// then not known to be restored, and older rollbacks on the host keep
// waiting for this transaction.
func (e *Engine) notRestoredOutcome(ctx context.Context, id uuid.UUID, restored, unrestored []api.RollbackResult, at time.Time, earlier bool) *api.RollbackResult {
	names := make([]string, 0, len(unrestored))
	for _, u := range unrestored {
		names = append(names, u.Detail)
	}
	detail := "nothing this transaction changed is restored"
	switch {
	case len(restored) > 0:
		detail = "this transaction's other steps are restored"
	case earlier:
		detail = "this transaction's other steps were restored earlier and are not restored again"
	}
	detail += "; " + strings.Join(names, "; ") + "; the transaction keeps its status; check the host with kensa check"
	if rs, ok := e.store.(notRestoredStore); ok {
		pc, done := ownedPhase(ctx, persistBudget)
		defer done()
		recorded, err := rs.NotRestored(pc, id)
		if err == nil && (len(restored) > 0 || len(recorded) == 0) {
			err = rs.PersistNotRestored(pc, id, restored, unrestored, at)
		}
		if err != nil {
			detail += fmt.Sprintf("; WARNING: recording this outcome failed (%v), so rollbacks of older transactions on this host wait until this one is rolled back again", err)
		}
	} else {
		detail += "; this outcome is not recorded, so rollbacks of older transactions on this host wait until this one is rolled back again"
	}
	return &api.RollbackResult{
		StepIndex:      -1,
		Success:        false,
		PartialRestore: true,
		Detail:         detail,
		Source:         "manual",
		ExecutedAt:     at,
	}
}

type rollbackTargetKey struct{}

type rollbackTarget struct{ txn, host string }

// withRollbackTarget returns ctx naming the transaction a manual rollback
// restores, for [Engine.fillRollbackAgain].
func withRollbackTarget(ctx context.Context, txn, host string) context.Context {
	return context.WithValue(ctx, rollbackTargetKey{}, rollbackTarget{txn: txn, host: host})
}

// fillRollbackAgain replaces [handler.RollbackAgain] in a rollback Detail
// with the command that runs this transaction's rollback again: the
// transaction of a manual rollback, or of the run or recovery in progress.
func (e *Engine) fillRollbackAgain(ctx context.Context, detail string) string {
	if !strings.Contains(detail, handler.RollbackAgain) {
		return detail
	}
	t, _ := ctx.Value(rollbackTargetKey{}).(rollbackTarget)
	if t.txn == "" {
		if x := executionOf(ctx); x != nil && x.txn != nil {
			t = rollbackTarget{txn: x.txn.ID.String(), host: x.txn.HostID}
		}
	}
	command := e.rollbackCommand(ctx)
	switch {
	case t.txn == "":
		command += " --txn ID, where ID is this transaction's ID"
	case t.host == "":
		command += " --host HOST --txn " + t.txn + ", where HOST is the machine the transaction ran on"
	default:
		command += " --host " + t.host + " --txn " + t.txn
	}
	command += ", with the --user, --key and --sudo flags you use to reach it"
	return strings.ReplaceAll(detail, handler.RollbackAgain, command)
}
