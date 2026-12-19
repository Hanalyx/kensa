package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
	"github.com/Hanalyx/kensa/internal/store"
)

func (e *Engine) qualified(mechanism string) bool {
	h, ok := e.registry.Get(mechanism)
	return ok && handler.CanRestoreFailedApply(h)
}

func (x *execution) resolution() store.Resolution {
	x.mu.Lock()
	defer x.mu.Unlock()
	r := store.Resolution{
		Pending: append([]int{}, x.timerPending...), Residual: x.residual,
		QuiescenceUnknown: x.timerUnsafe, DeadmanFiresAt: x.firesAt,
		DeadmanLegs: append([]store.DeadmanLeg(nil), x.deadmanLegs...),
	}
	for index, step := range x.steps {
		r.WorkQuiescenceUnknown = r.WorkQuiescenceUnknown || step.unknown
		r.QuiescenceUnknown = r.QuiescenceUnknown || r.WorkQuiescenceUnknown
		h, registered := x.engine.registry.Get(step.result.Mechanism)
		_, reversible := h.(api.RollbackHandler)
		switch {
		case step.refusalConfirmed:
			// The handler declined before changing anything, and the
			// engine's read-back confirmed the host unchanged or, for a step
			// Kensa cannot capture, the refusal rests on the handler: nothing
			// to restore.
		case !step.result.Capturable:
			if step.result.Success && r.Residual != api.StatusRollbackFailed {
				r.Residual = api.StatusPartiallyApplied
			} else {
				r.Residual = api.StatusRollbackFailed
			}
		case step.unknown:
			// Keep the unknown effect pending. Acknowledgment clears only the
			// quiescence flag; a manual rollback of a run's own outcome then
			// restores the step from its validated pre-state, or refuses before
			// any change when it cannot.
			r.Pending = append(r.Pending, index)
		case !registered || !reversible:
			r.Residual = api.StatusRollbackFailed
		case step.result.Success || (step.qualified && step.classified && (step.ack || step.unknown)):
			if !step.restored {
				r.Pending = append(r.Pending, index)
			}
		default:
			r.Residual = api.StatusRollbackFailed
		}
	}
	sort.Ints(r.Pending)
	unique := r.Pending[:0]
	for _, index := range r.Pending {
		if len(unique) == 0 || unique[len(unique)-1] != index {
			unique = append(unique, index)
		}
	}
	r.Pending = unique
	r.Unrestorable = r.Residual != ""
	if x.restoring && (len(r.Pending) > 0 || r.QuiescenceUnknown) && len(r.DeadmanLegs) == 0 {
		// A recovery gated the host before its first restoring command.
		// While a step is pending or its completion is unknown, the
		// outcome keeps that gate; only an outcome with nothing pending
		// removes it.
		r.DeadmanLegs = []store.DeadmanLeg{store.RestorationGate(x.txn.ID)}
	}
	return r
}

// unknownSteps returns, in order, the steps whose restoration completion
// was lost: whether they restored is not known.
func (x *execution) unknownSteps() []int {
	x.mu.Lock()
	defer x.mu.Unlock()
	var out []int
	for index, step := range x.steps {
		if step.unknown {
			out = append(out, index)
		}
	}
	sort.Ints(out)
	return out
}

func (x *execution) unknown() bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.timerUnsafe {
		return true
	}
	for _, step := range x.steps {
		if step.unknown {
			return true
		}
	}
	return false
}

// verifyRestoration holds every step a rollback reported restored to the
// post-states read back after it. A step whose read-back state differs from
// its captured pre-state, or could not be read back, is not restored: it
// stays pending, and the reason is recorded. Without this a handler that
// reported success while leaving content, mode or owner different would
// yield a clean rollback. A step already judged here keeps its outcome, so
// a second call with the same read-back changes nothing.
func (x *execution) verifyRestoration(before, after []api.PreState) {
	x.mu.Lock()
	defer x.mu.Unlock()
	indices := make([]int, 0, len(x.steps))
	for index := range x.steps {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	for _, index := range indices {
		state := x.steps[index]
		if state == nil || !state.restored {
			continue
		}
		matched, observed := postMatchesPre(before, after, index, state.rollbackDetail)
		if matched && observed {
			continue
		}
		state.restored = false
		if !state.result.Success {
			x.issues = errors.Join(x.issues, fmt.Errorf("step %d: failed-Apply restoration could not be verified", index))
			continue
		}
		x.issues = errors.Join(x.issues, fmt.Errorf("step %d: its rollback reported the step restored, but %s, so the step is not restored", index, notRestoredCause(observed)))
	}
}

// notRestoredCause says why a step whose rollback reported it restored is
// not restored: its state could not be read back, or read back different
// from its captured pre-state.
func notRestoredCause(observed bool) string {
	if observed {
		return "its state read back differs from the captured pre-state"
	}
	return "its state could not be read back"
}

// notRestoredDetail is the text a rollback result's Detail gains when its
// step's read-back does not confirm the restoration the rollback reported.
func notRestoredDetail(cause string) string {
	return "; the rollback reported the step restored, but " + cause + ", so the step is not restored"
}

// recordUnrestored makes each rollback result agree with the read-back
// (spec C-27): a result that reports its step restored, whose step the
// read-back left not restored because its state diverges or could not be
// read back, is a failure, its Detail names the cause, and its class (when
// classes is given) is failed. A result already marked failed is left as
// it is, so a second call changes nothing.
func (x *execution) recordUnrestored(before, after []api.PreState, results []api.RollbackResult, classes []rollbackoutcome.Class) {
	x.mu.Lock()
	defer x.mu.Unlock()
	for i := range results {
		r := &results[i]
		if !r.Success || r.PartialRestore {
			continue
		}
		state := x.steps[r.StepIndex]
		if state == nil || state.restored {
			continue
		}
		matched, observed := postMatchesPre(before, after, r.StepIndex, r.Detail)
		if matched && observed {
			continue
		}
		r.Success = false
		r.Detail += notRestoredDetail(notRestoredCause(observed))
		if i < len(classes) {
			classes[i] = rollbackoutcome.Failed
		}
	}
}

// restoredStep reports whether step index is restored: its rollback
// reported success and, once verifyRestoration ran, its state read back as
// its pre-state.
func (x *execution) restoredStep(index int) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	state := x.steps[index]
	return state != nil && state.restored
}

// verifiedStatus returns the terminal status once every restoration is
// held to the read-back (see verifyRestoration): a step that is not
// restored keeps the transaction unresolved.
func verifiedStatus(ctx context.Context, status api.TransactionStatus, steps []api.StepResult, before, after []api.PreState) api.TransactionStatus {
	x := executionOf(ctx)
	if x == nil {
		return status
	}
	x.verifyRestoration(before, after)
	r := x.resolution()
	if r.QuiescenceUnknown {
		return api.StatusRollbackFailed
	}
	if status == api.StatusCommitted || status == api.StatusStaged || status == api.StatusRefused {
		return status
	}
	if status == api.StatusErrored && len(steps) == 0 {
		return status
	}
	if len(r.Pending) != 0 {
		return api.StatusRollbackFailed
	}
	if r.Unrestorable {
		return r.Residual
	}
	if x.recovery {
		return api.StatusRecovered
	}
	return api.StatusRolledBack
}

// cutText says what a recovery whose connection was lost may have done to
// the host, and what restores it.
func (x *execution) cutText(entry api.JournalEntry) string {
	x.mu.Lock()
	var restored, unknown []int
	for index, step := range x.steps {
		switch {
		case step.unknown:
			unknown = append(unknown, index)
		case step.restored:
			restored = append(restored, index)
		}
	}
	x.mu.Unlock()
	sort.Ints(restored)
	sort.Ints(unknown)
	host := ""
	if entry.HostID != "" {
		host = " --host " + entry.HostID
	}
	text := "the connection to the host was lost during recovery"
	if len(restored) > 0 {
		text += fmt.Sprintf(": steps %v were restored", restored)
	}
	if len(unknown) > 0 {
		sep := ": "
		if len(restored) > 0 {
			sep = "; "
		}
		// The completion of these restorations was lost: the record cannot
		// tell whether they ran.
		text += fmt.Sprintf("%sthe restoration of steps %v may or may not have run, so the host may be partly restored", sep, unknown)
	}
	return text + fmt.Sprintf(". Steps not restored stay pending. To restore them, confirm on the host that no kensa work is still running, then run %s%s --txn %s --acknowledge-quiescence, which resumes the pending steps",
		x.engine.kensaCommand("recover"), host, entry.TxnID)
}

// confirmRefusal reports whether a transaction ends [api.StatusRefused]:
// its first step's handler declined before changing anything, the step's
// completion is known, no other step ran, nothing was rolled back, and the
// host is confirmed unchanged. For a step whose state Kensa captures, that
// confirmation is an independent read-back of the step's state compared
// with its captured pre-state. A step whose state Kensa cannot capture has
// no pre-state to compare, so its refusal rests on the handler; each such
// handler's refusal path issues only reads, which its tests show with a
// recording transport. When the refusal is confirmed, the step has nothing
// to restore; otherwise the transaction keeps the verdict it had before
// refusals were reported, and the reason is recorded.
func (e *Engine) confirmRefusal(ctx context.Context, tr api.Transport, txn *api.Transaction, steps []api.StepResult, pre []api.PreState, rb []api.RollbackResult) bool {
	x := executionOf(ctx)
	if x == nil || len(steps) != 1 || steps[0].Success {
		return false
	}
	index := steps[0].StepIndex
	x.mu.Lock()
	state := x.steps[index]
	candidate := state != nil && state.refused && !state.unknown && !x.timerUnsafe
	x.mu.Unlock()
	if !candidate {
		return false
	}
	if len(rb) != 0 {
		x.issue(fmt.Errorf("step %d refused, but a rollback ran, so the refusal is not reported", index))
		return false
	}
	if steps[0].Capturable {
		post := e.recapture(ctx, tr, txn)
		x.mu.Lock()
		x.readBack = post
		x.mu.Unlock()
		matched, observed := refusalReadBackMatches(pre, post, index)
		if !observed || !matched {
			cause := "its state could not be read back"
			if observed {
				cause = "its state read back differs from the captured pre-state"
			}
			x.issue(fmt.Errorf("step %d refused, but the host could not be confirmed unchanged: %s", index, cause))
			return false
		}
	}
	x.mu.Lock()
	state.refusalConfirmed = true
	x.mu.Unlock()
	return true
}

// keepRefusal returns status, unless it is [api.StatusRefused] and the
// outcome can no longer promise what refused does: no error, and the host
// unchanged with no timer in doubt. Then the step's refusal is withdrawn
// and the transaction reports rollback_failed, as before refusals were
// reported.
func keepRefusal(ctx context.Context, status api.TransactionStatus, steps []api.StepResult) api.TransactionStatus {
	x := executionOf(ctx)
	if status != api.StatusRefused || x == nil {
		return status
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.issues == nil && !x.timerUnsafe {
		return status
	}
	for _, step := range steps {
		if state := x.steps[step.StepIndex]; state != nil {
			state.refusalConfirmed = false
		}
	}
	x.issues = errors.Join(x.issues, fmt.Errorf("the refusal is not reported: the outcome carries an error or an unconfirmed timer"))
	return api.StatusRollbackFailed
}
