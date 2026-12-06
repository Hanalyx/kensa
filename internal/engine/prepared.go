package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

func (e *Engine) prepare(ctx context.Context, txn *api.Transaction, pre []api.PreState) error {
	if js, ok := e.store.(JournalStore); ok {
		return js.PrepareTransaction(ctx, api.JournalEntry{TxnID: txn.ID, HostID: txn.HostID, RuleID: txn.RuleID, Transactional: txn.Transactional, Phase: "prepared", Cursor: -1, Intent: txn.Steps, CreatedAt: time.Now().UTC()}, pre)
	}
	return e.store.PersistPreStates(ctx, txn.ID, pre)
}

// executePrepared is shared by Run and ExecutePlan after their admission and
// freshness checks and durable PREPARE. The final decision precedes recording;
// cancellation while recording cannot turn a committed host into a rollback.
func (e *Engine) executePrepared(ctx context.Context, tr api.Transport, txn *api.Transaction, start time.Time, pre []api.PreState, arm bool) *api.TransactionResult {
	x := executionOf(ctx)
	if err := ctx.Err(); err != nil {
		return e.errored(ctx, txn, start, api.PhaseCapture, err)
	}
	clearRecordedDeadman := func() error {
		rs, ok := e.store.(retainedDeadmanStore)
		if !ok {
			return fmt.Errorf("store cannot clear a durable deadman record")
		}
		pc, done := safetyContext(ctx)
		err := rs.ClearDeadman(pc, txn.ID)
		done()
		if err == nil {
			x.clearDeadman()
		}
		return err
	}
	armed := false
	if arm {
		// The controller can die after the remote scheduler accepts a timer but
		// before its reply is recorded. A durable arming sentinel closes that
		// gap. Successful/unconfirmed Arm replaces it with concrete leg IDs;
		// confirmed no-arm and inert Arm clear it before host mutation.
		x.setDeadman(store.RetainedDeadman{
			TransactionID: txn.ID,
			Legs:          []store.DeadmanLeg{{Scheduler: "arming", JobID: txn.ID.String()}},
		})
		pc, done := safetyContext(ctx)
		preArmErr := x.persistDeadman(pc)
		done()
		if preArmErr != nil {
			clearErr := clearRecordedDeadman()
			return e.errored(ctx, txn, start, api.PhaseCapture, errors.Join(preArmErr, clearErr))
		}
		armCtx, finishArm := ownedPhase(ctx, cancelBudget)
		_, fire, err := e.deadman.Arm(armCtx, tr, txn.ID, pre)
		armErr := armCtx.Err()
		finishArm()
		unsafe := armErr != nil
		var unsafeArm interface{ UnconfirmedDeadman() bool }
		unsafe = unsafe || (errors.As(err, &unsafeArm) && unsafeArm.UnconfirmedDeadman())
		state, known := e.armState(txn.ID, fire, unsafe || err == nil)
		if err != nil && !unsafe {
			clearErr := clearRecordedDeadman()
			return e.errored(ctx, txn, start, api.PhaseCapture, errors.Join(err, clearErr))
		}
		if known && len(state.Legs) == 0 {
			if clearErr := clearRecordedDeadman(); clearErr != nil {
				return e.errored(ctx, txn, start, api.PhaseCapture, clearErr)
			}
		} else if known {
			x.setDeadman(state)
			persistCtx, persistDone := safetyContext(ctx)
			persistErr := x.persistDeadman(persistCtx)
			persistDone()
			if persistErr != nil {
				// The host is still unmutated. Confirm cancellation before
				// returning; if that cannot be proved, retain the same record
				// through the independent safety write.
				owned, finish := ownedPhase(ctx, cancelBudget)
				cancelErr := e.deadman.Cancel(owned, tr, txn.ID)
				finish()
				if cancelErr == nil {
					cancelErr = clearRecordedDeadman()
				} else {
					x.retainTimer(pre, cancelErr)
				}
				return e.errored(ctx, txn, start, api.PhaseCapture, errors.Join(persistErr, cancelErr))
			}
			armed = true
		}
		if err != nil {
			x.retainTimer(pre, fmt.Errorf("timer arm cleanup not confirmed: %w", err))
			return e.errored(ctx, txn, start, api.PhaseCapture, err)
		}
		// A real inert armer has no durable legs, but its in-memory job still
		// needs the normal confirmed-cancel cleanup on the commit path.
		armed = true
	}
	cancelDeadman := func() error {
		if !armed {
			return nil
		}
		owned, done := ownedPhase(ctx, cancelBudget)
		defer done()
		err := e.deadman.Cancel(owned, tr, txn.ID)
		x.issue(err)
		if err == nil {
			// The host-side cancel is confirmed even if clearing the local durable
			// record fails. Do not issue a second cancel against a finished leg;
			// keep the record fail-closed for explicit acknowledgment instead.
			armed = false
			err = clearRecordedDeadman()
			x.issue(err)
		} else {
			x.retainTimer(pre, err)
		}
		return err
	}
	if armed {
		// Between contenders that both arm, close the cross-process
		// check-then-write window. Every armed process records its own arm first;
		// one that then sees another live record refuses before first Apply. An
		// unarmed mutation has no durable admission record, and the per-host lock
		// is in-process only; this check makes no claim about that mixed race.
		// Two armed contenders may both refuse rather than electing one winner.
		if err := e.retainedDeadmanRefusal(ctx, txn.HostID, txn.ID); err != nil {
			cancelErr := cancelDeadman()
			return e.errored(ctx, txn, start, api.PhaseCapture, errors.Join(err, cancelErr))
		}
	}
	steps, ok := e.apply(ctx, tr, txn, pre)
	faultExitAfterApply()
	e.publishPhaseCompleted(ctx, txn, api.PhaseApply, ok, time.Since(start))
	e.emitter.EmitPhase(txn.ID.String(), "apply", ok)
	var validators []api.ValidatorResult
	staged := ok && anyStaged(steps)
	if ok && !staged {
		validators, ok = e.validate(ctx, tr, txn)
		e.publishPhaseCompleted(ctx, txn, api.PhaseValidate, ok, time.Since(start))
		e.emitter.EmitPhase(txn.ID.String(), "validate", ok)
	}
	// Stop admission/commit on cancellation; an in-flight step has already
	// completed or become unknown. Do not return ctx.Err on the runner lane.
	ok = ok && ctx.Err() == nil && !x.unknown()
	if ok {
		if err := cancelDeadman(); err == nil {
			status := api.StatusCommitted
			if staged {
				status = api.StatusStaged
			}
			return e.finalize(ctx, tr, txn, start, status, steps, pre, validators, nil)
		}
		rb := e.rollback(ctx, tr, steps, pre, "deadman")
		return e.finalize(ctx, tr, txn, start, rollbackStatus(rb, txn, steps), steps, pre, validators, rb)
	}
	rb := e.rollback(ctx, tr, steps, pre, "inline")
	remaining := x.resolution()
	if armed && len(remaining.DeadmanLegs) > 0 && (remaining.QuiescenceUnknown || remaining.Unrestorable || len(remaining.Pending) > 0) {
		x.retainTimer(pre, fmt.Errorf("deadman remains armed: admitted work is unrestored or uncertain"))
	} else {
		_ = cancelDeadman()
	}
	status := rollbackStatus(rb, txn, steps)
	if len(steps) == 0 {
		status = api.StatusErrored
		x.issue(ctx.Err())
	}
	return e.finalize(ctx, tr, txn, start, status, steps, pre, validators, rb)
}
