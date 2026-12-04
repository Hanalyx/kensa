package engine

import (
	"context"
	"time"

	"github.com/Hanalyx/kensa/api"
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
	armed := false
	if arm {
		_, fire, err := e.deadman.Arm(ctx, tr, txn.ID, pre)
		if err != nil {
			return e.errored(ctx, txn, start, api.PhaseCapture, err)
		}
		armed = true
		if fire > 0 {
			x.firesAt = time.Unix(fire, 0)
		}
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
			x.mu.Lock()
			x.firesAt = time.Time{}
			x.timerUnsafe = false
			x.timerPending = nil
			x.mu.Unlock()
			armed = false
		} else {
			x.mu.Lock()
			x.timerUnsafe = true
			for _, ps := range pre {
				if ps.Capturable {
					x.timerPending = append(x.timerPending, ps.StepIndex)
				}
			}
			x.mu.Unlock()
			if rs, ok := e.store.(resolutionStore); ok {
				pc, finish := ownedPhase(ctx, persistBudget)
				x.issue(rs.MarkQuiescenceUnknown(pc, txn.ID, x.resolution()))
				finish()
			}
		}
		return err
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
	_ = cancelDeadman()
	status := rollbackStatus(rb, txn, steps)
	if len(steps) == 0 {
		status = api.StatusErrored
		x.issue(ctx.Err())
	}
	return e.finalize(ctx, tr, txn, start, status, steps, pre, validators, rb)
}
