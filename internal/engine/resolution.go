package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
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
		case !step.result.Capturable:
			if step.result.Success && r.Residual != api.StatusRollbackFailed {
				r.Residual = api.StatusPartiallyApplied
			} else {
				r.Residual = api.StatusRollbackFailed
			}
		case step.unknown:
			// Keep the unknown effect pending. Acknowledgment clears only the
			// quiescence flag; manual rollback still skips a failed step and must
			// report the remaining index instead of claiming complete restoration.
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
	return r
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

// verifyFailedRestoration gates the new failed-step promise on independent
// read-back. Existing successful-step audit recapture keeps its old verdict.
func verifyFailedRestoration(ctx context.Context, status api.TransactionStatus, steps []api.StepResult, before, after []api.PreState) api.TransactionStatus {
	x := executionOf(ctx)
	if x == nil {
		return status
	}
	x.mu.Lock()
	for _, step := range steps {
		state := x.steps[step.StepIndex]
		if state == nil || step.Success || !state.restored {
			continue
		}
		matched, observed := postMatchesPre(before, after, step.StepIndex)
		if !matched || !observed {
			state.restored = false
			x.issues = errors.Join(x.issues, fmt.Errorf("step %d: failed-Apply restoration could not be verified", step.StepIndex))
		}
	}
	x.mu.Unlock()
	r := x.resolution()
	if r.QuiescenceUnknown {
		return api.StatusRollbackFailed
	}
	if status == api.StatusCommitted || status == api.StatusStaged {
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
