package engine

import (
	"context"
	"errors"
	"fmt"

	"github.com/Hanalyx/kensa/api"
)

// apply checks admission before each step. Once admitted, the invocation
// owns its wait; caller cancellation starts grace and stops later admission.
// Cursor writes remain forensic and best-effort, as before.
func (e *Engine) apply(ctx context.Context, transport api.Transport, txn *api.Transaction, preStates []api.PreState) (results []api.StepResult, allOK bool) {
	results = make([]api.StepResult, 0, len(txn.Steps))
	js, journaling := e.store.(JournalStore)
	x := executionOf(ctx)
	source := e.completionSource(transport)
	for i, step := range txn.Steps {
		if ctx.Err() != nil {
			return results, false
		}
		h := e.mustLookupHandler(step.Mechanism)
		var pre *api.PreState
		if h.Capturable() && i < len(preStates) {
			p := preStates[i]
			pre = &p
		}
		owned, done := admittedContext(ctx)
		if journaling {
			_ = js.AdvanceJournalCursor(owned, txn.ID, step.Index)
		}
		state := &attemptedStep{result: api.StepResult{StepIndex: step.Index, Mechanism: step.Mechanism, Capturable: h.Capturable()}, classified: source != nil, qualified: e.qualified(step.Mechanism)}
		if x != nil {
			x.mu.Lock()
			x.steps[step.Index] = state
			x.mu.Unlock()
		}
		var detect func(error)
		if x != nil {
			detect = func(err error) { x.detect(step.Index, err) }
		}
		sr, ack, unknown, err := invoke(owned, source, detect, func(call context.Context) (*api.StepResult, error) { return h.Apply(call, transport, step.Params, pre) })
		done()
		if err == nil && sr == nil {
			// No result and no error says nothing about what the step did:
			// it is a handler error, as the agent reports it, not a success.
			err = fmt.Errorf("%s: the Apply handler returned no result and no error", step.Mechanism)
		}
		if err != nil {
			sr = &api.StepResult{Success: false, Detail: err.Error()}
			if x != nil {
				x.mu.Lock()
				x.applyErrors = errors.Join(x.applyErrors, err)
				x.mu.Unlock()
			}
		}
		sr.StepIndex = step.Index
		sr.Mechanism = step.Mechanism
		sr.Capturable = h.Capturable()
		if unknown {
			sr.Detail += " [completion unknown]"
		}
		results = append(results, *sr)
		if x != nil {
			x.mu.Lock()
			state.result = *sr
			state.ack = ack
			state.unknown = state.unknown || unknown
			x.mu.Unlock()
		}
		if !sr.Success || unknown || ctx.Err() != nil {
			return results, false
		}
	}
	return results, true
}
