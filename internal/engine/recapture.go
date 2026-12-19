package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
)

// postStateUnobservedKey marks a PostStateBundle entry whose post-state could
// not be re-read (the recapture errored). A consumer keys on it to tell
// "host is in this state" from "we could not observe the state".
const postStateUnobservedKey = "__post_state__"

// recapture re-reads the post-transaction state of every capturable step by
// re-invoking its CaptureHandler. The result populates the evidence
// envelope's PostStateBundle so the signed record proves a RE-MEASURED end
// state rather than only the attempted apply steps.
//
// Unlike [Engine.capture], recapture NEVER fails the transaction: the host
// mutation (apply or rollback) has already happened, so a failed re-read is
// recorded as an "unobserved" post-state, not an abort. It runs on a context
// DETACHED from the transaction's cancellation/deadline — the post-state is
// worth recording even if the caller gave up. Its ordinary timeout prevents a
// dead transport from hanging commit; after cancellation the engine can shorten
// that timeout to fit the remaining deadman window.
func (e *Engine) recapture(ctx context.Context, transport api.Transport, txn *api.Transaction) []api.PreState {
	rcCtx, cancel := ownedPhase(ctx, recaptureBudget)
	defer cancel()

	post := make([]api.PreState, 0, len(txn.Steps))
	for _, step := range txn.Steps {
		h := e.mustLookupHandler(step.Mechanism)
		now := time.Now().UTC()

		if !h.Capturable() {
			// Non-capturable step: marker, index-aligned with capture().
			post = append(post, api.PreState{
				StepIndex:  step.Index,
				Mechanism:  step.Mechanism,
				Capturable: false,
				CapturedAt: now,
			})
			continue
		}

		ch, ok := h.(api.CaptureHandler)
		if !ok {
			post = append(post, unobservedPost(step, now, "handler reports Capturable() but does not implement CaptureHandler"))
			continue
		}

		pre, _, unknown, err := invoke(rcCtx, e.completionSource(transport), nil, func(call context.Context) (*api.PreState, error) { return ch.Capture(call, transport, step.Params) })
		if unknown && err == nil {
			err = fmt.Errorf("recapture completion unknown")
		}
		if err != nil || pre == nil {
			detail := "recapture returned nil pre-state"
			if err != nil {
				detail = err.Error()
			}
			post = append(post, unobservedPost(step, now, detail))
			continue
		}
		pre.StepIndex = step.Index
		pre.Mechanism = step.Mechanism
		pre.Capturable = true
		if pre.CapturedAt.IsZero() {
			pre.CapturedAt = now
		}
		post = append(post, *pre)
	}
	return post
}

// unobservedPost builds a PostStateBundle entry for a step whose post-state
// could not be re-read.
func unobservedPost(step api.Step, now time.Time, detail string) api.PreState {
	return api.PreState{
		StepIndex:  step.Index,
		Mechanism:  step.Mechanism,
		Capturable: true,
		CapturedAt: now,
		Data: map[string]interface{}{
			postStateUnobservedKey: "unobserved",
			"detail":               detail,
		},
	}
}

// postMatchesPre reports whether the recaptured post-state for stepIndex
// equals its captured pre-state — independent proof that a rollback
// restored the step, beyond the handler's self-reported Success. observed is
// false when the post-state could not be recaptured (an unobserved entry, or
// no entry at all), in which case matched is meaningless.
//
// Every key of the step's Data is compared, and nothing else: the
// PreState's CapturedAt, StepIndex, Mechanism and Capturable are not. A key
// the step's mechanism declares a restoration equivalence for is compared
// in the declared form (see [handler.RegisterEquivalence]); every other key
// is compared as captured. The
// Data are compared as [sameStateData] compares them, directly or by JSON
// encoding, because a pre-state that went through a plan or the recovery
// journal is decoded from JSON (a list of strings comes back as a list of
// interfaces, an integer as a float), and the same state must not read as
// different for that. A divergence is real, or a concurrent external
// mutation; either way the host is not shown to be in its pre-state.
func postMatchesPre(pre, post []api.PreState, stepIndex int, rollbackDetail string) (matched, observed bool) {
	prState := findState(pre, stepIndex)
	poState := findState(post, stepIndex)
	if prState == nil || poState == nil {
		return false, false
	}
	if v, ok := poState.Data[postStateUnobservedKey]; ok && v == "unobserved" {
		return false, false
	}
	preForm, postForm := handler.ComparableForms(prState, poState, rollbackDetail)
	return sameStateData(preForm, postForm), true
}

// refusalReadBackMatches is postMatchesPre for a refusal's confirming
// read-back, compared as ExecutePlan's staleness check compares a plan's
// pre-state with a fresh capture: by JSON encoding.
func refusalReadBackMatches(pre, post []api.PreState, stepIndex int) (matched, observed bool) {
	return postMatchesPre(pre, post, stepIndex, "")
}

// sameStateData reports whether two captured states are equal, directly or
// by JSON encoding. The encoding tells an invalid UTF-8 byte from U+FFFD:
// it writes the first as the escape \ufffd and the second as the character.
func sameStateData(pre, post map[string]interface{}) bool {
	if reflect.DeepEqual(pre, post) {
		return true
	}
	a, err1 := json.Marshal(pre)
	b, err2 := json.Marshal(post)
	return err1 == nil && err2 == nil && string(a) == string(b)
}

func findState(states []api.PreState, stepIndex int) *api.PreState {
	for i := range states {
		if states[i].StepIndex == stepIndex {
			return &states[i]
		}
	}
	return nil
}

// holdToReadBack reads back the host after a rollback and holds every step
// the rollback reported restored to it (spec C-27): a step whose state does
// not read back as its pre-state is not restored, stays pending, and its
// rollback result says so. finalize reuses this read-back.
func (e *Engine) holdToReadBack(ctx context.Context, transport api.Transport, txn *api.Transaction, pre []api.PreState, results []api.RollbackResult, classes []rollbackoutcome.Class) {
	x := executionOf(ctx)
	if x == nil || len(results) == 0 {
		return
	}
	post := e.recapture(ctx, transport, txn)
	x.mu.Lock()
	x.readBack = post
	x.mu.Unlock()
	x.verifyRestoration(pre, post)
	x.recordUnrestored(pre, post, results, classes)
}

// postStates returns the post-states a rollback's verification or a
// refusal's confirmation already read back, or reads them now.
func (e *Engine) postStates(ctx context.Context, transport api.Transport, txn *api.Transaction) []api.PreState {
	if x := executionOf(ctx); x != nil {
		x.mu.Lock()
		post := x.readBack
		x.mu.Unlock()
		if post != nil {
			return post
		}
	}
	return e.recapture(ctx, transport, txn)
}
