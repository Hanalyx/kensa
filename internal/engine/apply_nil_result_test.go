package engine

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/store"
)

// nilApply is an Apply handler that, after an acknowledged call or none,
// returns either no result and no error or a returned error. qualified
// says whether it can restore a failed Apply, and rollbackAck whether its
// rollback's call is acknowledged.
type nilApply struct {
	*FakeHandler
	ack         bool
	nilResult   bool
	qualified   bool
	rollbackAck bool
}

func (h *nilApply) Apply(ctx context.Context, _ api.Transport, _ api.Params, _ *api.PreState) (*api.StepResult, error) {
	h.mu.Lock()
	h.ApplyCalls++
	h.mu.Unlock()
	if h.ack {
		completion.Acknowledge(ctx)
	}
	if h.nilResult {
		return nil, nil
	}
	return nil, errors.New(returnedCause)
}

func (h *nilApply) Rollback(ctx context.Context, tr api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	if h.rollbackAck {
		completion.Acknowledge(ctx)
	}
	return h.FakeHandler.Rollback(ctx, tr, pre)
}

func (h *nilApply) RestoresFailedApply() bool { return h.qualified }

const (
	nilCause      = "fake_apply: the Apply handler returned no result and no error"
	returnedCause = "apply: write failed"
)

// applyOutcome is what a run decided, with the failed step's cause
// replaced by a placeholder so that runs with different causes compare.
type applyOutcome struct {
	Status          api.TransactionStatus
	HostUnchanged   bool
	Steps           []api.StepResult
	RollbackResults []api.RollbackResult
	RollbackCalls   map[string]int
	Resolution      *store.Resolution
	ErrorNamesCause bool
}

// An Apply handler that returns no result and no error has failed, as one
// that returns an error has: the step reads Success false with a detail
// that names the cause, and the run does not commit. Each run ends exactly
// as it does when the handler returns an error: the same status,
// HostUnchanged, step results, rollback results, rollback calls of each
// handler, and recorded resolution; and the transaction's error names the
// cause in the same runs (those that do not end rolled back). The failed
// step is resolved by its own completion record: whether its call was
// acknowledged on a transport that observes its calls, whether its handler
// can restore a failed Apply, and whether that restoration was acknowledged.
//
// @spec engine-transaction
// @ac AC-59
func TestAnApplyWithNoResultAndNoErrorFails(t *testing.T) {
	t.Run("engine-transaction/AC-59", func(t *testing.T) {})
	for _, tc := range []struct {
		name        string
		observing   bool
		ack         bool
		qualified   bool
		rollbackAck bool
		rolledBack  bool
	}{
		{"a transport that does not observe its calls", false, false, false, false, false},
		{"an acknowledged call, a handler that restores a failed Apply, its restoration acknowledged", true, true, true, true, true},
		{"an acknowledged call, a handler that restores a failed Apply, its restoration not acknowledged", true, true, true, false, false},
		{"an acknowledged call, a handler that does not restore a failed Apply", true, true, false, false, false},
		{"no acknowledged call, a handler that restores a failed Apply", true, false, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(nilResult bool) (*api.TransactionResult, applyOutcome) {
				f := newGateFixture(t, "fake_cap")
				h := &nilApply{FakeHandler: &FakeHandler{HandlerName: "fake_apply", IsCapturable: true},
					ack: tc.ack, nilResult: nilResult, qualified: tc.qualified, rollbackAck: tc.rollbackAck}
				f.e.registry.Register(h)
				var tr api.Transport = NewFakeTransport()
				if tc.observing {
					tr = observing{NewFakeTransport()}
				}
				txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: "rule-apply", Transactional: true, StartedAt: time.Now().UTC(),
					Steps: []api.Step{{Index: 0, Mechanism: "fake_cap"}, {Index: 1, Mechanism: "fake_apply"}}}
				res, err := f.e.Run(f.ctx, tr, txn, false)
				if err != nil {
					t.Fatal(err)
				}
				cause := returnedCause
				if nilResult {
					cause = nilCause
				}
				out := applyOutcome{Status: res.Status, HostUnchanged: res.HostUnchanged,
					RollbackCalls:   map[string]int{"fake_cap": f.handlers["fake_cap"].RollbackCalls, "fake_apply": h.RollbackCalls},
					ErrorNamesCause: res.Error != nil && strings.Contains(res.Error.Error(), cause)}
				for _, s := range res.Steps {
					s.Detail = strings.ReplaceAll(s.Detail, cause, "<cause>")
					out.Steps = append(out.Steps, s)
				}
				for _, r := range res.RollbackResults {
					r.Detail = strings.ReplaceAll(r.Detail, cause, "<cause>")
					out.RollbackResults = append(out.RollbackResults, r)
				}
				r, err := f.s.LoadResolution(f.ctx, txn.ID)
				if err != nil {
					t.Fatal(err)
				}
				if r != nil {
					r.DeadmanFiresAt = time.Time{}
				}
				out.Resolution = r
				return res, out
			}

			res, got := run(true)
			if res.Status == api.StatusCommitted {
				t.Fatalf("a run whose Apply returned no result and no error committed: %+v", res.Steps)
			}
			if len(res.Steps) != 2 || res.Steps[1].Success || !strings.Contains(res.Steps[1].Detail, nilCause) {
				t.Errorf("the step does not read failed with its cause: %+v", res.Steps)
			}
			if rolledBack := res.Status == api.StatusRolledBack; rolledBack != tc.rolledBack {
				t.Errorf("status %s, want rolled back %v", res.Status, tc.rolledBack)
			}
			if got.ErrorNamesCause == tc.rolledBack {
				t.Errorf("the transaction's error names the cause %v at status %s: %v", got.ErrorNamesCause, res.Status, res.Error)
			}
			t.Logf("no result and no error: %s HostUnchanged=%v steps=%+v rollbacks=%+v calls=%v resolution=%+v error=%v",
				got.Status, got.HostUnchanged, got.Steps, got.RollbackResults, got.RollbackCalls, got.Resolution, res.Error)
			_, base := run(false)
			if !reflect.DeepEqual(got, base) {
				t.Errorf("no result and no error is not handled as a returned error:\n nil result: %+v\n error:      %+v", got, base)
			}
		})
	}
}
