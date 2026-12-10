package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/restoration"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
)

// refusedPartial is a rollback handler of a mechanism that can say only
// running state is left. Its calls are marked as listed (ack or refused);
// it then says only running state is left and returns a partial, whatever
// reached the host. Once healed, it acknowledges one call and restores.
type refusedPartial struct {
	*FakeHandler
	calls  []string
	healed bool
}

func (h *refusedPartial) Rollback(ctx context.Context, _ api.Transport, _ *api.PreState) (*api.RollbackResult, error) {
	h.mu.Lock()
	h.RollbackCalls++
	h.mu.Unlock()
	if h.healed {
		completion.Acknowledge(ctx)
		return &api.RollbackResult{Success: true}, nil
	}
	for _, c := range h.calls {
		switch c {
		case "ack":
			completion.Acknowledge(ctx)
		case "refused":
			completion.NotSent(ctx, errors.New("ssh: transport is closed"))
		}
	}
	restoration.RunningStateOnly(ctx)
	return &api.RollbackResult{Success: false, PartialRestore: true, Detail: "persist file restored; running value not set"}, nil
}

// A partial returned after a rollback call was refused before it was sent
// is not a partial: what the handler says it restored may never have
// reached the host. With every call refused the step is not sent; with a
// call that ran first it is failed. Either way the rollback is not
// reported partial, no runtime-residue outcome is recorded, a rollback of
// an older transaction still waits for it, and a retry of it is not
// refused.
//
// @spec engine-transaction
// @ac AC-58
func TestAPartialAfterARefusedCallIsNotRuntimeResidue(t *testing.T) {
	t.Run("engine-transaction/AC-58", func(t *testing.T) {})
	for _, tc := range []struct {
		name  string
		calls []string
		want  rollbackoutcome.Class
	}{
		{"every call refused", []string{"refused"}, rollbackoutcome.NotSent},
		{"a call ran, a later one refused", []string{"ack", "refused"}, rollbackoutcome.Failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGateFixture(t, "fake_cap")
			h := &refusedPartial{FakeHandler: &FakeHandler{HandlerName: "sysctl_set", IsCapturable: true}, calls: tc.calls}
			f.e.registry.Register(h)
			older := f.commit(t, "web1", "fake_cap")
			newer := f.commit(t, "web1", "sysctl_set")
			tr := observing{NewFakeTransport()}

			ctx, report := rollbackoutcome.Begin(f.ctx)
			res, err := f.e.RollbackTransaction(ctx, tr, newer)
			if err != nil {
				t.Fatal(err)
			}
			steps := report.Steps()
			if len(steps) != 1 || steps[0].Class != tc.want {
				t.Fatalf("steps %+v, want one %s", steps, tc.want)
			}
			if res.Success || res.PartialRestore {
				t.Errorf("the rollback reads success %v, partial %v: %+v", res.Success, res.PartialRestore, res)
			}
			if standing, err := f.s.RuntimeResidueStanding(f.ctx, newer.ID); err != nil || standing {
				t.Errorf("runtime residue recorded = %v (%v), want none", standing, err)
			}

			calls := f.handlers["fake_cap"].RollbackCalls
			_, err = f.e.RollbackTransaction(f.ctx, tr, older)
			var ne *NewerTransactionError
			if !errors.As(err, &ne) || f.handlers["fake_cap"].RollbackCalls != calls {
				t.Errorf("the older rollback did not wait for the newer one: %v", err)
			}

			h.healed = true
			before := h.RollbackCalls
			res, err = f.e.RollbackTransaction(f.ctx, tr, newer)
			if err != nil || !res.Success || h.RollbackCalls != before+1 {
				t.Errorf("a retry of the newer rollback was refused or did not run: %+v, %v", res, err)
			}
		})
	}
}
