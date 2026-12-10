package engine

import (
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
)

// captureOnly is a capturable handler with no rollback.
type captureOnly struct {
	api.Handler
	api.CaptureHandler
}

// oneStepClass runs a manual rollback of rec on a transport that observes
// its calls, and checks that its one step reads want and is not reported
// restored.
func oneStepClass(t *testing.T, f *gateFixture, rec *api.TransactionRecord, mechanism string, want rollbackoutcome.Class) {
	t.Helper()
	ctx, report := rollbackoutcome.Begin(f.ctx)
	res, err := f.e.RollbackTransaction(ctx, observing{NewFakeTransport()}, rec)
	if err != nil {
		t.Fatal(err)
	}
	steps := report.Steps()
	if len(steps) != 1 || steps[0].Class != want || steps[0].Mechanism != mechanism {
		t.Fatalf("steps %+v, want one %s step of %s", steps, want, mechanism)
	}
	if res.Success {
		t.Errorf("result %+v reads restored", res)
	}
}

// A step whose rollback cannot start, because its handler has no rollback
// or no pre-state was captured for it, sent nothing to the host: it is not
// sent.
//
// @spec engine-transaction
// @ac AC-58
func TestARollbackStepThatCannotStartIsNotSent(t *testing.T) {
	t.Run("engine-transaction/AC-58", func(t *testing.T) {})
	t.Run("no rollback handler", func(t *testing.T) {
		f := newGateFixture(t)
		h := &FakeHandler{HandlerName: "fake_capture_only", IsCapturable: true}
		f.e.registry.Register(captureOnly{h, h})
		rec := f.commit(t, "web1", "fake_capture_only")
		oneStepClass(t, f, rec, "fake_capture_only", rollbackoutcome.NotSent)
	})
	t.Run("no pre-state", func(t *testing.T) {
		f := newGateFixture(t, "fake_a")
		rec := f.commit(t, "web1", "fake_a")
		rec.PreStates = nil
		oneStepClass(t, f, rec, "fake_a", rollbackoutcome.NotSent)
	})
}

// A partial reads files restored, running state pending only when its
// handler said only running state is left and its mechanism is one that
// can say so. Otherwise it is partly restored.
//
// @spec engine-transaction
// @ac AC-58
func TestOnlyAMechanismThatCanSayItReadsRunningStatePending(t *testing.T) {
	t.Run("engine-transaction/AC-58", func(t *testing.T) {})
	for _, tc := range []struct {
		name      string
		mechanism string
		running   bool
		want      rollbackoutcome.Class
	}{
		{"a runtime mechanism that said only running state is left", "sysctl_set", true, rollbackoutcome.RuntimePending},
		{"a runtime mechanism that did not say so", "sysctl_set", false, rollbackoutcome.Partial},
		{"another mechanism that said so", "fake_partial", true, rollbackoutcome.Partial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGateFixture(t, tc.mechanism)
			h := f.handlers[tc.mechanism]
			rec := f.commit(t, "web1", tc.mechanism)
			h.RollbackResult = &api.RollbackResult{PartialRestore: true, Detail: "running state left"}
			h.RollbackRunningStateOnly = tc.running
			oneStepClass(t, f, rec, tc.mechanism, tc.want)
		})
	}
}
