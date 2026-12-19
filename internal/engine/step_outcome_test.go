package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
	"github.com/Hanalyx/kensa/internal/store"
)

// observing is a fake transport that observes its calls, as ssh and the
// agent client do.
type observing struct{ *FakeTransport }

func (observing) BeginTransactionCall(ctx context.Context) (context.Context, func() (bool, error)) {
	return completion.Begin(ctx)
}

// scripted is a rollback handler whose calls the transport marks as
// listed (ack, unknown or refused), and which then answers as set.
type scripted struct {
	*FakeHandler
	calls  []string
	result *api.RollbackResult
	err    error
}

func (h *scripted) Rollback(ctx context.Context, _ api.Transport, _ *api.PreState) (*api.RollbackResult, error) {
	for _, c := range h.calls {
		switch c {
		case "ack":
			completion.Acknowledge(ctx)
		case "unknown":
			completion.Unknown(ctx, errors.New("ssh: exit 255"))
		case "refused":
			completion.NotSent(ctx, errors.New("ssh: transport is closed"))
		}
	}
	return h.result, h.err
}

// qualifiedFail is an Apply that ran, was acknowledged and failed, on a
// handler that can restore a failed Apply, and whose compensation is
// acknowledged and restores: it leaves nothing pending or unrestorable.
type qualifiedFail struct{ *FakeHandler }

func (*qualifiedFail) RestoresFailedApply() bool { return true }
func (*qualifiedFail) Apply(ctx context.Context, _ api.Transport, _ api.Params, _ *api.PreState) (*api.StepResult, error) {
	completion.Acknowledge(ctx)
	return &api.StepResult{Success: false, Detail: "apply failed"}, nil
}
func (*qualifiedFail) Rollback(ctx context.Context, _ api.Transport, _ *api.PreState) (*api.RollbackResult, error) {
	completion.Acknowledge(ctx)
	return &api.RollbackResult{Success: true}, nil
}

// What became of one step's inverse follows what reached the host: a step
// none of whose calls left the controller is not sent, one whose answer was
// lost is unknown, and one that ran and did not restore is failed. A
// success from an inverse that had a call refused is not restored. An
// error from a transport that does not observe its calls is unknown. An
// error after a refused call keeps the error as its detail, and reads
// failed when another call ran.
//
// @spec engine-transaction
// @ac AC-58
func TestEachRollbackStepIsClassedByWhatReachedTheHost(t *testing.T) {
	t.Run("engine-transaction/AC-58", func(t *testing.T) {})
	ok := &api.RollbackResult{Success: true}
	no := &api.RollbackResult{Success: false, Detail: "restore exited 1"}
	boom := errors.New("handler: restore failed")
	for _, tc := range []struct {
		name       string
		calls      []string
		result     *api.RollbackResult
		err        error
		unobserved bool
		want       rollbackoutcome.Class
		success    bool
		detail     string // the result's detail, when set
	}{
		{"every call refused, then an error", []string{"refused"}, nil, boom, false, rollbackoutcome.NotSent, false, boom.Error()},
		{"a call ran, a later one refused, then an error", []string{"ack", "refused"}, nil, boom, false, rollbackoutcome.Failed, false, boom.Error()},
		{"every call refused, then success", []string{"refused"}, ok, nil, false, rollbackoutcome.NotSent, false, ""},
		{"a call ran, a later one refused, then success", []string{"ack", "refused"}, ok, nil, false, rollbackoutcome.Failed, false, ""},
		{"a call ran, then an error", []string{"ack"}, nil, boom, false, rollbackoutcome.Failed, false, ""},
		{"no call, then an error", nil, nil, boom, false, rollbackoutcome.NotSent, false, ""},
		{"no call, then not restored", nil, no, nil, false, rollbackoutcome.NotSent, false, ""},
		{"a call ran, then not restored", []string{"ack"}, no, nil, false, rollbackoutcome.Failed, false, ""},
		{"an answer lost", []string{"ack", "unknown"}, ok, nil, false, rollbackoutcome.Unknown, false, ""},
		{"an error from a transport that does not observe its calls", nil, nil, boom, true, rollbackoutcome.Unknown, false, ""},
		{"no result and no error", []string{"ack"}, nil, nil, false, rollbackoutcome.Failed, false, ""},
		{"restored", []string{"ack"}, ok, nil, false, rollbackoutcome.Restored, true, ""},
		{"partial", []string{"ack"}, &api.RollbackResult{PartialRestore: true, Detail: "left"}, nil, false, rollbackoutcome.Partial, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGateFixture(t)
			h := &scripted{FakeHandler: &FakeHandler{HandlerName: "fake_scripted", IsCapturable: true}}
			f.e.registry.Register(h)
			rec := f.commit(t, "web1", "fake_scripted")
			h.calls, h.result, h.err = tc.calls, tc.result, tc.err
			var tr api.Transport = observing{NewFakeTransport()}
			if tc.unobserved {
				tr = NewFakeTransport()
			}
			ctx, report := rollbackoutcome.Begin(f.ctx)
			res, err := f.e.RollbackTransaction(ctx, tr, rec)
			if err != nil {
				t.Fatal(err)
			}
			steps := report.Steps()
			if len(steps) != 1 || steps[0].Class != tc.want || steps[0].Index != 0 || steps[0].Mechanism != "fake_scripted" {
				t.Fatalf("steps %+v, want one %s", steps, tc.want)
			}
			if res.Success != tc.success {
				t.Errorf("result %+v, want success %v", res, tc.success)
			}
			if tc.detail != "" && res.Detail != tc.detail {
				t.Errorf("detail %q, want %q", res.Detail, tc.detail)
			}
		})
	}
}

// A manual rollback returns its worst step: a lost answer outranks a step
// that ran and failed, which outranks one not sent, whatever order they ran
// in. Every step is in the report.
//
// @spec engine-transaction
// @ac AC-58
func TestAManualRollbackReturnsItsWorstStep(t *testing.T) {
	t.Run("engine-transaction/AC-58", func(t *testing.T) {})
	f := newGateFixture(t)
	mk := func(name string) *scripted {
		h := &scripted{FakeHandler: &FakeHandler{HandlerName: name, IsCapturable: true}}
		f.e.registry.Register(h)
		return h
	}
	a, b, c := mk("fake_a"), mk("fake_b"), mk("fake_c")
	rec := f.commit(t, "web1", "fake_a", "fake_b", "fake_c")
	a.calls, a.err = []string{"refused"}, errors.New("closed")
	b.calls, b.result = []string{"ack", "unknown"}, &api.RollbackResult{Success: true}
	c.calls, c.result = []string{"ack"}, &api.RollbackResult{Success: false, Detail: "c failed"}
	ctx, report := rollbackoutcome.Begin(f.ctx)
	res, err := f.e.RollbackTransaction(ctx, observing{NewFakeTransport()}, rec)
	if err != nil {
		t.Fatal(err)
	}
	if res.StepIndex != 1 || res.Mechanism != "fake_b" {
		t.Errorf("returned %+v, want the step whose answer was lost", res)
	}
	got := map[string]rollbackoutcome.Class{}
	for _, st := range report.Steps() {
		got[st.Mechanism] = st.Class
	}
	want := map[string]rollbackoutcome.Class{"fake_a": rollbackoutcome.NotSent, "fake_b": rollbackoutcome.Unknown, "fake_c": rollbackoutcome.Failed}
	for m, w := range want {
		if got[m] != w {
			t.Errorf("%s: %s, want %s (all %+v)", m, got[m], w, got)
		}
	}
}

// The safety record after a compensation the transport refused before
// sending, or whose answer was lost, in the rollback after a failed Apply:
// its quiescence and work-quiescence flags, and that the step is pending.
// With a deadman armed, a manual rollback is refused before the
// quiescence is acknowledged and restores the step after it.
func TestTheSafetyRecordAfterARefusedOrLostCompensation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		calls      []string
		armed      bool
		quiescence bool // QuiescenceUnknown
		work       bool // WorkQuiescenceUnknown
	}{
		{"refused", []string{"refused"}, false, false, false},
		{"answer lost", []string{"ack", "unknown"}, false, true, true},
		{"refused, deadman armed", []string{"refused"}, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGateFixture(t, "fake_fail")
			f.handlers["fake_fail"].ApplyResult = &api.StepResult{Success: false, Detail: "apply failed"}
			h := &scripted{FakeHandler: &FakeHandler{HandlerName: "fake_scripted", IsCapturable: true,
				CapturePreState: &api.PreState{Data: map[string]interface{}{"before": true}}}, calls: tc.calls, err: errors.New("closed")}
			f.e.registry.Register(h)
			if tc.armed {
				f.e = New(WithStore(f.s), WithRegistry(f.e.registry), WithDeadman(&retainedFailureTimer{}))
			}
			txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: "rule-inline", Transactional: true, StartedAt: time.Now().UTC(),
				Steps: []api.Step{{Index: 0, Mechanism: "fake_scripted", Params: api.Params{"name": "x"}}, {Index: 1, Mechanism: "fake_fail", Params: api.Params{"name": "y"}}}}
			var res *api.TransactionResult
			if tc.armed {
				// Run arms only for a control-channel mechanism; arm here
				// as the existing retained-timer tests do. The failing
				// step is compensated and restored, so the refused step is
				// the only reason left to keep the timer.
				f.e.registry.Register(&qualifiedFail{&FakeHandler{HandlerName: "fake_qualified_fail", IsCapturable: true,
					CapturePreState: &api.PreState{Data: map[string]interface{}{"before": true}}}})
				txn.Steps[1].Mechanism = "fake_qualified_fail"
				// A kept journal holds each step's parameters; the manual
				// rollback reads the steps back with them.
				pre := []api.PreState{
					{StepIndex: 0, Mechanism: "fake_scripted", Capturable: true, Data: map[string]interface{}{"before": true}},
					{StepIndex: 1, Mechanism: "fake_qualified_fail", Capturable: true, Data: map[string]interface{}{"before": true}},
				}
				if err := f.e.prepare(f.ctx, txn, pre, store.HostKeys{}, nil); err != nil {
					t.Fatal(err)
				}
				res = f.e.executePrepared(f.e.withExecution(f.ctx, txn), observing{NewFakeTransport()}, txn, txn.StartedAt, pre, true, nil)
				// A retained timer lists every captured step as pending, so
				// the failing step's restore shows only as nothing
				// unrestorable.
				if marker, err := f.s.LoadResolution(f.ctx, txn.ID); err != nil || marker == nil || len(marker.DeadmanLegs) == 0 || marker.Unrestorable {
					t.Fatalf("fixture: want a retained deadman leg and nothing unrestorable: %+v %v", marker, err)
				}
			} else {
				var err error
				if res, err = f.e.Run(f.ctx, observing{NewFakeTransport()}, txn, false); err != nil {
					t.Fatal(err)
				}
			}
			attempted := false
			for _, r := range res.RollbackResults {
				if r.StepIndex == 0 {
					attempted = !r.Success
				}
			}
			if !attempted {
				t.Fatalf("fixture: the compensation was not attempted or reads restored: %+v", res.RollbackResults)
			}
			marker, err := f.s.LoadResolution(f.ctx, txn.ID)
			if err != nil {
				t.Fatal(err)
			}
			if marker.QuiescenceUnknown != tc.quiescence || marker.WorkQuiescenceUnknown != tc.work {
				t.Errorf("quiescence unknown = %v, work quiescence unknown = %v, want %v and %v: %+v",
					marker.QuiescenceUnknown, marker.WorkQuiescenceUnknown, tc.quiescence, tc.work, marker)
			}
			pending := false
			for _, i := range marker.Pending {
				pending = pending || i == 0
			}
			if !pending {
				t.Errorf("step 0 is not pending: %+v", marker)
			}
			if !tc.armed {
				return
			}
			record, err := f.s.Get(f.ctx, txn.ID)
			if err != nil {
				t.Fatal(err)
			}
			h.calls, h.result, h.err = []string{"ack"}, &api.RollbackResult{Success: true}, nil
			if rr, err := f.e.RollbackTransaction(f.ctx, observing{NewFakeTransport()}, record); err == nil && rr != nil && rr.Success {
				t.Fatalf("a manual rollback restored before the acknowledgment: %+v", rr)
			}
			if err := f.s.AcknowledgeQuiescence(f.ctx, txn.ID, txn.HostID); err != nil {
				t.Fatal(err)
			}
			if rr, err := f.e.RollbackTransaction(f.ctx, observing{NewFakeTransport()}, record); err != nil || rr == nil || !rr.Success {
				t.Fatalf("after the acknowledgment the manual rollback did not restore the step: %+v %v", rr, err)
			}
		})
	}
}
