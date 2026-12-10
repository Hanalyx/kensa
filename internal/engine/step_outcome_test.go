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

// A compensation the transport refused before sending, in the rollback
// after a failed Apply, adds no uncertainty: no unknown quiescence is
// recorded, and the step stays pending, so a later rollback runs it. A
// compensation whose answer was lost still records unknown quiescence.
//
// @spec engine-transaction
// @ac AC-58
func TestARefusedCompensationRecordsNoUnknownQuiescence(t *testing.T) {
	t.Run("engine-transaction/AC-58", func(t *testing.T) {})
	for _, tc := range []struct {
		name    string
		calls   []string
		unknown bool
	}{
		{"refused", []string{"refused"}, false},
		{"answer lost", []string{"ack", "unknown"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGateFixture(t, "fake_fail")
			f.handlers["fake_fail"].ApplyResult = &api.StepResult{Success: false, Detail: "apply failed"}
			h := &scripted{FakeHandler: &FakeHandler{HandlerName: "fake_scripted", IsCapturable: true}, calls: tc.calls, err: errors.New("closed")}
			f.e.registry.Register(h)
			txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: "rule-inline", Transactional: true, StartedAt: time.Now().UTC(),
				Steps: []api.Step{{Index: 0, Mechanism: "fake_scripted"}, {Index: 1, Mechanism: "fake_fail"}}}
			res, err := f.e.Run(f.ctx, observing{NewFakeTransport()}, txn, false)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.RollbackResults) == 0 || res.RollbackResults[0].Success {
				t.Fatalf("fixture: the compensation was not attempted or reads restored: %+v", res.RollbackResults)
			}
			marker, err := f.s.LoadResolution(f.ctx, txn.ID)
			if err != nil {
				t.Fatal(err)
			}
			if marker.WorkQuiescenceUnknown != tc.unknown {
				t.Errorf("work quiescence unknown = %v, want %v: %+v", marker.WorkQuiescenceUnknown, tc.unknown, marker)
			}
			pending := false
			for _, i := range marker.Pending {
				pending = pending || i == 0
			}
			if !pending {
				t.Errorf("the step whose compensation was refused is not pending: %+v", marker)
			}
		})
	}
}
