package engine_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/systemd"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/servicedbus"
	"github.com/Hanalyx/kensa/internal/handlers/servicedisabled"
)

// A transaction whose captured prior state its mechanism's rollback cannot
// restore is refused at capture, before any change: nothing is applied, the
// result is errored with the host unchanged, and the error says so. A
// restorable prior state goes on to apply.
//
// @spec engine-transaction
// @ac AC-73
func TestAnUnrestorablePriorStateIsRefusedBeforeAnyChange(t *testing.T) {
	ctx := context.Background()
	run := func(t *testing.T, enabled, active string) (*api.TransactionResult, *servicedbus.FakeTransport) {
		t.Helper()
		f := newCancellationFixture(t)
		reg := handler.NewRegistry()
		reg.Register(servicedisabled.New())
		e := engine.New(engine.WithStore(f.store), engine.WithRegistry(reg))
		tr := servicedbus.NewFake()
		tr.Resp["unit-state"] = &systemd.Response{UnitState: &systemd.UnitState{UnitFileState: enabled, ActiveState: active}}
		txn := &api.Transaction{ID: uuid.New(), RuleID: "r", HostID: "h", Transactional: true,
			Steps: []api.Step{{Index: 0, Mechanism: "service_disabled", Params: api.Params{"name": "unit-under-test"}}}}
		r, err := e.Run(ctx, tr, txn, false)
		if err != nil {
			t.Fatal(err)
		}
		return r, tr
	}
	disabled := func(tr *servicedbus.FakeTransport) bool {
		for _, c := range tr.Calls {
			if c == "disable" {
				return true
			}
		}
		return false
	}
	for _, c := range []struct{ enabled, active string }{{"indirect", "active"}, {"enabled-runtime", "active"}, {"enabled", "activating"}} {
		t.Run("engine-transaction/AC-73/a unit "+c.enabled+" and "+c.active+" is refused before any change", func(t *testing.T) {
			r, tr := run(t, c.enabled, c.active)
			if r.Status != api.StatusErrored || !r.HostUnchanged || len(r.Steps) != 0 {
				t.Fatalf("status=%s unchanged=%v steps=%d, want errored, true and no step", r.Status, r.HostUnchanged, len(r.Steps))
			}
			if !errors.Is(r.Error, handler.ErrNotRestorable) {
				t.Fatalf("error %v does not say the prior state cannot be restored", r.Error)
			}
			if disabled(tr) {
				t.Fatalf("the unit was disabled despite the refusal: calls %v", tr.Calls)
			}
		})
	}
	t.Run("engine-transaction/AC-73/a unit enabled and active goes on to apply", func(t *testing.T) {
		r, tr := run(t, "enabled", "active")
		if errors.Is(r.Error, handler.ErrNotRestorable) || !disabled(tr) {
			t.Fatalf("a restorable unit was not applied: status=%s err=%v calls=%v", r.Status, r.Error, tr.Calls)
		}
	})
}

// unitSequence answers each unit-state read with the next state in states,
// repeating the last: the capture reads the first, the read-back after the
// rollback the second.
type unitSequence struct {
	*servicedbus.FakeTransport
	states []systemd.UnitState
	reads  int
}

func (u *unitSequence) UnitState(_ context.Context, _ string) (*systemd.Response, error) {
	i := u.reads
	if i >= len(u.states) {
		i = len(u.states) - 1
	}
	u.reads++
	s := u.states[i]
	return &systemd.Response{UnitState: &s}, nil
}

// A service step's inline rollback is judged on the running axis: a unit
// that read back stopped where it was failed, or starting where it was
// active, is restored; a unit left stopped where it was running is not,
// and the unit-file state is still compared exactly.
//
// @spec engine-transaction
// @ac AC-75
func TestAServiceRollbackIsJudgedOnTheRunningAxis(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name      string
		pre, post systemd.UnitState
		restored  bool
	}{
		{"failed read back inactive is restored", systemd.UnitState{UnitFileState: "enabled", ActiveState: "failed"}, systemd.UnitState{UnitFileState: "enabled", ActiveState: "inactive"}, true},
		{"active read back activating is restored", systemd.UnitState{UnitFileState: "enabled", ActiveState: "active"}, systemd.UnitState{UnitFileState: "enabled", ActiveState: "activating"}, true},
		{"active left stopped is not restored", systemd.UnitState{UnitFileState: "enabled", ActiveState: "active"}, systemd.UnitState{UnitFileState: "enabled", ActiveState: "inactive"}, false},
		{"enabled read back disabled is not restored", systemd.UnitState{UnitFileState: "enabled", ActiveState: "failed"}, systemd.UnitState{UnitFileState: "disabled", ActiveState: "inactive"}, false},
	}
	for _, c := range cases {
		t.Run("engine-transaction/AC-75/"+c.name, func(t *testing.T) {
			f := newCancellationFixture(t)
			reg := handler.NewRegistry()
			reg.Register(servicedisabled.New())
			e := engine.New(engine.WithStore(f.store), engine.WithRegistry(reg), engine.WithForceValidateFail())
			tr := &unitSequence{FakeTransport: servicedbus.NewFake(), states: []systemd.UnitState{c.pre, c.post}}
			txn := &api.Transaction{ID: uuid.New(), RuleID: "r", HostID: "h", Transactional: true,
				Steps: []api.Step{{Index: 0, Mechanism: "service_disabled", Params: api.Params{"name": "unit-under-test"}}}}
			r, err := e.Run(ctx, tr, txn, false)
			if err != nil {
				t.Fatal(err)
			}
			if tr.reads < 2 {
				t.Fatalf("the unit state was read %d times; the read-back never ran", tr.reads)
			}
			if c.restored && (r.Status != api.StatusRolledBack || !r.HostUnchanged) {
				t.Fatalf("status=%s unchanged=%v err=%v, want rolled_back and true", r.Status, r.HostUnchanged, r.Error)
			}
			if !c.restored && (r.Status != api.StatusRollbackFailed || r.HostUnchanged || len(r.RollbackResults) != 1 || r.RollbackResults[0].Success) {
				t.Fatalf("status=%s unchanged=%v results=%+v, want rollback_failed, false and a failed step", r.Status, r.HostUnchanged, r.RollbackResults)
			}
		})
	}
}
