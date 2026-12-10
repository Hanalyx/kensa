package engine

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// clearFailingStore fails only the write that clears a retained deadman
// record.
type clearFailingStore struct{ *store.SQLite }

// preGateStore hides the admission gate: the engine falls back to the
// unguarded PREPARE, as a store shared with a process of a build without
// the gate would let it. It is the only way two transactions on one host
// reach the arm together, so it reaches the post-arm check that remains as
// a defense.
type preGateStore struct{ clearFailingStore }

func (preGateStore) PrepareAdmitted() {}
func (preGateStore) UnfinishedOn()    {}

func (clearFailingStore) ClearDeadman(context.Context, uuid.UUID) error {
	return errors.New("injected: clear retained deadman failed")
}

func runOwned(t *testing.T, e *Engine, h *FakeHandler, host string) (*api.Transaction, *api.TransactionResult) {
	t.Helper()
	ctx := context.Background()
	txn := &api.Transaction{ID: uuid.New(), HostID: host, RuleID: "clear", Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
	pre := []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}}}
	if err := e.prepare(ctx, txn, pre, store.HostKeys{}, nil); err != nil {
		t.Fatal(err)
	}
	return txn, e.executePrepared(e.withExecution(ctx, txn), NewFakeTransport(), txn, txn.StartedAt, pre, true, nil)
}

// A confirmed cancel whose record cannot then be cleared keeps the change:
// nothing is reverted in the deadman's name. The record stays, unresolved,
// so later work on the host is refused until it is acknowledged, and the
// run reports the error.
//
// @spec engine-transaction
// @ac AC-51
func TestAConfirmedCancelWhoseRecordCannotBeClearedKeepsTheChange(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-51")
	ctx := context.Background()
	setup := func(t *testing.T) (*store.SQLite, *FakeHandler, *handler.Registry, *Engine) {
		s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		h := &FakeHandler{HandlerName: "owned", IsCapturable: true}
		reg := handler.NewRegistry()
		reg.Register(h)
		return s, h, reg, New(WithStore(clearFailingStore{s}), WithRegistry(reg), WithDeadman(&retainedFailureTimer{}))
	}
	t.Run("the commit path", func(t *testing.T) {
		s, h, _, e := setup(t)
		txn, result := runOwned(t, e, h, "h")
		if result.Status != api.StatusCommitted || h.RollbackCalls != 0 || len(result.RollbackResults) != 0 {
			t.Fatalf("the change was not kept: status=%s rollbacks=%d results=%+v", result.Status, h.RollbackCalls, result.RollbackResults)
		}
		if result.Error == nil || !strings.Contains(result.Error.Error(), "clear retained deadman failed") {
			t.Fatalf("the failed clear was not reported: %v", result.Error)
		}
		m, err := s.LoadResolution(ctx, txn.ID)
		if err != nil || m == nil {
			t.Fatalf("resolution: %+v, %v", m, err)
		}
		if m.Resolved || len(m.DeadmanLegs) == 0 || len(m.Pending) != 0 || m.QuiescenceUnknown {
			t.Fatalf("the record is not kept fail-closed with nothing pending: %+v", m)
		}
		if refusal := e.retainedDeadmanRefusal(ctx, store.HostNames("h"), uuid.New(), nil); refusal == nil {
			t.Fatal("later work on the host is admitted past the uncleared record")
		}
		if err := s.AcknowledgeQuiescence(ctx, txn.ID, "h"); err != nil {
			t.Fatalf("the uncleared record cannot be acknowledged: %v", err)
		}
	})
	t.Run("a refusal before Apply", func(t *testing.T) {
		s, h, reg, e := setup(t)
		blocker := &retainedFailureTimer{cancelErr: errors.New("completion unknown")}
		runOwned(t, New(WithStore(clearFailingStore{s}), WithRegistry(reg), WithDeadman(blocker)), h, "h")
		applied := h.ApplyCalls
		captured := h.CaptureCalls
		// The second run is refused before capture: the retained-work gate
		// sees the first one's legs, and the admission gate stands behind it.
		gated, err := e.Run(ctx, NewFakeTransport(), &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "clear", Transactional: true,
			Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}, false)
		if err != nil || gated.Error == nil || !(strings.Contains(gated.Error.Error(), "retained deadman work") || strings.Contains(gated.Error.Error(), "unfinished transaction")) ||
			!gated.HostUnchanged || h.ApplyCalls != applied || h.CaptureCalls != captured {
			t.Fatalf("the second run was not refused before capture: %v %v apply=%d/%d capture=%d/%d", gated.Error, err, h.ApplyCalls, applied, h.CaptureCalls, captured)
		}
		// Without the gate, the second arms and its post-arm check refuses.
		txn, refused := runOwned(t, New(WithStore(preGateStore{clearFailingStore{s}}), WithRegistry(reg), WithDeadman(&retainedFailureTimer{})), h, "h")
		if refused.Status != api.StatusErrored || !refused.HostUnchanged || h.ApplyCalls != applied {
			t.Fatalf("the run was not refused before Apply: %+v", refused)
		}
		if refused.Error == nil || !strings.Contains(refused.Error.Error(), "clear retained deadman failed") {
			t.Fatalf("the failed clear was not reported: %v", refused.Error)
		}
		m, err := s.LoadResolution(ctx, txn.ID)
		if err != nil || m == nil || m.Resolved || len(m.DeadmanLegs) == 0 {
			t.Fatalf("the refused run's uncleared record was resolved: %+v, %v", m, err)
		}
	})
}

// recordFailingStore also fails the write of the arming record.
type recordFailingStore struct{ clearFailingStore }

func (recordFailingStore) RecordDeadman(context.Context, uuid.UUID, []store.DeadmanLeg, time.Time) error {
	return errors.New("injected: record retained deadman failed")
}

// Where no timer can fire, a failed clear does not keep the row: the arm
// set no timer (inert), the scheduler refused before scheduling, or the
// arming record failed before any arm. The run errors before Apply and the
// row resolves.
//
// @spec engine-transaction
// @ac AC-51
func TestAFailedClearWithNoTimerResolvesTheRow(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-51")
	ctx := context.Background()
	for _, c := range []struct {
		name  string
		timer DeadmanArmer
		wrap  func(*store.SQLite) Store
	}{
		{"an inert arm", inertStateTimer{}, func(s *store.SQLite) Store { return clearFailingStore{s} }},
		{"a scheduler refusal before scheduling", failedArmTimer{nearExpiryTimer: &nearExpiryTimer{}}, func(s *store.SQLite) Store { return clearFailingStore{s} }},
		{"a failed arming record", &retainedFailureTimer{}, func(s *store.SQLite) Store { return recordFailingStore{clearFailingStore{s}} }},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			h := &FakeHandler{HandlerName: "owned", IsCapturable: true}
			reg := handler.NewRegistry()
			reg.Register(h)
			txn, result := runOwned(t, New(WithStore(c.wrap(s)), WithRegistry(reg), WithDeadman(c.timer)), h, "h")
			if result.Status != api.StatusErrored || !result.HostUnchanged || h.ApplyCalls != 0 {
				t.Fatalf("not an error before Apply: %+v applies=%d", result, h.ApplyCalls)
			}
			m, err := s.LoadResolution(ctx, txn.ID)
			if err != nil || m == nil {
				t.Fatalf("resolution: %+v, %v", m, err)
			}
			if !m.Resolved || len(m.DeadmanLegs) != 0 {
				t.Fatalf("a row with no timer that can fire was not resolved with no legs: %+v", m)
			}
			if got, err := s.RetainedDeadmen(ctx, store.HostNames("h"), uuid.New()); err != nil || len(got) != 0 {
				t.Fatalf("the host is still gated: %+v, %v", got, err)
			}
		})
	}
}

// unconfirmedNoLegsTimer reports an unconfirmed arm and a known state with
// no legs: the state cannot rule out a timer the arm may have set.
type unconfirmedNoLegsTimer struct{}

func (unconfirmedNoLegsTimer) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	return "", 0, unsafeArmFailure{}
}
func (unconfirmedNoLegsTimer) Cancel(context.Context, api.Transport, uuid.UUID) error { return nil }
func (unconfirmedNoLegsTimer) DeadmanState(id uuid.UUID) (store.RetainedDeadman, bool) {
	return store.RetainedDeadman{TransactionID: id}, true
}

// An unconfirmed arm may have set a timer, so its row is never resolved
// as having none, even when the record cannot be cleared or the arm's
// state names no leg: the row stays unresolved with a leg, and the host
// stays gated.
//
// @spec engine-transaction
// @ac AC-51
func TestAnUnconfirmedArmKeepsItsRowWithALeg(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-51")
	ctx := context.Background()
	for _, c := range []struct {
		name      string
		timer     DeadmanArmer
		clearFail bool
	}{
		{"an unconfirmed arm with no state and a failed clear", failedArmTimer{nearExpiryTimer: &nearExpiryTimer{}, unsafe: true}, true},
		{"an unconfirmed arm whose state names no leg and a failed clear", unconfirmedNoLegsTimer{}, true},
		{"an unconfirmed arm whose state names no leg", unconfirmedNoLegsTimer{}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			h := &FakeHandler{HandlerName: "owned", IsCapturable: true}
			reg := handler.NewRegistry()
			reg.Register(h)
			var st Store = s
			if c.clearFail {
				st = clearFailingStore{s}
			}
			txn, result := runOwned(t, New(WithStore(st), WithRegistry(reg), WithDeadman(c.timer)), h, "h")
			if result.Status != api.StatusErrored || h.ApplyCalls != 0 {
				t.Fatalf("not an error before Apply: %+v applies=%d", result, h.ApplyCalls)
			}
			m, err := s.LoadResolution(ctx, txn.ID)
			if err != nil || m == nil {
				t.Fatalf("resolution: %+v, %v", m, err)
			}
			if m.Resolved || len(m.DeadmanLegs) == 0 {
				t.Fatalf("an unconfirmed arm's row is resolved or has no leg: %+v", m)
			}
			if got, err := s.RetainedDeadmen(ctx, store.HostNames("h"), uuid.New()); err != nil || len(got) == 0 {
				t.Fatalf("the host is not gated after an unconfirmed arm: %+v, %v", got, err)
			}
		})
	}
}
