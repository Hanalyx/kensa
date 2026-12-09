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

var errInjectedRead = errors.New("injected: the store read failed")

type unreadableUnfinishedStore struct{ *store.SQLite }

func (unreadableUnfinishedStore) UnfinishedOn(context.Context, []string, uuid.UUID) ([]store.Unfinished, error) {
	return nil, errInjectedRead
}

type heldFixture struct {
	ctx context.Context
	s   *store.SQLite
	h   *FakeHandler
	reg *handler.Registry
}

func newHeldFixture(t *testing.T) *heldFixture {
	t.Helper()
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	f := &heldFixture{ctx: ctx, s: s, h: &FakeHandler{HandlerName: "owned", IsCapturable: true}, reg: handler.NewRegistry()}
	f.reg.Register(f.h)
	f.reg.Register(&FakeHandler{HandlerName: "service_enabled", IsCapturable: true})
	return f
}

func (f *heldFixture) txn(host string, mech string) *api.Transaction {
	return &api.Transaction{ID: uuid.New(), HostID: host, RuleID: "r-" + mech, Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: mech}}}
}

// prepared leaves a transaction on host "h" prepared and never finished,
// as an interrupted run leaves it.
func (f *heldFixture) prepared(t *testing.T, e *Engine) uuid.UUID {
	t.Helper()
	txn := f.txn("h", f.h.Name())
	if err := e.prepare(f.ctx, txn, []api.PreState{{StepIndex: 0, Mechanism: f.h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}}}, nil, FakeObservedIdentity(FakeTargetIdentity)); err != nil {
		t.Fatal(err)
	}
	return txn.ID
}

// held checks that err is a hold refusal of kind, with holders, through
// errors.Is and errors.As, and that its Detail is the refusal's own text.
func held(t *testing.T, err error, kind api.HoldKind, holders ...uuid.UUID) {
	t.Helper()
	if !errors.Is(err, api.ErrHostHeld) {
		t.Fatalf("errors.Is(err, api.ErrHostHeld) is false for %v", err)
	}
	var h *api.HostHeldError
	if !errors.As(err, &h) || h == nil {
		t.Fatalf("errors.As(err, *api.HostHeldError) is false for %v", err)
	}
	if h.Kind != kind || h.Detail == "" || !strings.Contains(err.Error(), h.Detail) {
		t.Fatalf("held: kind %q detail %q, want kind %q and the refusal's text, in %v", h.Kind, h.Detail, kind, err)
	}
	if len(h.Holders) != len(holders) {
		t.Fatalf("holders %+v, want %v", h.Holders, holders)
	}
	for i, id := range holders {
		if h.Holders[i].TransactionID != id || h.Holders[i].Host != "h" {
			t.Fatalf("holder %d is %+v, want %s on host h", i, h.Holders[i], id)
		}
	}
}

// Each kind of hold reaches a library caller on TransactionResult.Error
// with errors.Is(err, api.ErrHostHeld) and errors.As to *api.HostHeldError,
// naming its holders; the status stays errored, and nothing runs. A store
// read that fails is the check-failed kind and still unwraps to the store
// error.
//
// @spec pkg-held-host-integration
// @ac AC-09
func TestEveryHoldReachesTheCallerAsAHostHeldError(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-09")
	t.Run("unfinished", func(t *testing.T) {
		f := newHeldFixture(t)
		e := New(WithStore(f.s), WithRegistry(f.reg))
		holder := f.prepared(t, e)
		r, _ := e.Run(f.ctx, NewFakeTransport(), f.txn("h", f.h.Name()), false)
		if r == nil || r.Status != api.StatusErrored {
			t.Fatalf("new work beside an unfinished transaction: %+v", r)
		}
		held(t, r.Error, api.HoldUnfinished, holder)
		if f.h.ApplyCalls != 0 {
			t.Fatal("work ran on a held host")
		}
	})
	t.Run("retained deadman", func(t *testing.T) {
		f := newHeldFixture(t)
		e := New(WithStore(f.s), WithRegistry(f.reg), WithDeadman(&recordedTimer{}))
		holder := f.prepared(t, e)
		if err := f.s.RecordDeadman(f.ctx, holder, []store.DeadmanLeg{{Scheduler: "at", JobID: "42", Marker: "/m"}}, time.Time{}); err != nil {
			t.Fatal(err)
		}
		r, _ := e.Run(f.ctx, NewFakeTransport(), f.txn("h", f.h.Name()), false)
		if r == nil || r.Status != api.StatusErrored {
			t.Fatalf("new work beside retained deadman work: %+v", r)
		}
		held(t, r.Error, api.HoldRetainedDeadman, holder)
	})
	t.Run("missing arm host", func(t *testing.T) {
		f := newHeldFixture(t)
		e := New(WithStore(f.s), WithRegistry(f.reg))
		r, _ := e.Run(f.ctx, NewFakeTransport(), f.txn("", "service_enabled"), false)
		if r == nil || r.Status != api.StatusErrored {
			t.Fatalf("a control-channel run with no host: %+v", r)
		}
		held(t, r.Error, api.HoldMissingArmHost)
		if !errors.Is(r.Error, errMissingArmHost) {
			t.Fatal("the refusal is no longer errMissingArmHost")
		}
	})
	t.Run("check failed", func(t *testing.T) {
		f := newHeldFixture(t)
		e := New(WithStore(unreadableUnfinishedStore{f.s}), WithRegistry(f.reg))
		r, _ := e.Run(f.ctx, NewFakeTransport(), f.txn("h", f.h.Name()), false)
		if r == nil || r.Status != api.StatusErrored {
			t.Fatalf("new work with an unreadable gate: %+v", r)
		}
		held(t, r.Error, api.HoldCheckFailed)
		if !errors.Is(r.Error, errInjectedRead) {
			t.Fatalf("the check-failed hold does not unwrap to the store error: %v", r.Error)
		}
	})
	t.Run("retained deadman check failed", func(t *testing.T) {
		f := newHeldFixture(t)
		e := New(WithStore(unreadableGateStore{f.s}), WithRegistry(f.reg))
		r, _ := e.Run(f.ctx, NewFakeTransport(), f.txn("h", f.h.Name()), false)
		if r == nil || r.Status != api.StatusErrored {
			t.Fatalf("new work with an unreadable deadman gate: %+v", r)
		}
		held(t, r.Error, api.HoldCheckFailed)
	})
}

// A rollback refused because another transaction on the host is unfinished
// is a hold too. A rollback refused under a newer transaction is about
// order and is not a hold.
//
// @spec pkg-held-host-integration
// @ac AC-10
// @ac AC-11
func TestRollbackRefusalsAreHoldsOnlyWhenTheHostIsHeld(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-10\n// @ac AC-11")
	t.Run("pkg-held-host-integration/AC-10", func(t *testing.T) {})
	t.Run("pkg-held-host-integration/AC-11", func(t *testing.T) {})
	t.Run("held by an unfinished transaction", func(t *testing.T) {
		f := newHeldFixture(t)
		e := New(WithStore(f.s), WithRegistry(f.reg))
		older, _ := e.Run(f.ctx, NewFakeTransport(), f.txn("h", f.h.Name()), false)
		if older == nil || older.Status != api.StatusCommitted {
			t.Fatalf("fixture: %+v", older)
		}
		holder := f.prepared(t, e)
		rec, err := f.s.Get(f.ctx, older.TransactionID)
		if err != nil {
			t.Fatal(err)
		}
		res, err := e.RollbackTransaction(f.ctx, NewFakeTransport(), rec)
		if err == nil || res != nil {
			t.Fatalf("rollback beside an unfinished transaction: %+v, %v", res, err)
		}
		held(t, err, api.HoldUnfinished, holder)
	})
	t.Run("under a newer transaction", func(t *testing.T) {
		f := newHeldFixture(t)
		e := New(WithStore(f.s), WithRegistry(f.reg))
		older, _ := e.Run(f.ctx, NewFakeTransport(), f.txn("h", f.h.Name()), false)
		newer, _ := e.Run(f.ctx, NewFakeTransport(), f.txn("h", f.h.Name()), false)
		if older == nil || newer == nil || older.Status != api.StatusCommitted || newer.Status != api.StatusCommitted {
			t.Fatalf("fixture: %+v %+v", older, newer)
		}
		rec, err := f.s.Get(f.ctx, older.TransactionID)
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.RollbackTransaction(f.ctx, NewFakeTransport(), rec)
		var order *NewerTransactionError
		if !errors.As(err, &order) {
			t.Fatalf("rollback under a newer transaction is not the order refusal: %v", err)
		}
		var h *api.HostHeldError
		if errors.Is(err, api.ErrHostHeld) || errors.As(err, &h) {
			t.Fatalf("an order refusal reads as a hold: %v", err)
		}
	})
}

// A route names the store only when the engine was given one other than
// the default: "kensa --db PATH recover", the path quoted for a shell;
// "kensa recover" for no path and for the default path.
//
// @spec pkg-held-host-integration
// @ac AC-12
func TestARouteNamesTheStoreOnlyWhenItIsNotTheDefault(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-12")
	for _, tc := range []struct {
		name string
		opts []Option
		want string
	}{
		{"no store path", nil, "run a plain kensa recover --host h,"},
		{"the default store", []Option{WithStorePath(store.DefaultPath)}, "run a plain kensa recover --host h,"},
		{"another store", []Option{WithStorePath("/srv/kensa logs/it's.db")}, `run a plain kensa --db '/srv/kensa logs/it'\''s.db' recover --host h,`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHeldFixture(t)
			e := New(append([]Option{WithStore(f.s), WithRegistry(f.reg)}, tc.opts...)...)
			f.prepared(t, e)
			r, _ := e.Run(f.ctx, NewFakeTransport(), f.txn("h", f.h.Name()), false)
			if r == nil || r.Error == nil || !strings.Contains(r.Error.Error(), tc.want) {
				t.Fatalf("route: want %q in %v", tc.want, r)
			}
		})
	}
}
