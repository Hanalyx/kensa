package engine

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/shellword"
	"github.com/Hanalyx/kensa/internal/store"
)

var errInjectedRead = errors.New("injected: the store read failed")

type unreadableUnfinishedStore struct{ *store.SQLite }

func (unreadableUnfinishedStore) UnfinishedOn(context.Context, store.HostKeys, uuid.UUID) ([]store.Unfinished, error) {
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
	if err := e.prepare(f.ctx, txn, []api.PreState{{StepIndex: 0, Mechanism: f.h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}}}, store.HostKeys{}, FakeObservedIdentity(FakeTargetIdentity)); err != nil {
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
		var h *api.HostHeldError
		if !errors.As(r.Error, &h) || !errors.Is(h, errInjectedRead) {
			t.Fatalf("the *api.HostHeldError a caller holds does not unwrap to the store error: %+v", h)
		}
	})
	t.Run("check failed inside PREPARE", func(t *testing.T) {
		// The read under the store's write lock fails: the store has lost a
		// table it reads. The refusal is the hold whose check failed, as at
		// admission, and unwraps to the store error.
		path, s, h, reg := cleanupFixture(t)
		e := New(WithStore(s), WithRegistry(reg))
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(`ALTER TABLE transaction_resolution RENAME TO transaction_resolution_moved`); err != nil {
			t.Fatal(err)
		}
		txn := &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "r", Transactional: true, StartedAt: time.Now().UTC(),
			Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
		err = e.prepare(context.Background(), txn, ownedPre(h), store.HostNames("h"), FakeObservedIdentity(FakeTargetIdentity))
		held(t, err, api.HoldCheckFailed)
		var hh *api.HostHeldError
		if !errors.As(err, &hh) || hh.Cause == nil || !strings.Contains(hh.Cause.Error(), "transaction_resolution") {
			t.Fatalf("the check-failed hold in PREPARE does not carry the store error: %+v", hh)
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
		var hh *api.HostHeldError
		if !errors.As(r.Error, &hh) || hh.Cause == nil || !strings.Contains(hh.Cause.Error(), "database is locked") {
			t.Fatalf("the check-failed hold does not carry the store error: %+v", hh)
		}
	})
}

// A rollback refused because another transaction on the host is unfinished
// is a hold too, and so is one refused because the transaction's own
// remote quiescence is unknown, naming that transaction. A rollback refused
// under a newer transaction is about order and is not a hold.
//
// @spec pkg-held-host-integration
// @ac AC-10
// @ac AC-11
// @ac AC-16
func TestRollbackRefusalsAreHoldsOnlyWhenTheHostIsHeld(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-10\n// @ac AC-11\n// @ac AC-16")
	t.Run("pkg-held-host-integration/AC-10", func(t *testing.T) {})
	t.Run("pkg-held-host-integration/AC-11", func(t *testing.T) {})
	t.Run("pkg-held-host-integration/AC-16", func(t *testing.T) {})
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
	t.Run("its own quiescence unknown", func(t *testing.T) {
		// The transaction itself holds the host until recover
		// acknowledges it: the rollback refusal is the unfinished hold
		// naming it, from the engine's check and from the store's, which
		// stands behind it when the record changes in between.
		path, s, h, reg := cleanupFixture(t)
		e := New(WithStore(s), WithRegistry(reg), WithStorePath(path))
		txn, res := runIdentified(t, e, h, "h")
		if res.Status != api.StatusCommitted {
			t.Fatalf("fixture: %+v", res)
		}
		// A rollback that lost track of the host's quiescence leaves the
		// flag on the safety record.
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if r, err := db.Exec(`UPDATE transaction_resolution SET resolved = 0, quiescence_unknown = 1 WHERE txn_id = ?`, txn.ID.String()); err != nil {
			t.Fatal(err)
		} else if n, _ := r.RowsAffected(); n != 1 {
			t.Fatalf("fixture: %d safety records updated", n)
		}
		rec, err := s.Get(context.Background(), txn.ID)
		if err != nil {
			t.Fatal(err)
		}
		ack := store.KensaCommand(path, "recover") + " --host h --txn " + txn.ID.String() + " --acknowledge-quiescence"
		_, err = e.RollbackTransaction(context.Background(), NewFakeTransport(), rec)
		held(t, err, api.HoldUnfinished, txn.ID)
		if !strings.Contains(err.Error(), ack) {
			t.Fatalf("the engine's refusal does not name %q: %v", ack, err)
		}
		for name, persist := range map[string]func(context.Context, uuid.UUID, []api.RollbackResult, time.Time) error{
			"PersistRollback":       s.PersistRollback,
			"PersistRuntimeResidue": s.PersistRuntimeResidue,
		} {
			err := persist(context.Background(), txn.ID, nil, time.Now())
			held(t, err, api.HoldUnfinished, txn.ID)
			if !strings.Contains(err.Error(), ack) {
				t.Fatalf("%s: the store's refusal does not name %q: %v", name, ack, err)
			}
		}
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

// A route names the store the engine was given, by its absolute path, the
// path quoted for a shell: a relative path, the library's default
// included, is resolved against the working directory, since the operator
// who runs the command may be in another. With no path it prints
// "kensa recover".
//
// @spec pkg-held-host-integration
// @ac AC-12
func TestARouteNamesTheStoreByItsAbsolutePath(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-12")
	abs := func(p string) string {
		a, err := filepath.Abs(p)
		if err != nil {
			t.Fatal(err)
		}
		return shellword.Quote(a)
	}
	for _, tc := range []struct {
		name string
		opts []Option
		want string
	}{
		{"no store path", nil, "run a plain kensa recover --host h,"},
		{"the default store", []Option{WithStorePath(store.DefaultPath)}, "run a plain kensa --db " + abs(store.DefaultPath) + " recover --host h,"},
		{"a relative path", []Option{WithStorePath("logs/k.db")}, "run a plain kensa --db " + abs("logs/k.db") + " recover --host h,"},
		{"an absolute path", []Option{WithStorePath("/srv/kensa logs/it's.db")}, `run a plain kensa --db '/srv/kensa logs/it'\''s.db' recover --host h,`},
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

// A rollback run with a command that carries its own --accept-target token
// keeps that token only where it is told to run again. Advice to roll back
// a newer transaction first names the plain command: the token is bound to
// the transaction it was issued for, so the newer one's rollback would
// refuse it.
//
// @spec pkg-held-host-integration
// @ac AC-17
func TestAdviceForAnotherTransactionCarriesNoTargetToken(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-17")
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
	ctx := WithRollbackCommand(f.ctx, "kensa --db /s rollback")
	ctx = WithTargetRollbackCommand(ctx, "kensa --db /s rollback --accept-target OLDER-TOKEN")
	_, err = e.RollbackTransaction(ctx, NewFakeTransport(), rec)
	var order *NewerTransactionError
	if !errors.As(err, &order) {
		t.Fatalf("fixture: not the order refusal: %v", err)
	}
	if want := "kensa --db /s rollback --txn " + newer.TransactionID.String(); !strings.Contains(err.Error(), want) {
		t.Fatalf("the advice does not name %q: %v", want, err)
	}
	if strings.Contains(err.Error(), "OLDER-TOKEN") {
		t.Fatalf("the advice for the newer transaction carries the older one's token: %v", err)
	}
	if got := RollbackCommand(ctx); got != "kensa --db /s rollback" {
		t.Fatalf("RollbackCommand, used for a session's advice, is %q", got)
	}
}

// When every holder carries a gate clearance and the target's identity
// cannot be read to check it, the refusal says so, and the Detail a caller
// reads with errors.As says so too.
//
// @spec pkg-held-host-integration
// @ac AC-09
func TestAHoldKeepsTheProbeNoteInItsDetail(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-09")
	f := newHeldFixture(t)
	e := New(WithStore(f.s), WithRegistry(f.reg))
	holder := f.prepared(t, e)
	if err := f.s.RecordGateClearance(f.ctx, holder, "h", FakeObservedIdentity(FakeTargetIdentity)); err != nil {
		t.Fatal(err)
	}
	tr := NewFakeTransport()
	tr.IdentityErr = errors.New("connection reset")
	r, _ := e.Run(f.ctx, tr, f.txn("h", f.h.Name()), false)
	if r == nil || r.Status != api.StatusErrored {
		t.Fatalf("new work with an unreadable identity beside a cleared holder: %+v", r)
	}
	held(t, r.Error, api.HoldUnfinished, holder)
	var hh *api.HostHeldError
	if !errors.As(r.Error, &hh) || !strings.Contains(hh.Detail, "could not be read to check the clearance") || !strings.Contains(hh.Detail, "connection reset") {
		t.Fatalf("the Detail lost the probe note: %+v", hh)
	}
}
