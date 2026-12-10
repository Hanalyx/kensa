package engine

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

// idTxn is a transaction on host with host id hostUUID.
func (f *heldFixture) idTxn(host, hostUUID string) *api.Transaction {
	txn := f.txn(host, f.h.Name())
	txn.HostUUID = hostUUID
	return txn
}

// preparedOn leaves a transaction on host, with host id hostUUID, prepared and
// never finished, as an interrupted run leaves it. It prepares through an
// engine without the admission gate, so one store can hold several.
func (f *heldFixture) preparedOn(t *testing.T, host, hostUUID string) uuid.UUID {
	t.Helper()
	return f.preparedTxn(t, f.idTxn(host, hostUUID))
}

// preparedTxn is [heldFixture.preparedOn] for txn.
func (f *heldFixture) preparedTxn(t *testing.T, txn *api.Transaction) uuid.UUID {
	t.Helper()
	e := New(WithStore(preGateStore{clearFailingStore{f.s}}), WithRegistry(f.reg))
	if err := e.prepare(f.ctx, txn, ownedPre(f.h), store.HostKeys{}, FakeObservedIdentity(FakeTargetIdentity)); err != nil {
		t.Fatal(err)
	}
	return txn.ID
}

// heldByHostID checks that err is a hold of kind by holder, recorded on
// host "10.0.0.1" with host id "U", and that its text names the holder, its
// recorded host and host id, that the match was by host id, and that the
// recover command it prints names the recorded host.
func heldByHostID(t *testing.T, err error, kind api.HoldKind, holder uuid.UUID) {
	t.Helper()
	var h *api.HostHeldError
	if !errors.Is(err, api.ErrHostHeld) || !errors.As(err, &h) || h == nil {
		t.Fatalf("not a hold: %v", err)
	}
	if h.Kind != kind || len(h.Holders) != 1 || h.Holders[0] != (api.HostHolder{TransactionID: holder, Host: "10.0.0.1", HostUUID: "U"}) {
		t.Fatalf("hold %q holders %+v, want %q by %s on 10.0.0.1 with host id U", h.Kind, h.Holders, kind, holder)
	}
	for _, want := range []string{holder.String(), `held by host id "U"`, `it recorded host "10.0.0.1"`, "recover --host 10.0.0.1"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the refusal does not say %q: %v", want, err)
		}
	}
	// The recover command it prints names the host the holder recorded,
	// the one recovery finds it under, never the caller's new name.
	if strings.Contains(err.Error(), "--host 10.0.0.2") {
		t.Fatalf("the refusal routes recovery to the caller's name: %v", err)
	}
}

// A host whose name changed stays held by the transactions it recorded
// under its old name, when both carry one HostUUID: new work under the new
// name is refused before it runs, naming the holder, the host and HostUUID
// it recorded, and that it was matched by host id. Another HostUUID, or
// none on either side, matches only by name, as before.
//
// @spec pkg-held-host-integration
// @ac AC-18
func TestAHostWhoseNameChangedStaysHeldByItsHostUUID(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-18")
	t.Run("an unfinished transaction", func(t *testing.T) {
		f := newHeldFixture(t)
		e := New(WithStore(f.s), WithRegistry(f.reg))
		holder := f.preparedOn(t, "10.0.0.1", "U")
		r, _ := e.Run(f.ctx, NewFakeTransport(), f.idTxn("10.0.0.2", "U"), false)
		if r == nil || r.Status != api.StatusErrored || !r.HostUnchanged || f.h.ApplyCalls != 0 {
			t.Fatalf("work under the new name was not refused before it ran: %+v", r)
		}
		heldByHostID(t, r.Error, api.HoldUnfinished, holder)
	})
	t.Run("retained deadman work", func(t *testing.T) {
		f := newHeldFixture(t)
		e := New(WithStore(f.s), WithRegistry(f.reg), WithDeadman(&recordedTimer{}))
		holder := f.preparedOn(t, "10.0.0.1", "U")
		if err := f.s.RecordDeadman(f.ctx, holder, []store.DeadmanLeg{{Scheduler: "at", JobID: "42", Marker: "/m"}}, time.Time{}); err != nil {
			t.Fatal(err)
		}
		r, _ := e.Run(f.ctx, NewFakeTransport(), f.idTxn("10.0.0.2", "U"), false)
		if r == nil || r.Status != api.StatusErrored || f.h.ApplyCalls != 0 {
			t.Fatalf("work beside retained deadman work under the old name: %+v", r)
		}
		heldByHostID(t, r.Error, api.HoldRetainedDeadman, holder)
	})
	t.Run("the PREPARE under the store's write lock", func(t *testing.T) {
		f := newHeldFixture(t)
		e := New(WithStore(f.s), WithRegistry(f.reg))
		holder := f.preparedOn(t, "10.0.0.1", "U")
		txn := f.idTxn("10.0.0.2", "U")
		err := e.prepare(f.ctx, txn, ownedPre(f.h), gateKeys(NewFakeTransport(), txn.HostID, txn.HostUUID), FakeObservedIdentity(FakeTargetIdentity))
		heldByHostID(t, err, api.HoldUnfinished, holder)
		if _, lerr := f.s.LoadJournalEntry(f.ctx, txn.ID); lerr == nil {
			t.Fatal("the refused PREPARE wrote its journal entry")
		}
	})
	t.Run("another host id, or none, is matched by name alone", func(t *testing.T) {
		for _, c := range []struct{ held, run string }{{"U", "V"}, {"U", ""}, {"", "U"}, {"", ""}} {
			f := newHeldFixture(t)
			e := New(WithStore(f.s), WithRegistry(f.reg))
			f.preparedOn(t, "10.0.0.1", c.held)
			r, err := e.Run(f.ctx, NewFakeTransport(), f.idTxn("10.0.0.2", c.run), false)
			if err != nil || r == nil || r.Status != api.StatusCommitted {
				t.Fatalf("held host id %q, run host id %q: work on another host was refused: %+v, %v", c.held, c.run, r, err)
			}
		}
	})
	t.Run("the same name is held whatever the host ids", func(t *testing.T) {
		f := newHeldFixture(t)
		e := New(WithStore(f.s), WithRegistry(f.reg))
		holder := f.preparedOn(t, "10.0.0.1", "U")
		r, _ := e.Run(f.ctx, NewFakeTransport(), f.idTxn("10.0.0.1", "V"), false)
		if r == nil || r.Status != api.StatusErrored || !errors.Is(r.Error, api.ErrHostHeld) || !strings.Contains(r.Error.Error(), holder.String()) {
			t.Fatalf("a HostUUID that differs let work under the same name in: %+v", r)
		}
		if strings.Contains(r.Error.Error(), "by host id") {
			t.Fatalf("a name match is reported as a host id match: %v", r.Error)
		}
	})
	t.Run("the engine's default in-memory store", func(t *testing.T) {
		f := newHeldFixture(t)
		e := New(WithRegistry(f.reg), WithDeadman(&recordedTimer{}))
		old := f.idTxn("10.0.0.1", "U")
		if err := e.prepare(f.ctx, old, ownedPre(f.h), store.HostKeys{}, nil); err != nil {
			t.Fatal(err)
		}
		rs := e.store.(retainedDeadmanStore)
		if err := rs.RecordDeadman(f.ctx, old.ID, []store.DeadmanLeg{{Scheduler: "at", JobID: "42", Marker: "/m"}}, time.Time{}); err != nil {
			t.Fatal(err)
		}
		err := e.retainedDeadmanRefusal(f.ctx, gateKeys(NewFakeTransport(), "10.0.0.2", "U"), uuid.Nil, nil)
		heldByHostID(t, err, api.HoldRetainedDeadman, old.ID)
	})
}

// Two hosts with different names and one HostUUID are one host to the
// gate: the second is refused while the first holds it, by host id. A
// HostUUID shared by several hosts therefore holds every one of them, which
// the api documents.
//
// @spec pkg-held-host-integration
// @ac AC-18
func TestTwoNamesWithOneHostUUIDAreOneHost(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-18")
	f := newHeldFixture(t)
	e := New(WithStore(f.s), WithRegistry(f.reg))
	first := f.preparedOn(t, "10.0.0.1", "U")
	r, _ := e.Run(f.ctx, NewFakeTransport(), f.idTxn("web2", "U"), false)
	if r == nil || r.Status != api.StatusErrored || r.Error == nil || !strings.Contains(r.Error.Error(), "by host id") || !strings.Contains(r.Error.Error(), first.String()) {
		t.Fatalf("the second host was not refused by host id: %+v", r)
	}
}

// Two hosts that share a FleetID, the fleet membership the api documents,
// stay two hosts to the gate: with different HostUUIDs, or none on either
// side, an unfinished transaction on one does not hold the other.
//
// @spec pkg-held-host-integration
// @ac AC-18
func TestHostsSharingAFleetIDAreHeldApart(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-18")
	for _, c := range []struct{ held, run string }{{"U", "V"}, {"U", ""}, {"", "V"}, {"", ""}} {
		f := newHeldFixture(t)
		e := New(WithStore(f.s), WithRegistry(f.reg))
		held := f.idTxn("10.0.0.1", c.held)
		held.FleetID = "fleet-1"
		f.preparedTxn(t, held)
		txn := f.idTxn("10.0.0.2", c.run)
		txn.FleetID = "fleet-1"
		r, err := e.Run(f.ctx, NewFakeTransport(), txn, false)
		if err != nil || r == nil || r.Status != api.StatusCommitted {
			t.Fatalf("host ids %q and %q, one FleetID: work on the other host was refused: %+v, %v", c.held, c.run, r, err)
		}
	}
}

// The check after the arm, which stands behind the admission gate for a
// store written without it, matches by HostUUID too.
//
// @spec pkg-held-host-integration
// @ac AC-19
func TestTheCheckAfterTheArmHoldsByHostUUID(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-19")
	f := newHeldFixture(t)
	s := f.s
	// A run on the old name whose timer cannot be confirmed gone leaves
	// retained deadman work under it.
	blocker := New(WithStore(clearFailingStore{s}), WithRegistry(f.reg), WithDeadman(&retainedFailureTimer{cancelErr: errors.New("completion unknown")}))
	old := f.idTxn("10.0.0.1", "U")
	if err := blocker.prepare(f.ctx, old, ownedPre(f.h), store.HostKeys{}, nil); err != nil {
		t.Fatal(err)
	}
	blocker.executePrepared(blocker.withExecution(f.ctx, old), NewFakeTransport(), old, old.StartedAt, ownedPre(f.h), true, nil)
	if got, err := s.RetainedDeadmen(f.ctx, store.HostNames("10.0.0.1"), uuid.Nil); err != nil || len(got) != 1 {
		t.Fatalf("fixture: no retained work under the old name: %+v, %v", got, err)
	}
	applied := f.h.ApplyCalls
	e := New(WithStore(preGateStore{clearFailingStore{s}}), WithRegistry(f.reg), WithDeadman(&retainedFailureTimer{}))
	txn := f.idTxn("10.0.0.2", "U")
	if err := e.prepare(f.ctx, txn, ownedPre(f.h), store.HostKeys{}, nil); err != nil {
		t.Fatal(err)
	}
	r := e.executePrepared(e.withExecution(f.ctx, txn), NewFakeTransport(), txn, txn.StartedAt, ownedPre(f.h), true, nil)
	if r.Status != api.StatusErrored || !r.HostUnchanged || f.h.ApplyCalls != applied {
		t.Fatalf("the run under the new name was not refused before Apply: %+v", r)
	}
	heldByHostID(t, r.Error, api.HoldRetainedDeadman, old.ID)
}

// A manual rollback on one name waits for a holder recorded under another
// name with the same HostUUID: an unfinished transaction, and a newer change
// it could restore underneath. Each refusal says it matched by host id.
//
// @spec pkg-held-host-integration
// @ac AC-20
func TestAManualRollbackWaitsForAHolderWithItsHostUUID(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-20")
	committed := func(t *testing.T, f *heldFixture, e *Engine, host, hostUUID string) *api.TransactionRecord {
		t.Helper()
		txn := f.idTxn(host, hostUUID)
		r, err := e.Run(f.ctx, NewFakeTransport(), txn, false)
		if err != nil || r == nil || r.Status != api.StatusCommitted {
			t.Fatalf("fixture run on %s: %+v, %v", host, r, err)
		}
		record, err := f.s.Get(f.ctx, txn.ID)
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	t.Run("an unfinished transaction", func(t *testing.T) {
		f := newHeldFixture(t)
		e := New(WithStore(f.s), WithRegistry(f.reg))
		target := committed(t, f, e, "10.0.0.2", "U")
		holder := f.preparedOn(t, "10.0.0.1", "U")
		err := e.RollbackPreWriteRefusal(f.ctx, NewFakeTransport(), target, FakeObservedIdentity(FakeTargetIdentity))
		heldByHostID(t, err, api.HoldUnfinished, holder)
	})
	t.Run("a newer change", func(t *testing.T) {
		f := newHeldFixture(t)
		e := New(WithStore(f.s), WithRegistry(f.reg))
		target := committed(t, f, e, "10.0.0.1", "U")
		newer := committed(t, f, e, "10.0.0.2", "U")
		err := e.RollbackPreWriteRefusal(f.ctx, NewFakeTransport(), target, FakeObservedIdentity(FakeTargetIdentity))
		var nt *NewerTransactionError
		if !errors.As(err, &nt) || !strings.Contains(err.Error(), newer.ID.String()) ||
			!strings.Contains(err.Error(), `held by host id "U": it recorded host "10.0.0.2"`) {
			t.Fatalf("the rollback was not refused under the newer change by host id: %v", err)
		}
		if other := committed(t, f, e, "10.0.0.3", "V"); other == nil {
			t.Fatal("fixture")
		}
		if err := e.RollbackPreWriteRefusal(f.ctx, NewFakeTransport(), newer, FakeObservedIdentity(FakeTargetIdentity)); err != nil {
			t.Fatalf("a change under another HostUUID refused the newest rollback: %v", err)
		}
	})
}

// Recovery restores entries on one host newest first, and an entry
// recorded under another name with the same HostUUID is on that host: the
// older entry waits, and the refusal says it matched by host id. The
// HostUUID comes from the entry's own record.
//
// @spec pkg-held-host-integration
// @ac AC-21
func TestRecoveryOrdersEntriesAcrossANameChange(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-21")
	f := newHeldFixture(t)
	e := New(WithStore(f.s), WithRegistry(f.reg))
	older := f.preparedOn(t, "10.0.0.1", "U")
	newer := f.preparedOn(t, "10.0.0.2", "U")
	entry, err := f.s.LoadJournalEntry(f.ctx, older)
	if err != nil || entry.HostUUID != "U" {
		t.Fatalf("the entry does not carry its HostUUID: %+v, %v", entry, err)
	}
	code, refusal := e.otherWorkRefusal(f.ctx, NewFakeTransport(), entry, nil)
	if code != FindingNewerRestorationPending || refusal == nil || !strings.Contains(refusal.Error(), newer.String()) ||
		!strings.Contains(refusal.Error(), `held by host id "U": it recorded host "10.0.0.2"`) {
		t.Fatalf("the older entry was not ordered behind the newer one by host id: %v, %v", code, refusal)
	}
	other := f.preparedOn(t, "10.0.0.3", "V")
	entry, err = f.s.LoadJournalEntry(f.ctx, newer)
	if err != nil {
		t.Fatal(err)
	}
	if _, refusal := e.otherWorkRefusal(f.ctx, NewFakeTransport(), entry, nil); refusal != nil && strings.Contains(refusal.Error(), other.String()) {
		t.Fatalf("an entry under another HostUUID ordered this one: %v", refusal)
	}
}

// No hold check is left on host names alone: hostKeys is gone, every
// gateKeys call (the hold checks' and Run's lock's), and every
// NewWorkRefusal call, passes a HostUUID, never a
// FleetID or an empty literal, and the only names-only key outside the
// store is the selection that looks up one named transaction. Inside the
// store, keys are built only by HostNames and by the two record-keyed
// wrappers, which set the id from the transaction's own HostUUID.
//
// @spec pkg-held-host-integration
// @ac AC-22
func TestNoHoldCheckIsLeftOnHostNamesAlone(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-22")
	allowedNames := map[string]int{"pkg/kensa/kensa.go": 1}
	var gateCalls, refusalCalls, storeKeys int
	for _, dir := range []string{".", "../store", "../../pkg/kensa", "../../cmd/kensa", "../../api"} {
		fset := token.NewFileSet()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, de := range entries {
			name := de.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			path := filepath.Join(dir, name)
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			rel := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(path)), "../../")
			inStore := filepath.Base(dir) == "store"
			for _, decl := range file.Decls {
				fname := ""
				if fn, ok := decl.(*ast.FuncDecl); ok {
					fname = fn.Name.Name
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.Ident:
						if x.Name == "hostKeys" {
							t.Errorf("%s: hostKeys remains", fset.Position(x.Pos()))
						}
					case *ast.CallExpr:
						switch fn := x.Fun.(type) {
						case *ast.Ident:
							if fn.Name == "gateKeys" {
								gateCalls++
								if len(x.Args) != 3 || !passesHostUUID(x.Args[2]) {
									t.Errorf("%s: gateKeys without a HostUUID", fset.Position(x.Pos()))
								}
							}
						case *ast.SelectorExpr:
							if fn.Sel.Name == "NewWorkRefusal" {
								refusalCalls++
								if len(x.Args) != 5 || !passesHostUUID(x.Args[3]) {
									t.Errorf("%s: NewWorkRefusal without a HostUUID", fset.Position(x.Pos()))
								}
							}
							if pkg, ok := fn.X.(*ast.Ident); ok && pkg.Name == "store" && fn.Sel.Name == "HostNames" {
								allowedNames[rel]--
								if allowedNames[rel] < 0 {
									t.Errorf("%s: a names-only key outside the allowed selections", fset.Position(x.Pos()))
								}
							}
						}
					case *ast.CompositeLit:
						if sel, ok := x.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "HostKeys" && filepath.Base(path) != "ownership.go" {
							t.Errorf("%s: host keys built outside gateKeys", fset.Position(x.Pos()))
						}
						// In the store, keys are built only by HostNames, a
						// selection, and by the two record-keyed wrappers, from
						// the transaction's own host and HostUUID.
						if id, ok := x.Type.(*ast.Ident); ok && inStore && id.Name == "HostKeys" && name != "host_keys.go" {
							storeKeys++
							if (fname != "NewerRevertibleForTxn" && fname != "NewerUnrestorableForTxn") || !setsUniqueIDFrom(x, "hostUUID") {
								t.Errorf("%s: store host keys built in %s, not from a record's own host id", fset.Position(x.Pos()), fname)
							}
						}
					}
					return true
				})
			}
		}
	}
	if gateCalls != 9 || refusalCalls != 1 || storeKeys != 2 {
		t.Fatalf("found %d gateKeys calls, %d NewWorkRefusal calls and %d store-built keys, want every hold check's (8) and Run's lock's (1), the agent binding's (1) and the two record-keyed wrappers' (2)", gateCalls, refusalCalls, storeKeys)
	}
}

// setsUniqueIDFrom reports whether lit sets UniqueIDs to UniqueIDs(name):
// the one host id in the variable name.
func setsUniqueIDFrom(lit *ast.CompositeLit, name string) bool {
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "UniqueIDs" {
				call, ok := kv.Value.(*ast.CallExpr)
				if !ok || len(call.Args) != 1 {
					return false
				}
				fn, fok := call.Fun.(*ast.Ident)
				arg, aok := call.Args[0].(*ast.Ident)
				return fok && aok && fn.Name == "UniqueIDs" && arg.Name == name
			}
		}
	}
	return false
}

// passesHostUUID reports whether arg is a HostUUID field, or the hostUUID
// parameter that carries one.
func passesHostUUID(arg ast.Expr) bool {
	switch a := arg.(type) {
	case *ast.SelectorExpr:
		return a.Sel.Name == "HostUUID"
	case *ast.Ident:
		return a.Name == "hostUUID"
	}
	return false
}
