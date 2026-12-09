package engine

import (
	"errors"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
)

// The pre-write check makes the refusals a manual rollback makes from the
// store, the newer-transaction and already-restored ones included, so a
// caller about to write the instance marker writes it only for a rollback
// those refusals would let run.
//
// @spec target-identity
// @ac AC-30
func TestThePreWriteCheckRefusesWhatTheRollbackRefuses(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-30")
	f := newGateFixture(t, "fake_cap")
	observed := FakeObservedIdentity(FakeTargetIdentity)
	older := f.commit(t, "web1", "fake_cap")
	newer := f.commit(t, "web1", "fake_cap")

	pre := f.e.RollbackPreWriteRefusal(f.ctx, NewFakeTransport(), older, observed)
	_, rb := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older)
	var ne *NewerTransactionError
	if !errors.As(rb, &ne) || pre == nil || pre.Error() != rb.Error() {
		t.Fatalf("the pre-write check did not refuse as the rollback does under a newer transaction:\n pre-write: %v\n rollback:  %v", pre, rb)
	}

	if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), newer); err != nil || !res.Success {
		t.Fatalf("newer rollback: %+v, %v", res, err)
	}
	restored, err := f.s.Get(f.ctx, newer.ID)
	if err != nil {
		t.Fatal(err)
	}
	pre = f.e.RollbackPreWriteRefusal(f.ctx, NewFakeTransport(), restored, observed)
	_, rb = f.e.RollbackTransaction(f.ctx, NewFakeTransport(), restored)
	var ar *AlreadyRestoredError
	if !errors.As(rb, &ar) || pre == nil || pre.Error() != rb.Error() {
		t.Fatalf("the pre-write check did not refuse as the rollback does for a restored transaction:\n pre-write: %v\n rollback:  %v", pre, rb)
	}
}

// The pre-write check refuses a transaction whose rollback restored its
// files and left only runtime residue, as the rollback refuses it, and runs
// no handler.
//
// @spec target-identity
// @ac AC-30
func TestThePreWriteCheckRefusesARecordedResidue(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-30")
	f := newGateFixture(t)
	h := &sharedValue{mechanism: "sysctl_set", value: "original"}
	reg := handler.NewRegistry()
	reg.Register(h)
	f.e = New(WithStore(f.s), WithRegistry(reg))
	h.next = "older"
	older := f.commit(t, "web1", "sysctl_set")
	h.next = "newer"
	newer := f.commit(t, "web1", "sysctl_set")
	for _, rec := range []*api.TransactionRecord{newer, older} {
		if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), rec); err != nil || !res.PartialRestore {
			t.Fatalf("fixture: rollback of %s: %+v, %v", rec.ID, res, err)
		}
	}
	calls := h.rollbacks
	pre := f.e.RollbackPreWriteRefusal(f.ctx, NewFakeTransport(), newer, FakeObservedIdentity(FakeTargetIdentity))
	_, rb := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), newer)
	var re *ResidueRecordedError
	if !errors.As(rb, &re) || pre == nil || pre.Error() != rb.Error() || h.rollbacks != calls {
		t.Fatalf("the pre-write check did not refuse as the rollback does for recorded residue:\n pre-write: %v\n rollback:  %v\n handler rollbacks %d, want %d", pre, rb, h.rollbacks, calls)
	}
}

// The pre-write check refuses a transaction whose every restorable step its
// own run restored, as the rollback refuses it by step, and runs no handler.
//
// @spec target-identity
// @ac AC-30
func TestThePreWriteCheckRefusesARunRestoredTransaction(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-30")
	f := newValueFixture(t)
	older := f.commit(t, "web1", "val_o")
	res := f.run(t, f.e, "web1", true, "val_n", "fails")
	if res.Status != api.StatusRollbackFailed || f.newer.rollbacks != 1 {
		t.Fatalf("fixture: status %s, newer rollbacks %d", res.Status, f.newer.rollbacks)
	}
	if out, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older); err != nil || !out.Success {
		t.Fatalf("fixture: older rollback: %+v, %v", out, err)
	}
	newer, err := f.s.Get(f.ctx, res.TransactionID)
	if err != nil {
		t.Fatal(err)
	}
	pre := f.e.RollbackPreWriteRefusal(f.ctx, NewFakeTransport(), newer, FakeObservedIdentity(FakeTargetIdentity))
	_, rb := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), newer)
	var ar *AlreadyRestoredError
	if !errors.As(rb, &ar) || !ar.ByStep || pre == nil || pre.Error() != rb.Error() || f.newer.rollbacks != 1 {
		t.Fatalf("the pre-write check did not refuse as the rollback does by step:\n pre-write: %v\n rollback:  %v\n handler rollbacks %d", pre, rb, f.newer.rollbacks)
	}
}
