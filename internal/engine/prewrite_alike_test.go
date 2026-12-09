package engine

import (
	"errors"
	"testing"
)

// The pre-write check makes the refusals a manual rollback makes from the
// store, the newer-transaction and already-restored ones included, so a
// caller about to write the instance marker writes it only for a rollback
// those refusals would let run.
//
// @spec target-identity
// @ac AC-22
func TestThePreWriteCheckRefusesWhatTheRollbackRefuses(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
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
