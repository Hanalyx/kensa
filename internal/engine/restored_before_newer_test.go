package engine

import (
	"errors"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// A transaction whose run restored every restorable step is told so even
// when a newer transaction on its host still holds a change: the
// already-restored refusal comes before the newer-transaction check, so the
// operator is not sent to undo the newer change for nothing. No handler
// runs.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestARunRestoredTargetIsToldSoBeforeTheNewerCheck(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	f := newValueFixture(t)
	res := f.run(t, f.e, "web1", true, "val_n", "fails")
	if res.Status != api.StatusRollbackFailed || f.newer.rollbacks != 1 || f.shared != "original" {
		t.Fatalf("fixture: status %s, newer rollbacks %d, value %q", res.Status, f.newer.rollbacks, f.shared)
	}
	f.commit(t, "web1", "val_o")
	target, err := f.s.Get(f.ctx, res.TransactionID)
	if err != nil {
		t.Fatal(err)
	}
	older, newer := f.older.rollbacks, f.newer.rollbacks
	_, err = f.e.RollbackTransaction(f.ctx, NewFakeTransport(), target)
	var ar *AlreadyRestoredError
	var ne *NewerTransactionError
	if !errors.As(err, &ar) || !ar.ByStep || errors.As(err, &ne) {
		t.Fatalf("a run-restored transaction under a newer one was not refused as already restored: %v", err)
	}
	if f.older.rollbacks != older || f.newer.rollbacks != newer {
		t.Fatal("a refused rollback ran a handler")
	}
}
