package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

// A manual rollback that restores every pending step does not resolve a
// transaction whose deadman legs are still recorded: no confirmed cancel
// removed them, so the row and its journal entry stay and the host stays
// gated.
//
// @spec engine-transaction
// @ac AC-49
func TestAManualRollbackKeepsATransactionWithRecordedLegs(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49")
	for _, pending := range [][]int{{0}, {}} {
		s, _, result := resolutionFixture(t)
		ctx := context.Background()
		legs := []store.DeadmanLeg{{Scheduler: "at", JobID: "42", Marker: "/var/lib/kensa/deadman/txn.fired"}}
		if err := s.PersistOutcome(ctx, result, store.Resolution{Pending: pending, DeadmanLegs: legs}); err != nil {
			t.Fatal(err)
		}
		rb := []api.RollbackResult{{StepIndex: 0, Mechanism: "file_permissions", Success: true}}
		if err := s.PersistRollback(ctx, result.TransactionID, rb, time.Now()); err != nil {
			t.Fatalf("pending %v: PersistRollback: %v", pending, err)
		}
		m, err := s.LoadResolution(ctx, result.TransactionID)
		if err != nil || m == nil || m.Resolved || len(m.DeadmanLegs) != 1 || len(m.Pending) != 0 {
			t.Fatalf("pending %v: the rollback resolved a row whose legs remain: %+v, %v", pending, m, err)
		}
		retained, err := s.RetainedDeadmen(ctx, store.HostNames("host"), uuid.Nil)
		if err != nil || len(retained) != 1 {
			t.Fatalf("pending %v: the host is no longer gated by the recorded legs: %+v, %v", pending, retained, err)
		}
	}
}
