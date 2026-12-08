package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/internal/store"
)

// @spec recovery-replay
// @ac AC-12
// @ac AC-14
func TestResolutionAcknowledgmentIsHostBoundWithTimestamp(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-12\n// @ac AC-14")
	s, db, r := resolutionFixture(t)
	ctx := context.Background()
	if err := s.MarkQuiescenceUnknown(ctx, r.TransactionID, store.Resolution{Pending: []int{0}}); err != nil {
		t.Fatal(err)
	}
	if err := s.AcknowledgeQuiescence(ctx, r.TransactionID, "wrong-host"); err == nil {
		t.Fatal("wrong host cleared uncertainty")
	}
	if err := s.AcknowledgeQuiescence(ctx, uuid.New(), "host"); err == nil {
		t.Fatal("wrong transaction accepted")
	}
	if err := s.AcknowledgeQuiescence(ctx, r.TransactionID, "host"); err != nil {
		t.Fatal(err)
	}
	assertResolution(t, s, r.TransactionID, store.Resolution{Pending: []int{0}})
	var at string
	if err := db.QueryRow("SELECT clearance_at FROM transaction_resolution WHERE txn_id=?", r.TransactionID.String()).Scan(&at); err != nil {
		t.Fatal(err)
	}
	if _, err := time.Parse(time.RFC3339Nano, at); err != nil {
		t.Fatalf("missing unsigned clearance timestamp=%q error=%v", at, err)
	}
}
