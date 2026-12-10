package store

import (
	"context"
	"path/filepath"
	"testing"
)

// An acknowledgment's reason row records no restoration: a transaction
// carrying one still holds its change for the newer-transaction check, and
// none of its steps reads as restored. The source alone keeps it out, at
// the transaction's step index -1 and at a step's own index alike.
//
// @spec recovery-replay
// @ac AC-23
func TestAnAcknowledgmentReasonIsNotARestoration(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-23")
	ctx := context.Background()
	s, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if _, err := s.db.Exec(`DELETE FROM start_order_mark; INSERT INTO start_order_mark(legacy_max) VALUES (0)`); err != nil {
		t.Fatal(err)
	}
	target := insertGateRow(t, s, gateRow{host: "h", status: "committed", seq: 11, capturable: true})
	newer := insertGateRow(t, s, gateRow{host: "h", status: "committed", seq: 12, capturable: true})
	for _, step := range []int{-1, 0} {
		if _, err := s.db.Exec(`INSERT INTO rollback_events (transaction_id, step_index, source, executed_at, success, detail) VALUES (?, ?, ?, '2026-12-09T00:00:00Z', 0, 'reason')`,
			newer.String(), step, SourceAgentLegsAfterReboot); err != nil {
			t.Fatal(err)
		}
	}
	found, err := s.NewerRevertibleOn(ctx, HostNames("h"), target)
	if err != nil || len(found) != 1 || found[0].TransactionID != newer {
		t.Fatalf("the transaction with a reason row no longer holds the older rollback back: %+v %v", found, err)
	}
	restored, err := s.RestoredSteps(ctx, newer)
	if err != nil || len(restored) != 0 {
		t.Fatalf("a reason row reads as a restored step: %v %v", restored, err)
	}
}
