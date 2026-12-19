package store

import (
	"context"
	"path/filepath"
	"testing"
)

// A step the safety record still lists as pending is not restored, whatever
// a rollback reported for it: its own rollback's envelope result or a manual
// rollback row. Once the record is resolved, the same reports read as
// restored.
//
// @spec engine-transaction
// @ac AC-72
func TestAPendingStepIsNotRestored(t *testing.T) {
	ctx := context.Background()
	open := func(t *testing.T) *SQLite {
		t.Helper()
		s, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	cases := []struct {
		name string
		row  gateRow
	}{
		{"its own rollback", gateRow{host: "h", status: "rollback_failed", seq: 1, capturable: true, rolledBack: []int{0}}},
		{"a manual rollback", gateRow{host: "h", status: "rollback_failed", seq: 1, capturable: true, manuallyRestored: true}},
	}
	for _, c := range cases {
		t.Run("engine-transaction/AC-72/a step pending on the safety record and reported restored by "+c.name+" is not restored", func(t *testing.T) {
			s := open(t)
			id := insertGateRow(t, s, c.row)
			if _, err := s.db.Exec(`INSERT INTO transaction_resolution (txn_id, resolved, pending_json) VALUES (?, 0, '[0]')`, id.String()); err != nil {
				t.Fatal(err)
			}
			restored, err := s.RestoredSteps(ctx, id)
			if err != nil || restored[0] {
				t.Fatalf("restored=%v err=%v, want step 0 not restored", restored, err)
			}
		})
		t.Run("engine-transaction/AC-72/once the safety record is resolved, "+c.name+" restored the step", func(t *testing.T) {
			s := open(t)
			id := insertGateRow(t, s, c.row)
			if _, err := s.db.Exec(`INSERT INTO transaction_resolution (txn_id, resolved, pending_json) VALUES (?, 1, '[]')`, id.String()); err != nil {
				t.Fatal(err)
			}
			restored, err := s.RestoredSteps(ctx, id)
			if err != nil || !restored[0] {
				t.Fatalf("restored=%v err=%v, want step 0 restored", restored, err)
			}
		})
	}
}
