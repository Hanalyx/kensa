package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

// @spec transaction-log
// @ac AC-18
func TestRecoveryEvidenceAndMarkerAreAtomic(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-18")
	for _, fault := range []string{"none", "evidence", "marker"} {
		t.Run(fault, func(t *testing.T) {
			s, db, r := resolutionFixture(t)
			ctx := context.Background()
			if err := s.PersistOutcome(ctx, r, store.Resolution{Pending: []int{0}}); err != nil {
				t.Fatal(err)
			}
			var original string
			if err := db.QueryRow(`SELECT json_array(status,session_id,envelope_json,hex(envelope_sig),severity,error_text,started_at) FROM transactions WHERE id=?`, r.TransactionID.String()).Scan(&original); err != nil {
				t.Fatal(err)
			}
			if fault != "none" {
				table, action := "rollback_events", "INSERT"
				if fault == "marker" {
					table, action = "transaction_resolution", "UPDATE"
				}
				if _, err := db.Exec(fmt.Sprintf(`CREATE TRIGGER recovery_fault BEFORE %s ON %s BEGIN SELECT RAISE(ABORT,'recovery evidence fault'); END`, action, table)); err != nil {
					t.Fatal(err)
				}
			}
			r.Status = api.StatusRecovered
			r.Envelope.Decision = api.StatusRecovered
			r.FinishedAt = time.Now().UTC()
			r.HostUnchanged = true
			r.RollbackResults = []api.RollbackResult{{StepIndex: 0, Success: true, Source: "recovery"}}
			var err error
			if writer, ok := any(s).(interface {
				PersistRecoveryOutcome(context.Context, *api.TransactionResult, store.Resolution) error
			}); ok {
				err = writer.PersistRecoveryOutcome(ctx, r, store.Resolution{Resolved: true})
			} else {
				err = s.PersistOutcome(ctx, r, store.Resolution{Resolved: true})
			}
			if (fault == "none") != (err == nil) {
				t.Fatalf("fault=%s error=%v", fault, err)
			}
			var after string
			if err := db.QueryRow(`SELECT json_array(status,session_id,envelope_json,hex(envelope_sig),severity,error_text,started_at) FROM transactions WHERE id=?`, r.TransactionID.String()).Scan(&after); err != nil || after != original {
				t.Fatalf("original evidence changed: %s -> %s %v", original, after, err)
			}
			marker, err := s.LoadResolution(ctx, r.TransactionID)
			if err != nil || marker.Resolved != (fault == "none") {
				t.Fatalf("partial marker=%+v %v", marker, err)
			}
			var events int
			if err := db.QueryRow(`SELECT count(*) FROM rollback_events WHERE transaction_id=? AND source='recovery-outcome'`, r.TransactionID.String()).Scan(&events); err != nil || events != map[bool]int{true: 1, false: 0}[fault == "none"] {
				t.Fatalf("partial recovery evidence: %d %v", events, err)
			}
		})
	}
}
