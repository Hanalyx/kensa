package store_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

func resolutionFixture(t *testing.T) (*store.SQLite, *sql.DB, *api.TransactionResult) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "resolution.db")
	s, err := store.OpenSQLite(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(); _ = s.Close() })
	r := sampleTransaction(t, api.StatusRollbackFailed, "resolution", "host")
	pre := []api.PreState{{StepIndex: 0, Mechanism: "file_permissions", Capturable: true, CapturedAt: time.Now().UTC(), Data: map[string]interface{}{"mode": "0640"}}}
	if err := s.PrepareTransaction(context.Background(), sampleJournalEntry(r.TransactionID, "host"), pre); err != nil {
		t.Fatal(err)
	}
	return s, db, r
}
func assertResolution(t *testing.T, s *store.SQLite, id uuid.UUID, expected store.Resolution) {
	t.Helper()
	r, err := s.LoadResolution(context.Background(), id)
	if err != nil || r == nil || !reflect.DeepEqual(*r, expected) {
		t.Fatalf("resolution=%+v error=%v want=%+v", r, err, expected)
	}
}

// @spec recovery-journal
// @ac AC-06
// @ac AC-08
func TestResolutionAtomicTerminalCommit(t *testing.T) {
	t.Log("// @spec recovery-journal\n// @ac AC-06\n// @ac AC-08")
	for _, table := range []string{"transactions", "transaction_resolution"} {
		t.Run("recovery-journal/AC-08/"+table, func(t *testing.T) {
			s, db, r := resolutionFixture(t)
			ctx := context.Background()
			action := "INSERT"
			if table == "transaction_resolution" {
				action = "UPDATE"
			}
			if _, err := db.Exec("CREATE TRIGGER fail_outcome BEFORE " + action + " ON " + table + " BEGIN SELECT RAISE(ABORT,'fixture terminal failure'); END"); err != nil {
				t.Fatal(err)
			}
			if err := s.PersistOutcome(ctx, r, store.Resolution{Resolved: true}); err == nil {
				t.Fatal("injected commit succeeded")
			}
			var count int
			if err := db.QueryRow("SELECT count(*) FROM transactions WHERE id=?", r.TransactionID.String()).Scan(&count); err != nil || count != 0 {
				t.Fatalf("partial terminal row count=%d error=%v", count, err)
			}
			assertResolution(t, s, r.TransactionID, store.Resolution{})
			open, err := s.LoadOpenJournalEntries(ctx)
			if err != nil || findEntry(open, r.TransactionID) == nil {
				t.Fatalf("lost intent: %+v %v", open, err)
			}
			pre, err := s.LoadPreStates(ctx, r.TransactionID)
			if err != nil || len(pre) != 1 {
				t.Fatalf("lost prestate: %+v %v", pre, err)
			}
			if _, err := db.Exec("DROP TRIGGER fail_outcome"); err != nil {
				t.Fatal(err)
			}
			r.Status = api.StatusRolledBack
			r.Envelope.Decision = api.StatusRolledBack
			if err := s.PersistOutcome(ctx, r, store.Resolution{Resolved: true}); err != nil {
				t.Fatal(err)
			}
			assertResolution(t, s, r.TransactionID, store.Resolution{Resolved: true, Pending: []int{}})
			// Leave the physical journal row: the atomic marker alone excludes replay.
			open, err = s.LoadOpenJournalEntries(ctx)
			if err != nil || findEntry(open, r.TransactionID) != nil {
				t.Fatalf("resolved outcome replayed: %+v %v", open, err)
			}
		})
	}
}

// @spec recovery-journal
// @ac AC-07
// @ac AC-10
func TestResolutionSelectionAndDetectedUncertainty(t *testing.T) {
	t.Log("// @spec recovery-journal\n// @ac AC-07\n// @ac AC-10")
	for _, arm := range []string{"prepared", "restorable", "unknown", "resolved", "unsupported", "legacy-closed", "legacy-open"} {
		t.Run("recovery-journal/AC-10/"+arm, func(t *testing.T) {
			s, db, r := resolutionFixture(t)
			ctx := context.Background()
			marker, err := s.LoadResolution(ctx, r.TransactionID)
			if err != nil || marker == nil || marker.QuiescenceUnknown || marker.Resolved || marker.Pending != nil {
				t.Fatalf("pre-marked uncertainty: %+v %v", marker, err)
			}
			expectedOpen := true
			switch arm {
			case "prepared":
			case "restorable":
				expectedOpen = false
				err = s.PersistOutcome(ctx, r, store.Resolution{Pending: []int{0}})
			case "unknown":
				err = s.MarkQuiescenceUnknown(ctx, r.TransactionID, store.Resolution{Pending: []int{0}})
			case "resolved":
				err = s.PersistOutcome(ctx, r, store.Resolution{Resolved: true})
				expectedOpen = false
			case "unsupported":
				err = s.PersistOutcome(ctx, r, store.Resolution{Unrestorable: true, Residual: api.StatusRollbackFailed})
				expectedOpen = false
			case "legacy-closed", "legacy-open":
				_, err = db.Exec("DELETE FROM transaction_resolution WHERE txn_id=?", r.TransactionID.String())
				if err == nil && arm == "legacy-closed" {
					err = s.PersistResult(ctx, r)
					expectedOpen = false
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			open, err := s.LoadOpenJournalEntries(ctx)
			if err != nil || (findEntry(open, r.TransactionID) != nil) != expectedOpen {
				t.Fatalf("selection %v error=%v expectedOpen=%v", open, err, expectedOpen)
			}
		})
	}
}

// @spec recovery-journal
// @ac AC-09
func TestResolutionFailedDeleteCannotReplay(t *testing.T) {
	t.Log("// @spec recovery-journal\n// @ac AC-09")
	s, db, r := resolutionFixture(t)
	ctx := context.Background()
	r.Status = api.StatusCommitted
	r.Envelope.Decision = api.StatusCommitted
	if err := s.PersistOutcome(ctx, r, store.Resolution{Resolved: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TRIGGER fail_delete BEFORE DELETE ON recover_journal BEGIN SELECT RAISE(ABORT,'fixture delete failure'); END"); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearJournalEntry(ctx, r.TransactionID); err == nil {
		t.Fatal("delete injection missed")
	}
	for range 2 {
		open, err := s.LoadOpenJournalEntries(ctx)
		if err != nil || len(open) != 0 {
			t.Fatalf("resolved work replayable: %v %v", open, err)
		}
	}
	assertResolution(t, s, r.TransactionID, store.Resolution{Resolved: true, Pending: []int{}})
}

func TestRetainedDeadmanAdmissionIdentityAndClearance(t *testing.T) {
	s, _, result := resolutionFixture(t)
	ctx := context.Background()
	firesAt := time.Now().UTC().Add(2 * time.Minute).Truncate(time.Second)
	resolution := store.Resolution{
		QuiescenceUnknown: true,
		Pending:           []int{0},
		DeadmanFiresAt:    firesAt,
		DeadmanLegs:       []store.DeadmanLeg{{Scheduler: "at", JobID: "42", Marker: "/var/lib/kensa/deadman/txn.fired"}},
	}
	if err := s.PersistOutcome(ctx, result, resolution); err != nil {
		t.Fatal(err)
	}
	retained, err := s.RetainedDeadmen(ctx, store.HostNames("host"), uuid.Nil)
	if err != nil || len(retained) != 1 || retained[0].TransactionID != result.TransactionID || !retained[0].FiresAt.Equal(firesAt) || !reflect.DeepEqual(retained[0].Legs, resolution.DeadmanLegs) {
		t.Fatalf("retained timer not found: %+v %v", retained, err)
	}
	if other, err := s.RetainedDeadmen(ctx, store.HostNames("other-host"), uuid.Nil); err != nil || len(other) != 0 {
		t.Fatalf("timer leaked across hosts: %+v %v", other, err)
	}
	if excluded, err := s.RetainedDeadmen(ctx, store.HostNames("host"), result.TransactionID); err != nil || len(excluded) != 0 {
		t.Fatalf("own timer was not excluded: %+v %v", excluded, err)
	}
	if err := s.AcknowledgeQuiescence(ctx, result.TransactionID, "host"); err != nil {
		t.Fatal(err)
	}
	if cleared, err := s.RetainedDeadmen(ctx, store.HostNames("host"), uuid.Nil); err != nil || len(cleared) != 0 {
		t.Fatalf("explicit clearance kept timer gate: %+v %v", cleared, err)
	}
	marker, err := s.LoadResolution(ctx, result.TransactionID)
	if err != nil || marker == nil || !marker.DeadmanFiresAt.IsZero() || len(marker.DeadmanLegs) != 0 {
		t.Fatalf("clearance retained fire time: %+v %v", marker, err)
	}
}

func TestConfirmedDeadmanClearancePreservesIndependentWorkUncertainty(t *testing.T) {
	for _, workUnknown := range []bool{false, true} {
		t.Run(map[bool]string{false: "timer-only", true: "remote-work"}[workUnknown], func(t *testing.T) {
			s, _, result := resolutionFixture(t)
			ctx := context.Background()
			marker := store.Resolution{
				QuiescenceUnknown:     true,
				WorkQuiescenceUnknown: workUnknown,
				Pending:               []int{0},
				DeadmanLegs:           []store.DeadmanLeg{{Scheduler: "at", JobID: "42", Marker: "txn.fired"}},
			}
			if err := s.MarkQuiescenceUnknown(ctx, result.TransactionID, marker); err != nil {
				t.Fatal(err)
			}
			if err := s.ClearDeadman(ctx, result.TransactionID); err != nil {
				t.Fatal(err)
			}
			got, err := s.LoadResolution(ctx, result.TransactionID)
			if err != nil || got == nil || len(got.DeadmanLegs) != 0 || got.QuiescenceUnknown != workUnknown || got.WorkQuiescenceUnknown != workUnknown {
				t.Fatalf("confirmed timer clearance changed independent work uncertainty: %+v %v", got, err)
			}
		})
	}
}
