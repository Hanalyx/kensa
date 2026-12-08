package store_test

import (
	"context"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

// @spec transaction-log
// @ac AC-13
func TestUnresolvedOutcomeCannotResolveOnFailedCommit(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-13")
	s, db, result := resolutionFixture(t)
	ctx := context.Background()
	unresolved := store.Resolution{Pending: []int{0}}
	if err := s.PersistOutcome(ctx, result, unresolved); err != nil {
		t.Fatal(err)
	}
	assertResolution(t, s, result.TransactionID, unresolved)
	if _, err := db.Exec("CREATE TRIGGER fail_resolution BEFORE UPDATE ON transaction_resolution BEGIN SELECT RAISE(ABORT,'resolved commit failed'); END"); err != nil {
		t.Fatal(err)
	}
	result.Status = api.StatusRolledBack
	result.Envelope.Decision = api.StatusRolledBack
	if err := s.PersistOutcome(ctx, result, store.Resolution{Resolved: true}); err == nil {
		t.Fatal("injected later commit succeeded")
	}
	assertResolution(t, s, result.TransactionID, unresolved)
	var status string
	if err := db.QueryRow("SELECT status FROM transactions WHERE id=?", result.TransactionID.String()).Scan(&status); err != nil || status != string(api.StatusRollbackFailed) {
		t.Fatalf("partial terminal update=%q %v", status, err)
	}
	entries, err := s.LoadOpenJournalEntries(ctx)
	if err != nil || findEntry(entries, result.TransactionID) != nil {
		t.Fatalf("terminal outcome reselected: %+v %v", entries, err)
	}
}
