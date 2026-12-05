package store

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// @spec transaction-log
// @ac AC-17
func TestManualMarkerCommitIsAtomic(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-17")
	s := openTestStore(t)
	ctx := context.Background()
	id := insertPruneFixture(t, s, uuid.New(), "fixture", time.Now().UTC())
	if _, err := s.db.Exec(`INSERT INTO transaction_resolution(txn_id,resolved,pending_json)VALUES(?,0,'[0]')`, id.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER fail_manual_marker BEFORE UPDATE ON transaction_resolution BEGIN SELECT RAISE(ABORT,'fixture marker failure'); END`); err != nil {
		t.Fatal(err)
	}
	err := s.PersistRollback(ctx, id, []api.RollbackResult{{StepIndex: 0, Success: true, Source: "manual", ExecutedAt: time.Now().UTC()}}, time.Now().UTC())
	if err == nil {
		t.Fatal("manual marker fault was bypassed")
	}
	var status string
	if err := s.db.QueryRow(`SELECT status FROM transactions WHERE id=?`, id.String()).Scan(&status); err != nil || status != "committed" {
		t.Fatalf("partial manual status write: %s %v", status, err)
	}
}

// @spec cli-history-prune
// @ac AC-11
func TestPruneCanDeleteKnownNoWorkTerminal(t *testing.T) {
	t.Log("// @spec cli-history-prune\n// @ac AC-11")
	s := openTestStore(t)
	old := time.Now().UTC().Add(-30 * 24 * time.Hour)
	sess := uuid.New()
	id := insertPruneFixture(t, s, sess, "fixture", old)
	seedPruneJournal(t, s, id, sess, old)
	if _, err := s.db.Exec(`INSERT INTO transaction_resolution(txn_id,resolved,pending_json,unrestorable,residual_status)VALUES(?,0,'[]',1,'rollback_failed')`, id.String()); err != nil {
		t.Fatal(err)
	}
	report, err := s.PruneSessions(context.Background(), time.Now().UTC())
	if err != nil || report.TransactionsDeleted != 1 || report.UnresolvedTransactionsRetained != 0 {
		t.Fatalf("known no-work history retained forever: %+v %v", report, err)
	}
	for _, table := range []string{"transactions", "recover_journal", "transaction_resolution", "sessions"} {
		if n := countTable(t, s, table); n != 0 {
			t.Errorf("no-work %s not pruned: %d", table, n)
		}
	}
}

// @spec transaction-log
// @ac AC-19
func TestSessionAttachmentUpdatesJournalAtomically(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-19")
	s := openTestStore(t)
	old := time.Now().UTC()
	prior, next := uuid.New(), uuid.New()
	id := insertPruneFixture(t, s, prior, "fixture", old)
	seedPruneJournal(t, s, id, prior, old)
	if _, err := s.db.Exec(`CREATE TRIGGER fail_attach_journal BEFORE UPDATE ON recover_journal BEGIN SELECT RAISE(ABORT,'fixture journal failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.AttachTransaction(context.Background(), id, next); err == nil {
		t.Fatal("attachment did not update journal")
	}
	var session string
	if err := s.db.QueryRow(`SELECT session_id FROM transactions WHERE id=?`, id.String()).Scan(&session); err != nil || session != prior.String() {
		t.Fatalf("partial attachment: %s %v", session, err)
	}
}

// @spec cli-history-prune
// @ac AC-11
func TestKnownNoWorkTerminalClearsJournal(t *testing.T) {
	t.Log("// @spec cli-history-prune\n// @ac AC-11")
	s := openTestStore(t)
	ctx := context.Background()
	old := time.Now().UTC()
	sess := uuid.New()
	id := insertPruneFixture(t, s, sess, "fixture", old)
	seedPruneJournal(t, s, id, sess, old)
	r := &api.TransactionResult{TransactionID: id, Status: api.StatusRollbackFailed, StartedAt: old, FinishedAt: old, Envelope: &api.EvidenceEnvelope{TransactionID: id, HostID: "fixture", RuleID: "rule", SchemaVersion: "v2", Decision: api.StatusRollbackFailed, StartedAt: old, FinishedAt: old, Signature: []byte{}}}
	if err := s.PersistOutcome(ctx, r, Resolution{Pending: []int{}, Unrestorable: true, Residual: api.StatusRollbackFailed}); err != nil {
		t.Fatal(err)
	}
	if n := countTable(t, s, "recover_journal"); n != 0 {
		t.Fatalf("known no-work intent remained after terminal commit: %d", n)
	}
	marker, err := s.LoadResolution(ctx, id)
	if err != nil || marker.Resolved || !marker.Unrestorable {
		t.Fatalf("physical failed outcome misrepresented: %+v %v", marker, err)
	}
}
