package store

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

func seedPruneJournal(t *testing.T, s *SQLite, id, sess uuid.UUID, when time.Time) {
	t.Helper()
	if _, err := s.db.Exec(`INSERT INTO recover_journal (txn_id,host_id,rule_id,transactional,session_id,phase,cursor,intent_json,created_at) VALUES (?,'fixture','rule',1,?,'applying',0,'[]',?)`, id.String(), sess.String(), when.Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
}

// Prune deletes a finished transaction's recovery metadata with it: a
// resolved record, whatever it still lists, and an unrestorable residual
// with nothing pending. (The schema rejects a resolved record whose
// completion is unknown.)
//
// @spec cli-history-prune
// @ac AC-11
func TestPruneDeletesTerminalRecoveryMetadata(t *testing.T) {
	t.Log("// @spec cli-history-prune\n// @ac AC-11")
	for _, arm := range []string{"resolved with a step listed", "resolved with nothing listed", "unrestorable"} {
		t.Run(arm, func(t *testing.T) {
			s := openTestStore(t)
			ctx := context.Background()
			now := time.Now().UTC()
			old := now.Add(-30 * 24 * time.Hour)
			sess := uuid.New()
			id := insertPruneFixture(t, s, sess, "fixture", old)
			seedPruneJournal(t, s, id, sess, old)
			resolved, unknown, pending, unrestorable := 1, 0, "[0]", 0
			if arm == "resolved with nothing listed" {
				pending = "[]"
			}
			if arm == "unrestorable" {
				resolved, pending, unrestorable = 0, "[]", 1
			}
			if _, err := s.db.Exec(`INSERT INTO transaction_resolution(txn_id,resolved,quiescence_unknown,pending_json,unrestorable) VALUES (?,?,?,?,?)`, id.String(), resolved, unknown, pending, unrestorable); err != nil {
				t.Fatal(err)
			}
			report, err := s.PruneSessions(ctx, now.Add(-7*24*time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			if report.UnresolvedTransactionsRetained != 0 {
				t.Fatalf("retained count=%+v", report)
			}
			for _, table := range []string{"sessions", "transactions", "steps", "pre_states", "framework_refs", "rollback_events", "recover_journal", "transaction_resolution"} {
				if n := countTable(t, s, table); n != 0 {
					t.Errorf("terminal %s not pruned: rows=%d report=%+v", table, n, report)
				}
			}
		})
	}
}

// @spec cli-history-prune
// @ac AC-12
func TestPruneDeletesClosedRecoveryRecordsAtomically(t *testing.T) {
	t.Log("// @spec cli-history-prune\n// @ac AC-12")
	for _, arm := range []string{"resolved", "legacy", "fault"} {
		t.Run(arm, func(t *testing.T) {
			s := openTestStore(t)
			now := time.Now().UTC()
			old := now.Add(-30 * 24 * time.Hour)
			sess := uuid.New()
			id := insertPruneFixture(t, s, sess, "fixture", old)
			seedPruneJournal(t, s, id, sess, old)
			if arm != "legacy" {
				if _, err := s.db.Exec(`INSERT INTO transaction_resolution(txn_id,resolved) VALUES (?,1)`, id.String()); err != nil {
					t.Fatal(err)
				}
			}
			if arm == "fault" {
				if _, err := s.db.Exec(`CREATE TRIGGER prune_fault BEFORE DELETE ON transaction_resolution BEGIN SELECT RAISE(ABORT,'prune fixture failure'); END`); err != nil {
					t.Fatal(err)
				}
			}
			report, err := s.PruneSessions(context.Background(), now.Add(-7*24*time.Hour))
			if arm == "fault" && err == nil {
				t.Fatal("marker deletion fault was bypassed")
			}
			if arm != "fault" && err != nil {
				t.Fatal(err)
			}
			for _, table := range []string{"sessions", "transactions", "steps", "pre_states", "framework_refs", "rollback_events", "recover_journal", "transaction_resolution"} {
				want := 0
				if arm == "fault" {
					want = 1
				}
				if n := countTable(t, s, table); n != want {
					t.Errorf("%s rows=%d want=%d report=%+v", table, n, want, report)
				}
			}
			open, loadErr := s.LoadOpenJournalEntries(context.Background())
			if loadErr != nil || len(open) != 0 {
				t.Fatalf("closed entry became open after prune: %+v %v", open, loadErr)
			}
		})
	}
}

// @spec cli-history-prune
// @ac AC-11
func TestPruneRetainsPreparedSessionHeader(t *testing.T) {
	t.Log("// @spec cli-history-prune\n// @ac AC-11")
	s := openTestStore(t)
	now := time.Now().UTC()
	old := now.Add(-30 * 24 * time.Hour)
	sess := uuid.New()
	id := insertPruneFixture(t, s, sess, "fixture", old)
	seedPruneJournal(t, s, id, sess, old)
	if _, err := s.db.Exec(`DELETE FROM transactions WHERE id=?`, id.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO transaction_resolution(txn_id,resolved) VALUES (?,0)`, id.String()); err != nil {
		t.Fatal(err)
	}
	_, err := s.PruneSessions(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	if n := countTable(t, s, "sessions"); n != 1 {
		t.Fatalf("open PREPARE lost session header: %d", n)
	}
}

// @spec cli-history-prune
// @ac AC-11
func TestPruneRetainsTerminalDeadmanAndSession(t *testing.T) {
	t.Log("// @spec cli-history-prune\n// @ac AC-11")
	s := openTestStore(t)
	now := time.Now().UTC()
	old := now.Add(-30 * 24 * time.Hour)
	sess := uuid.New()
	id := insertPruneFixture(t, s, sess, "fixture", old)
	seedPruneJournal(t, s, id, sess, old)
	if _, err := s.db.Exec(`INSERT INTO transaction_resolution
		(txn_id,resolved,quiescence_unknown,deadman_legs_json)
		VALUES (?,0,1,'[{"scheduler":"at","job_id":"42","marker":"txn.fired"}]')`, id.String()); err != nil {
		t.Fatal(err)
	}
	report, err := s.PruneSessions(context.Background(), now.Add(-7*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if report.DeadmanTransactionsRetained != 1 || report.TransactionsDeleted != 0 || report.SessionsDeleted != 0 {
		t.Fatalf("active deadman was not retained as one unit: %+v", report)
	}
	for _, table := range []string{"sessions", "transactions", "steps", "pre_states", "framework_refs", "rollback_events", "recover_journal", "transaction_resolution"} {
		if n := countTable(t, s, table); n != 1 {
			t.Errorf("active deadman lost %s: rows=%d report=%+v", table, n, report)
		}
	}
}

// Prune keeps the session of a transaction with recorded deadman legs
// when only the transaction links it: the journal entry is gone, or does
// not name the session.
//
// @spec cli-history-prune
// @ac AC-11
func TestPruneKeepsTheSessionOfADeadmanLinkedOnlyByItsTransaction(t *testing.T) {
	t.Log("// @spec cli-history-prune\n// @ac AC-11")
	for _, c := range []struct {
		name    string
		journal bool
	}{{"no journal entry", false}, {"a journal entry without a session", true}} {
		t.Run(c.name, func(t *testing.T) {
			s := openTestStore(t)
			now := time.Now().UTC()
			old := now.Add(-30 * 24 * time.Hour)
			sess := uuid.New()
			id := insertPruneFixture(t, s, sess, "fixture", old)
			if c.journal {
				seedPruneJournal(t, s, id, sess, old)
				if _, err := s.db.Exec(`UPDATE recover_journal SET session_id=NULL WHERE txn_id=?`, id.String()); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.db.Exec(`INSERT INTO transaction_resolution
				(txn_id,resolved,quiescence_unknown,deadman_legs_json)
				VALUES (?,0,1,'[{"scheduler":"at","job_id":"42","marker":"txn.fired"}]')`, id.String()); err != nil {
				t.Fatal(err)
			}
			report, err := s.PruneSessions(context.Background(), now.Add(-7*24*time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			if report.DeadmanTransactionsRetained != 1 || report.TransactionsDeleted != 0 || report.SessionsDeleted != 0 || countTable(t, s, "sessions") != 1 {
				t.Fatalf("the deadman transaction was kept without its session: %+v sessions=%d", report, countTable(t, s, "sessions"))
			}
		})
	}
}

// Prune keeps a terminal outcome that still holds its host, by the
// predicate admission uses, with its session: steps pending or an unknown
// completion, whatever its status and whether or not its journal entry is
// left. It deletes the near misses (resolved, or nothing pending and the
// completion known) as ordinary history.
//
// @spec cli-history-prune
// @ac AC-11
func TestPruneRetainsUnfinishedRestorationAndSession(t *testing.T) {
	t.Log("// @spec cli-history-prune\n// @ac AC-11")
	now := time.Now().UTC()
	old := now.Add(-30 * 24 * time.Hour)
	for _, c := range []struct {
		name     string
		status   string
		pending  string
		unknown  int
		resolved int
		journal  bool
		kept     bool
	}{
		{"rollback_failed with pending steps", "rollback_failed", "[0]", 0, 0, true, true},
		{"errored with pending steps", "errored", "[1,2]", 0, 0, true, true},
		{"no journal entry", "rollback_failed", "[0]", 0, 0, false, true},
		{"a committed outcome with a step pending", "committed", "[0]", 0, 0, true, true},
		{"a completion that is unknown", "rollback_failed", "[]", 1, 0, true, true},
		{"nothing pending and the completion known", "rollback_failed", "[]", 0, 0, true, false},
		{"a resolved record", "rollback_failed", "[0]", 0, 1, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := openTestStore(t)
			sess := uuid.New()
			id := insertPruneFixture(t, s, sess, "fixture", old)
			if _, err := s.db.Exec(`UPDATE transactions SET status=? WHERE id=?`, c.status, id.String()); err != nil {
				t.Fatal(err)
			}
			if c.journal {
				// The journal names no session, so only the transaction's own
				// link can keep the session header.
				seedPruneJournal(t, s, id, uuid.New(), old)
			}
			if _, err := s.db.Exec(`INSERT INTO transaction_resolution (txn_id,resolved,quiescence_unknown,pending_json) VALUES (?,?,?,?)`, id.String(), c.resolved, c.unknown, c.pending); err != nil {
				t.Fatal(err)
			}
			report, err := s.PruneSessions(context.Background(), now.Add(-7*24*time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			if !c.kept {
				if report.TransactionsDeleted != 1 || report.UnfinishedRestorationsRetained != 0 {
					t.Fatalf("a near miss was retained: %+v", report)
				}
				return
			}
			if report.UnfinishedRestorationsRetained != 1 || report.TransactionsDeleted != 0 || report.SessionsDeleted != 0 {
				t.Fatalf("an unfinished transaction was not retained as one unit: %+v", report)
			}
			tables := []string{"sessions", "transactions", "pre_states", "transaction_resolution"}
			if c.journal {
				tables = append(tables, "recover_journal")
			}
			for _, table := range tables {
				if n := countTable(t, s, table); n != 1 {
					t.Errorf("an unfinished transaction lost %s: rows=%d", table, n)
				}
			}
		})
	}
}
