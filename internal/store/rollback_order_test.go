package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// legacyTxn is a transaction written by a release before the start order
// existed. journal keeps its recover_journal entry, as a v0.13 store does
// when the entry's best-effort clear failed or the process stopped between
// recording the outcome and clearing the entry.
type legacyTxn struct {
	rule, startedAt, status string
	journal                 bool
}

// legacySession writes one remediate session of txns into a store at the
// schema before the start order existed, writing journal entries in the
// order given by journalOrder (indexes into txns), and returns the store
// path, the session and the transaction ids.
func legacySession(t *testing.T, txns []legacyTxn, journalOrder []int) (string, uuid.UUID, []uuid.UUID) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "legacy.db")
	raw := legacySchema(t, path)
	sess := uuid.New()
	if _, err := raw.Exec(`INSERT INTO sessions(id,started_at,finished_at,hostname,subcommand) VALUES(?,'2026-11-01T00:00:00Z','2026-11-01T00:01:00Z','h','remediate')`, sess.String()); err != nil {
		t.Fatal(err)
	}
	ids := make([]uuid.UUID, len(txns))
	for i, x := range txns {
		ids[i] = uuid.New()
		status := x.status
		if status == "" {
			status = "committed"
		}
		if _, err := raw.Exec(`INSERT INTO transactions(id,rule_id,host_id,status,transactional,started_at,finished_at,envelope_json,envelope_sig,session_id)
 VALUES(?,?,'h',?,1,?,?,'{}',?,?)`, ids[i].String(), x.rule, status, x.startedAt, x.startedAt, []byte{}, sess.String()); err != nil {
			t.Fatal(err)
		}
	}
	for _, i := range journalOrder {
		if !txns[i].journal {
			t.Fatalf("journal order names %s, which keeps no journal entry", txns[i].rule)
		}
		if _, err := raw.Exec(`INSERT INTO recover_journal(txn_id,host_id,rule_id,transactional,session_id,phase,cursor,intent_json,created_at)
 VALUES(?,'h',?,1,?,'applying',0,'[]',?)`, ids[i].String(), txns[i].rule, sess.String(), txns[i].startedAt); err != nil {
			t.Fatal(err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	return path, sess, ids
}

func planOf(t *testing.T, path string, sess uuid.UUID) (SessionRollbackPlan, error) {
	t.Helper()
	s, err := OpenSQLite(context.Background(), path)
	if err != nil {
		t.Fatalf("open (and migrate) the store: %v", err)
	}
	defer func() { _ = s.Close() }()
	return s.SessionRollbackPlan(context.Background(), sess)
}

func rulesOf(refs []TxnRef) string {
	out := make([]string, len(refs))
	for i, r := range refs {
		out[i] = r.RuleID
	}
	return strings.Join(out, ",")
}

// A session recorded before the start order existed, where two committed
// transactions' journal entries outlived them: the upgrade gives those two
// their entries' order and the others 0. The session is rolled back newest
// first by recorded start time, which agrees with the orders recorded.
//
// @spec cli-rollback-session-aware
// @ac AC-20
func TestSessionRollbackPlan_LegacySessionWithASurvivingJournalEntry(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-20", func(t *testing.T) {})
	txns := []legacyTxn{
		{rule: "first", startedAt: "2026-11-01T00:00:01.5Z", journal: true},
		{rule: "second", startedAt: "2026-11-01T00:00:02Z", journal: true},
		{rule: "third", startedAt: "2026-11-01T00:00:03.25Z"},
		{rule: "not-revertible", startedAt: "2026-11-01T00:00:04Z", status: "rolled_back"},
	}
	path, sess, ids := legacySession(t, txns, []int{0, 1})
	plan, err := planOf(t, path, sess)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Source != OrderStartTime || rulesOf(plan.Refs) != "third,second,first" {
		t.Fatalf("got %s by %s, want third,second,first by start time", rulesOf(plan.Refs), plan.Source)
	}
	// The fixture is the shape it claims: the migration kept the surviving
	// entry's order on its transaction and gave the others 0.
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for i, want := range map[int]bool{0: true, 1: true, 2: false} {
		var seq int64
		if err := db.QueryRow(`SELECT start_seq FROM transactions WHERE id=?`, ids[i].String()).Scan(&seq); err != nil {
			t.Fatal(err)
		}
		if (seq > 0) != want {
			t.Fatalf("%s has start order %d after the migration", txns[i].rule, seq)
		}
	}
}

// Every way a session predating the start order can leave its order
// uncertain is refused before anything is rolled back.
//
// @spec cli-rollback-session-aware
// @ac AC-20
func TestSessionRollbackPlan_LegacyRefusals(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-20", func(t *testing.T) {})
	t.Run("same recorded start time", func(t *testing.T) {
		path, sess, _ := legacySession(t, []legacyTxn{
			{rule: "a", startedAt: "2026-11-01T00:00:01Z"},
			{rule: "b", startedAt: "2026-11-01T00:00:01.000Z"},
		}, nil)
		if _, err := planOf(t, path, sess); !errors.Is(err, ErrRollbackOrderUnknown) || !strings.Contains(err.Error(), "same recorded start time") {
			t.Fatalf("a tie was not refused: %v", err)
		}
	})
	t.Run("start time contradicts start order", func(t *testing.T) {
		// "late" started after "early" by its clock, but its journal entry
		// was written first.
		path, sess, _ := legacySession(t, []legacyTxn{
			{rule: "early", startedAt: "2026-11-01T00:00:01Z", journal: true},
			{rule: "late", startedAt: "2026-11-01T00:00:02Z", journal: true},
			{rule: "unordered", startedAt: "2026-11-01T00:00:03Z"},
		}, []int{1, 0})
		if _, err := planOf(t, path, sess); !errors.Is(err, ErrRollbackOrderUnknown) || !strings.Contains(err.Error(), "by recorded time but before it by start order") {
			t.Fatalf("a contradiction was not refused: %v", err)
		}
	})
	t.Run("a start time that cannot be read", func(t *testing.T) {
		path, sess, _ := legacySession(t, []legacyTxn{
			{rule: "a", startedAt: "2026-11-01T00:00:01Z"},
			{rule: "b", startedAt: "yesterday"},
		}, nil)
		if _, err := planOf(t, path, sess); !errors.Is(err, ErrRollbackOrderUnknown) || !strings.Contains(err.Error(), "start time that cannot be read") {
			t.Fatalf("an unreadable start time was not refused: %v", err)
		}
	})
	t.Run("records from both sides of the upgrade", func(t *testing.T) {
		path, sess, ids := legacySession(t, []legacyTxn{
			{rule: "old", startedAt: "2026-11-01T00:00:01Z"},
			{rule: "new", startedAt: "2026-11-01T00:00:02Z"},
		}, nil)
		s, err := OpenSQLite(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		// An order above the mark is one taken after the upgrade.
		if _, err := s.db.Exec(`UPDATE transactions SET start_seq=(SELECT legacy_max FROM start_order_mark)+1 WHERE id=?`, ids[1].String()); err != nil {
			t.Fatal(err)
		}
		_, err = s.SessionRollbackPlan(context.Background(), sess)
		_ = s.Close()
		if !errors.Is(err, ErrRollbackOrderUnknown) || !strings.Contains(err.Error(), "both before and after") {
			t.Fatalf("a session from both sides of the upgrade was not refused: %v", err)
		}
	})
}

// A session prepared with the start order is rolled back newest first by
// it, whatever the recorded clock says, and a transaction with no order, or
// two with the same order, is refused.
//
// @spec cli-rollback-session-aware
// @ac AC-20
func TestSessionRollbackPlan_ByStartOrder(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-20", func(t *testing.T) {})
	sess := uuid.New()
	row := func(rule string, seq int64, known bool, at string) rollbackOrderRow {
		return rollbackOrderRow{ref: TxnRef{TxnID: uuid.New(), RuleID: rule}, seq: seq, seqKnown: known, startedAt: at}
	}
	plan, err := planRollbackOrder(sess, []rollbackOrderRow{
		row("one", 7, true, "2026-12-01T00:00:03Z"), // a clock that stepped back
		row("three", 9, true, "2026-12-01T00:00:01Z"),
		row("two", 8, true, "2026-12-01T00:00:02Z"),
	}, 5)
	if err != nil || plan.Source != OrderStartSequence || rulesOf(plan.Refs) != "three,two,one" {
		t.Fatalf("got %s by %s (%v), want three,two,one by start order", rulesOf(plan.Refs), plan.Source, err)
	}
	if _, err := planRollbackOrder(sess, []rollbackOrderRow{row("a", 7, true, ""), row("b", 7, true, "")}, 5); !errors.Is(err, ErrRollbackOrderUnknown) {
		t.Fatalf("a shared start order was not refused: %v", err)
	}
	if _, err := planRollbackOrder(sess, []rollbackOrderRow{row("a", 7, true, ""), row("b", 0, false, "")}, 5); !errors.Is(err, ErrRollbackOrderUnknown) || !strings.Contains(err.Error(), "no recorded start order") {
		t.Fatalf("a missing start order was not refused: %v", err)
	}
	if plan, err := planRollbackOrder(sess, nil, 0); err != nil || len(plan.Refs) != 0 {
		t.Fatalf("an empty session: %+v %v", plan, err)
	}
}
