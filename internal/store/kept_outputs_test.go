package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// An acceptance is recorded only after a kept-outputs partial was, and only
// once. Once recorded, the transaction leaves the session's rollback plan
// and holds no older rollback back, and the session rows carry the label
// with the detail; the kept-outputs partial alone does neither.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestSessionRollbackPlan_LeavesOutAcceptedKeptOutputs(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	ctx := context.Background()
	s, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	sess := uuid.New()
	if _, err := s.db.Exec(`INSERT INTO sessions (id, started_at, finished_at, hostname, subcommand) VALUES (?, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', 'h', 'remediate')`, sess.String()); err != nil {
		t.Fatal(err)
	}
	older := insertGateRow(t, s, gateRow{host: "h", status: "committed", seq: 1, capturable: true, session: sess.String(), rule: "older"})
	newer := insertGateRow(t, s, gateRow{host: "h", status: "committed", seq: 2, capturable: true, session: sess.String(), rule: "newer"})
	results := []api.RollbackResult{{StepIndex: 0, Mechanism: "audit_rule_set", PartialRestore: true, Detail: "kept as they are now: x"}}

	if err := s.PersistAcceptedPartial(ctx, newer, results, time.Now()); err == nil {
		t.Fatal("an acceptance was recorded with no kept-outputs partial")
	}
	if err := s.PersistKeptOutputs(ctx, newer, results, time.Now()); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.KeptOutputsRecorded(ctx, newer); err != nil || !ok {
		t.Fatalf("kept outputs recorded = %v, %v", ok, err)
	}
	holders, err := s.NewerRevertibleForTxn(ctx, older)
	if err != nil || len(holders) != 1 {
		t.Fatalf("a kept-outputs partial alone does not hold the older rollback: %+v, %v", holders, err)
	}
	if err := s.PersistAcceptedPartial(ctx, newer, results, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.PersistAcceptedPartial(ctx, newer, results, time.Now()); err == nil {
		t.Fatal("a second acceptance was recorded")
	}
	if ok, err := s.KeptOutputsRecorded(ctx, newer); err != nil || ok {
		t.Fatalf("kept outputs still open after the acceptance = %v, %v", ok, err)
	}
	if holders, err := s.NewerRevertibleForTxn(ctx, older); err != nil || len(holders) != 0 {
		t.Fatalf("the accepted transaction still holds the older rollback: %+v, %v", holders, err)
	}
	plan, err := s.SessionRollbackPlan(ctx, sess)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Refs) != 1 || plan.Refs[0].TxnID != older || len(plan.KeptOutputsAccepted) != 1 || plan.KeptOutputsAccepted[0].TxnID != newer || len(plan.FilesRestored) != 0 {
		t.Fatalf("plan %+v, want the older to roll back and the newer accepted", plan)
	}
	txns, err := s.TransactionsForSession(ctx, sess)
	if err != nil {
		t.Fatal(err)
	}
	for _, tx := range txns {
		if tx.KeptOutputsAccepted != (tx.RuleID == "newer") || tx.FilesRestored || (tx.RuleID == "newer") != (tx.KeptOutputs == "kept as they are now: x") {
			t.Fatalf("%s: %+v", tx.RuleID, tx)
		}
	}
}
