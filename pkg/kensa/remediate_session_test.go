package kensa

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/scan"
	"github.com/Hanalyx/kensa/internal/store"
)

// TestRecordRemediateSession_GroupsCommittedTxns locks the fix for the
// NULL-session-id gap: the engine persists each remediation transaction with
// session_id=NULL, so without grouping they are invisible to the session-aware
// rollback workflow (`kensa list sessions`, `rollback --start`) and reachable
// only by `rollback --txn UUID`. RecordRemediateSession must create a session
// and attach the committed transactions so the workflow finds them.
func TestRecordRemediateSession_GroupsCommittedTxns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "remediate.db")

	// Seed two committed transactions with NULL session_id — exactly the state
	// the engine's PersistResult leaves them in during a remediation. The seed
	// handle is closed (checkpointing the WAL) before the service opens, so the
	// rows are visible to the service's store handle.
	seed, err := store.OpenSQLite(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	_ = seed.Close()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	id1, id2 := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{id1, id2} {
		if _, err := db.ExecContext(context.Background(), `
            INSERT INTO transactions (
                id, rule_id, host_id, fleet_id, status, transactional, severity,
                started_at, finished_at, envelope_json, envelope_sig, session_id)
            VALUES (?, 'rule-x', 'host-a', '', 'committed', 1, 'low', ?, ?, '{}', X'', NULL)`,
			id.String(), now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("seed txn: %v", err)
		}
	}
	_ = db.Close()

	svc, err := DefaultWithTransportFactory(context.Background(), path, &fakeFactory{})
	if err != nil {
		t.Fatalf("DefaultWithTransportFactory: %v", err)
	}

	result := &api.RemediationResult{
		HostID: "host-a",
		Transactions: []api.TransactionResult{
			{TransactionID: id1, Status: api.StatusCommitted, StartedAt: now},
			{TransactionID: id2, Status: api.StatusCommitted, StartedAt: now.Add(time.Second)},
		},
	}
	sessID, err := svc.RecordRemediateSession(context.Background(), "host-a", result)
	if err != nil {
		t.Fatalf("RecordRemediateSession: %v", err)
	}
	if sessID == uuid.Nil {
		t.Fatal("expected a non-nil session id")
	}
	_ = svc.Close() // checkpoint the attaches before re-reading

	verify, err := store.OpenSQLite(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer verify.Close()
	post, err := verify.RollbackableSessions(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(post) != 1 {
		t.Fatalf("expected 1 rollback-able session after grouping, got %d", len(post))
	}
	if post[0].ID != sessID || post[0].Subcommand != "remediate" {
		t.Errorf("session = {id:%s sub:%s}, want {id:%s sub:remediate}", post[0].ID, post[0].Subcommand, sessID)
	}
	if post[0].TxnCommitted != 2 {
		t.Errorf("TxnCommitted = %d, want 2 (both txns attached and counted)", post[0].TxnCommitted)
	}
}

// TestRecordRemediateSession_NoTransactions is a no-op for an empty result —
// nothing to group, no session created, no error.
func TestRecordRemediateSession_NoTransactions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.db")
	svc, err := DefaultWithTransportFactory(context.Background(), path, &fakeFactory{})
	if err != nil {
		t.Fatalf("DefaultWithTransportFactory: %v", err)
	}
	defer func() { _ = svc.Close() }()

	sessID, err := svc.RecordRemediateSession(context.Background(), "host-a", &api.RemediationResult{})
	if err != nil {
		t.Fatalf("RecordRemediateSession on empty result: %v", err)
	}
	if sessID != uuid.Nil {
		t.Errorf("expected uuid.Nil for empty result, got %s", sessID)
	}
}

// TestRecordRemediateSession_SkipsAlreadyCompliant: a rule that was already in
// the desired state produces a synthetic TransactionResult with a fresh UUID
// that the engine never persisted, because no apply ran. Attaching it to a
// rollback session therefore always fails, and before the guard every such rule
// emitted
//
//	warn: attach <uuid> to session: store: AttachTransaction: no transaction with id <uuid>
//	warn: record rollback session: N transaction(s) could not be attached
//
// on stderr — reporting a storage failure for a transaction that was never
// meant to exist, on a routine already-compliant run.
//
// It also makes the api/ godoc true. That doc tells consumers Kensa does
// nothing with these records; the attach attempt was Kensa doing something with
// them, and a false claim in the frozen contract is worse than a stray warning.
func TestRecordRemediateSession_SkipsAlreadyCompliant(t *testing.T) {
	path := filepath.Join(t.TempDir(), "already.db")
	seed, err := store.OpenSQLite(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	_ = seed.Close()

	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	real := uuid.New()
	if _, err := db.ExecContext(context.Background(), `
        INSERT INTO transactions (
            id, rule_id, host_id, fleet_id, status, transactional, severity,
            started_at, finished_at, envelope_json, envelope_sig, session_id)
        VALUES (?, 'rule-real', 'host-a', '', 'committed', 1, 'low', ?, ?, '{}', X'', NULL)`,
		real.String(), now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("seed txn: %v", err)
	}
	_ = db.Close()

	svc, err := DefaultWithTransportFactory(context.Background(), path, &fakeFactory{})
	if err != nil {
		t.Fatalf("DefaultWithTransportFactory: %v", err)
	}
	defer func() { _ = svc.Close() }()

	// One real committed transaction, and one already-compliant skip whose ID
	// was never persisted.
	result := &api.RemediationResult{
		HostID: "host-a",
		Transactions: []api.TransactionResult{
			{TransactionID: real, Status: api.StatusCommitted},
			{
				TransactionID:    uuid.New(),
				Status:           api.StatusCommitted,
				AlreadyCompliant: true,
				HostUnchanged:    true,
			},
		},
	}

	sessID, err := svc.RecordRemediateSession(context.Background(), "host-a", result)
	if err != nil {
		t.Fatalf("RecordRemediateSession must not fail because of a synthetic "+
			"already-compliant record: %v", err)
	}

	refs, err := svc.CommittedTxnIDs(context.Background(), sessID)
	if err != nil {
		t.Fatalf("CommittedTxnIDs: %v", err)
	}
	if len(refs) != 1 {
		t.Fatalf("session should hold only the real transaction, got %d", len(refs))
	}
	if refs[0].TxnID != real {
		t.Errorf("attached the wrong transaction: got %s, want %s", refs[0].TxnID, real)
	}
}

// Only a record the runner marks as refused before the engine ran
// (scan.ErrNotRun) is passed over without a warning. An errored record the
// store does hold (the engine refused the rule at its own gate) is still
// attached. An errored record with the host unchanged that the store lacks
// and that carries no such mark, as when the engine's own refusal failed to
// persist, is still reported, and so is a missing committed record.
//
// @spec ssh-connection
// @ac AC-13
func TestRecordRemediateSession_PassesOverOnlyUnrecordedRefusals(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-13")
	path := filepath.Join(t.TempDir(), "refusals.db")
	seed, err := store.OpenSQLite(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	_ = seed.Close()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	gated := uuid.New()
	if _, err := db.ExecContext(context.Background(), `
        INSERT INTO transactions (
            id, rule_id, host_id, fleet_id, status, transactional, severity,
            started_at, finished_at, envelope_json, envelope_sig, session_id)
        VALUES (?, 'rule-gated', 'host-a', '', 'errored', 1, 'low', ?, ?, '{}', X'', NULL)`,
		gated.String(), now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("seed txn: %v", err)
	}
	_ = db.Close()

	svc, err := DefaultWithTransportFactory(context.Background(), path, &fakeFactory{})
	if err != nil {
		t.Fatalf("DefaultWithTransportFactory: %v", err)
	}
	defer func() { _ = svc.Close() }()

	refusal := api.TransactionResult{TransactionID: uuid.New(), Status: api.StatusErrored, HostUnchanged: true,
		Error: fmt.Errorf("rule-refused: %w", scan.ErrNotRun)}
	recorded := api.TransactionResult{TransactionID: gated, Status: api.StatusErrored, HostUnchanged: true,
		Error: errors.New("rule-gated: refused at the engine's gate")}
	sessID, err := svc.RecordRemediateSession(context.Background(), "host-a", &api.RemediationResult{
		HostID: "host-a", Transactions: []api.TransactionResult{refusal, recorded},
	})
	if err != nil {
		t.Fatalf("a refusal before the engine ran was reported as a storage failure: %v", err)
	}
	txns, err := svc.store.TransactionsForSession(context.Background(), sessID)
	if err != nil {
		t.Fatal(err)
	}
	if len(txns) != 1 || txns[0].RuleID != "rule-gated" {
		t.Fatalf("the recorded errored transaction was not attached: %+v", txns)
	}

	for name, missing := range map[string]api.TransactionResult{
		"an engine refusal that was not persisted": {TransactionID: uuid.New(), Status: api.StatusErrored, HostUnchanged: true,
			Error: errors.New("rule-x: refused at the engine's gate")},
		"a committed transaction": {TransactionID: uuid.New(), Status: api.StatusCommitted},
	} {
		if _, err := svc.RecordRemediateSession(context.Background(), "host-a", &api.RemediationResult{
			HostID: "host-a", Transactions: []api.TransactionResult{missing},
		}); err == nil || !strings.Contains(err.Error(), "1 transaction(s) could not be attached") {
			t.Errorf("%s missing from the store was not reported: %v", name, err)
		}
	}
}
