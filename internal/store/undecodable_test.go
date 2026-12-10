package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// undecodableFixture records one transaction on host "h": an open journal
// entry with one intent step and its pre-state and, when outcome is set, a
// rollback_failed outcome whose safety record has step 0 pending and one
// recorded leg.
func undecodableFixture(t *testing.T, outcome bool) (*SQLite, uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	s := admissionStore(t)
	entry := admissionEntry("h")
	entry.Intent = []api.Step{{Index: 0, Mechanism: "file_content", Params: api.Params{"path": "/etc/x"}}}
	pre := []api.PreState{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Data: map[string]interface{}{"content": "x"}, CapturedAt: time.Now().UTC()}}
	if err := s.PrepareTransaction(ctx, entry, pre); err != nil {
		t.Fatal(err)
	}
	if outcome {
		now := time.Now().UTC()
		result := &api.TransactionResult{TransactionID: entry.TxnID, Status: api.StatusRollbackFailed, StartedAt: now, FinishedAt: now,
			Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: entry.TxnID, HostID: "h", RuleID: "r", Decision: api.StatusRollbackFailed, StartedAt: now, FinishedAt: now, Signature: []byte{}}}
		marker := Resolution{Pending: []int{0}, Residual: api.StatusRollbackFailed,
			DeadmanLegs: []DeadmanLeg{{Scheduler: "systemd-run", JobID: "kensa-rollback-x", Marker: "/var/lib/kensa/deadman/x.fired"}}}
		if err := s.PersistOutcome(ctx, result, marker); err != nil {
			t.Fatal(err)
		}
	}
	return s, entry.TxnID
}

// A stored value of the wrong type or form, in any column a gate, route or
// recovery read uses, is reported as ErrUndecodable by every reader of that
// column: the read can never succeed, so callers name it as permanent, not
// as a read to try again. Each corruption is one SQLite accepts (no CHECK or
// NOT NULL forbids it). Columns read leniently (the timestamps of a
// transaction and of a journal entry, read as zero when they do not parse)
// and free-text columns (names, status, phase) cannot fail to decode, so
// they are not listed. Neither is a key a join matches on (a safety
// record's txn_id): a changed key orphans its row, which a join does not
// see, rather than leaving a value that fails to decode.
//
// @spec transaction-log
// @ac AC-23
func TestEveryStoredValueThatCannotBeDecodedIsUndecodable(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-23")
	ctx := context.Background()
	type reader struct {
		name string
		read func(*SQLite, uuid.UUID) error
	}
	get := reader{"Get", func(s *SQLite, id uuid.UUID) error { _, err := s.Get(ctx, id); return err }}
	preStates := reader{"LoadPreStates", func(s *SQLite, id uuid.UUID) error { _, err := s.LoadPreStates(ctx, id); return err }}
	resolution := reader{"LoadResolution", func(s *SQLite, id uuid.UUID) error { _, err := s.LoadResolution(ctx, id); return err }}
	retained := reader{"RetainedDeadmen", func(s *SQLite, _ uuid.UUID) error {
		_, err := s.RetainedDeadmen(ctx, HostNames("h"), uuid.Nil)
		return err
	}}
	journal := reader{"LoadJournalEntry", func(s *SQLite, id uuid.UUID) error { _, err := s.LoadJournalEntry(ctx, id); return err }}
	recoverable := reader{"LoadRecoverableJournalEntries", func(s *SQLite, _ uuid.UUID) error { _, err := s.LoadRecoverableJournalEntries(ctx); return err }}
	newer := reader{"NewerJournalEntries", func(s *SQLite, id uuid.UUID) error {
		_, err := s.NewerJournalEntries(ctx, id, HostNames("h"))
		return err
	}}
	unfinished := reader{"UnfinishedOn", func(s *SQLite, _ uuid.UUID) error {
		_, err := s.UnfinishedOn(ctx, HostNames("h"), uuid.Nil)
		return err
	}}
	for _, arm := range []struct {
		column  string
		outcome bool
		update  string
		readers []reader
	}{
		{"transactions.transactional", true, `UPDATE transactions SET transactional='abc' WHERE id=?`, []reader{get}},
		{"transactions.envelope_json", true, `UPDATE transactions SET envelope_json='{bad' WHERE id=?`, []reader{get}},
		{"pre_states.step_index", true, `UPDATE pre_states SET step_index='x' WHERE transaction_id=?`, []reader{get, preStates}},
		{"pre_states.capturable", true, `UPDATE pre_states SET capturable='x' WHERE transaction_id=?`, []reader{get, preStates}},
		{"pre_states.state_json", true, `UPDATE pre_states SET state_json='{bad' WHERE transaction_id=?`, []reader{get, preStates}},
		{"pre_states.captured_at", true, `UPDATE pre_states SET captured_at='bad' WHERE transaction_id=?`, []reader{get, preStates}},
		{"transaction_resolution.pending_json", true, `UPDATE transaction_resolution SET pending_json='[0,' WHERE txn_id=?`, []reader{resolution}},
		{"transaction_resolution.deadman_legs_json", true, `UPDATE transaction_resolution SET deadman_legs_json='{bad' WHERE txn_id=?`, []reader{resolution, retained}},
		{"transaction_resolution.deadman_fires_at", true, `UPDATE transaction_resolution SET deadman_fires_at='abc' WHERE txn_id=?`, []reader{resolution, retained}},
		{"recover_journal.cursor", false, `UPDATE recover_journal SET cursor='x' WHERE txn_id=?`, []reader{journal, recoverable}},
		{"recover_journal.transactional", false, `UPDATE recover_journal SET transactional='x' WHERE txn_id=?`, []reader{journal, recoverable}},
		{"recover_journal.intent_json", false, `UPDATE recover_journal SET intent_json='{bad' WHERE txn_id=?`, []reader{journal, recoverable}},
		{"recover_journal.start_seq, not a number", false, `UPDATE recover_journal SET start_seq='x' WHERE txn_id=?`, []reader{newer}},
		{"recover_journal.start_seq, missing", false, `UPDATE recover_journal SET start_seq=NULL WHERE txn_id=?`, []reader{newer}},
		{"recover_journal.txn_id", false, `UPDATE recover_journal SET txn_id='not-a-uuid' WHERE txn_id=?`, []reader{recoverable, unfinished}},
	} {
		t.Run(arm.column, func(t *testing.T) {
			s, id := undecodableFixture(t, arm.outcome)
			for _, r := range arm.readers {
				if err := r.read(s, id); err != nil {
					t.Fatalf("%s fails on the intact record: %v", r.name, err)
				}
			}
			res, err := s.db.ExecContext(ctx, arm.update, id.String())
			if err != nil {
				t.Fatalf("the corruption was not accepted: %v", err)
			}
			if n, _ := res.RowsAffected(); n != 1 {
				t.Fatalf("the corruption changed %d rows, want 1", n)
			}
			for _, r := range arm.readers {
				err := r.read(s, id)
				if !errors.Is(err, ErrUndecodable) {
					t.Errorf("%s: got %v, want an error that is ErrUndecodable", r.name, err)
				}
			}
		})
	}
}

// A read that fails for any other reason (here, a closed store) is not
// ErrUndecodable: it may succeed when tried again.
//
// @spec transaction-log
// @ac AC-23
func TestAFailedReadIsNotUndecodable(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-23")
	s, id := undecodableFixture(t, true)
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadResolution(context.Background(), id); err == nil || errors.Is(err, ErrUndecodable) {
		t.Fatalf("a failed read: got %v, want an error that is not ErrUndecodable", err)
	}
	if _, err := s.Get(context.Background(), id); err == nil || errors.Is(err, ErrUndecodable) {
		t.Fatalf("a failed read: got %v, want an error that is not ErrUndecodable", err)
	}
}
