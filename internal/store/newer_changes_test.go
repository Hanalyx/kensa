package store

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

func newerChangeResult(status api.TransactionStatus, host string) *api.TransactionResult {
	now := time.Now().UTC()
	id := uuid.New()
	return &api.TransactionResult{TransactionID: id, Status: status, StartedAt: now, FinishedAt: now,
		Envelope: &api.EvidenceEnvelope{SchemaVersion: "v1", TransactionID: id, RuleID: "r", HostID: host, StartedAt: now, FinishedAt: now, Decision: status, Signature: []byte{}}}
}

// NewerChanges names, for an entry, the transactions on its host with no
// journal entry whose change is still on the host and that are newer or not
// known to be older: committed, staged and partially_applied ones, run
// outcomes with steps pending, and legacy run outcomes with no safety
// record. Rolled-back and recovered ones, older ones, legacy ones against an
// entry prepared since the upgrade, and other hosts' are not named.
//
// @spec recovery-replay
// @ac AC-32
func TestNewerChangesNamesWhatStillCarriesAChange(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-32")
	ctx := context.Background()
	s := openTestStore(t)
	prepare := func(id uuid.UUID, host string) {
		t.Helper()
		if err := s.PrepareTransaction(ctx, api.JournalEntry{TxnID: id, HostID: host, RuleID: "r", Transactional: true, Phase: "applying", Cursor: 0, CreatedAt: time.Now().UTC()}, nil); err != nil {
			t.Fatal(err)
		}
	}
	record := func(status api.TransactionStatus, host string, prepared bool) uuid.UUID {
		t.Helper()
		r := newerChangeResult(status, host)
		if prepared {
			prepare(r.TransactionID, host)
		}
		if err := s.PersistResult(ctx, r); err != nil {
			t.Fatal(err)
		}
		if err := s.ClearJournalEntry(ctx, r.TransactionID); err != nil {
			t.Fatal(err)
		}
		return r.TransactionID
	}
	older := record(api.StatusCommitted, "h", true)
	entry := uuid.New()
	prepare(entry, "h")
	committed := record(api.StatusCommitted, "h", true)
	staged := record(api.StatusStaged, "h", true)
	partial := record(api.StatusPartiallyApplied, "h", true)
	record(api.StatusRolledBack, "h", true)
	record(api.StatusRecovered, "h", true)
	record(api.StatusCommitted, "elsewhere", true)
	unprepared := record(api.StatusCommitted, "h", false)
	errored := record(api.StatusErrored, "h", false)
	got, err := s.NewerChanges(ctx, entry, []string{"h"})
	if err != nil {
		t.Fatal(err)
	}
	named := map[uuid.UUID]bool{}
	for _, c := range got {
		named[c.TransactionID] = c.Ordered
	}
	for id, ordered := range map[uuid.UUID]bool{committed: true, staged: true, partial: true, unprepared: false} {
		if o, ok := named[id]; !ok || o != ordered {
			t.Fatalf("%s not named, or named with ordered=%v, want %v: %+v", id, o, ordered, got)
		}
	}
	if len(got) != 4 || named[older] || named[errored] {
		t.Fatalf("named more than the four newer changes: %+v", got)
	}
	if got[0].TransactionID != unprepared || got[0].Recorded {
		t.Fatalf("a change with no recorded order is not named first: %+v", got)
	}
	// A legacy committed transaction (order 0) is older than an entry
	// prepared since the upgrade, and not known to be older than one from
	// before it.
	for _, stmt := range []string{"UPDATE transactions SET start_seq=0 WHERE id=?", "DELETE FROM transactions WHERE id IN (SELECT id FROM transactions WHERE id<>? AND start_seq IS NOT NULL AND start_seq<>0)"} {
		if _, err := s.db.Exec(stmt, older.String()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec("DELETE FROM transactions WHERE id=?", unprepared.String()); err != nil {
		t.Fatal(err)
	}
	if got, err := s.NewerChanges(ctx, entry, []string{"h"}); err != nil || len(got) != 0 {
		t.Fatalf("a legacy change was named against an entry prepared since the upgrade: %+v %v", got, err)
	}
	if _, err := s.db.Exec("UPDATE start_order_mark SET legacy_max=(SELECT start_seq FROM recover_journal WHERE txn_id=?)", entry.String()); err != nil {
		t.Fatal(err)
	}
	if got, err := s.NewerChanges(ctx, entry, []string{"h"}); err != nil || len(got) != 1 || got[0].TransactionID != older || got[0].Ordered || !got[0].Recorded {
		t.Fatalf("a legacy change was not named as unordered against an entry from before the upgrade: %+v %v", got, err)
	}
	if _, err := s.NewerChanges(ctx, uuid.New(), []string{"h"}); err == nil {
		t.Fatal("an id with no journal entry was given an order")
	}
}
