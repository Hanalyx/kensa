package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// Journal entries keep the order in which they were prepared. A store
// migrated from format 3 numbers its existing entries in insertion order;
// a new entry always comes after every entry present, the newest included
// after older ones were cleared. Recovery loads them newest first, and
// the entries prepared after one are those on its hosts with a later
// number that recovery may still restore.
//
// @spec transaction-log
// @ac AC-21
func TestJournalEntriesKeepTheirStartOrder(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-21")
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy.db")
	raw := legacySchema(t, path)
	legacy := []uuid.UUID{uuid.New(), uuid.New()}
	for i, id := range legacy {
		// Wall-clock times run the other way: the order is the insertion order.
		if _, err := raw.Exec(`INSERT INTO recover_journal(txn_id,host_id,rule_id,transactional,phase,cursor,intent_json,created_at)
 VALUES(?,'h','legacy',1,'applying',0,'[]',?)`, id.String(), time.Date(2026, 11, 2-i, 0, 0, 0, 0, time.UTC).Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
		// Each has its outcome, with the journal entry left behind (its
		// clear failed): an interrupted one would refuse the migration.
		if _, err := raw.Exec(`INSERT INTO transactions(id,rule_id,host_id,status,transactional,started_at,finished_at,envelope_json,envelope_sig)
 VALUES(?,'legacy','h','committed',1,'2026-11-01T00:00:00Z','2026-11-01T00:00:01Z','{}',?)`, id.String(), []byte{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	seq := func(id uuid.UUID) int64 {
		t.Helper()
		var v int64
		if err := s.db.QueryRow(`SELECT start_seq FROM recover_journal WHERE txn_id=?`, id.String()).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if seq(legacy[0]) >= seq(legacy[1]) {
		t.Fatalf("legacy entries were not numbered in insertion order: %d %d", seq(legacy[0]), seq(legacy[1]))
	}
	prepare := func(host string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		if err := s.PrepareTransaction(ctx, api.JournalEntry{TxnID: id, HostID: host, RuleID: "r", Transactional: true,
			Phase: "applying", Intent: []api.Step{}, CreatedAt: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)}, nil); err != nil {
			t.Fatal(err)
		}
		return id
	}
	a := prepare("h")
	other := prepare("elsewhere")
	b := prepare("h")
	if !(seq(legacy[1]) < seq(a) && seq(a) < seq(other) && seq(other) < seq(b)) {
		t.Fatalf("new entries are not numbered after the existing ones: %d %d %d %d", seq(legacy[1]), seq(a), seq(other), seq(b))
	}
	// Clearing the newest entry does not let a later one take an order before a.
	if _, err := s.db.Exec(`DELETE FROM recover_journal WHERE txn_id=?`, b.String()); err != nil {
		t.Fatal(err)
	}
	c := prepare("h")
	if seq(c) <= seq(a) {
		t.Fatalf("an entry prepared after a clear came before an older one: %d <= %d", seq(c), seq(a))
	}

	entries, err := s.LoadRecoverableJournalEntries(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var order []uuid.UUID
	for _, e := range entries {
		order = append(order, e.TxnID)
	}
	want := []uuid.UUID{c, other, a}
	if len(order) != len(want) {
		t.Fatalf("recoverable entries %v, want %v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("recoverable entries %v, want newest first %v", order, want)
		}
	}

	newer, err := s.NewerJournalEntries(ctx, a, HostNames("h"))
	if err != nil || len(newer) != 1 || newer[0] != c {
		t.Fatalf("newer entries on h than a: %v %v", newer, err)
	}
	if _, err := s.db.Exec(`UPDATE transaction_resolution SET resolved=1 WHERE txn_id=?`, c.String()); err != nil {
		t.Fatal(err)
	}
	if newer, err := s.NewerJournalEntries(ctx, a, HostNames("h")); err != nil || len(newer) != 0 {
		t.Fatalf("a resolved entry, or one prepared earlier, was named as newer: %v %v", newer, err)
	}
	if newer, err := s.NewerJournalEntries(ctx, a, HostNames("h", "elsewhere")); err != nil || len(newer) != 1 || newer[0] != other {
		t.Fatalf("an entry under another key of the host was not named as newer: %v %v", newer, err)
	}
	if _, err := s.NewerJournalEntries(ctx, uuid.New(), HostNames("h")); err == nil {
		t.Fatal("an entry with no journal row was given an order")
	}
	// An entry with no recorded order, which only an edited store has, may
	// be newer: it is named, and its own reads fail.
	if _, err := s.db.Exec(`UPDATE recover_journal SET start_seq=NULL WHERE txn_id=?`, other.String()); err != nil {
		t.Fatal(err)
	}
	if newer, err := s.NewerJournalEntries(ctx, a, HostNames("h", "elsewhere")); err != nil || len(newer) != 1 || newer[0] != other {
		t.Fatalf("an entry with no recorded order was not named as possibly newer: %v %v", newer, err)
	}
	if _, err := s.NewerJournalEntries(ctx, other, HostNames("h", "elsewhere")); err == nil {
		t.Fatal("an entry with no recorded order was given one")
	}
}
