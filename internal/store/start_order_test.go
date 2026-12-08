package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// A transaction's start order is set once, at PREPARE, and outlives its
// journal entry on its transactions row; a new order is above every order a
// row holds, even after the journal entry that held the largest is deleted.
// An order whose rows are all gone (the largest, pruned) can be given
// again: no remaining row is compared with it.
//
// @spec recovery-replay
// @ac AC-29
func TestTheStartOrderOutlivesTheJournalEntry(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-29")
	ctx := context.Background()
	s := newTestStore(t)
	prepare := func(id uuid.UUID) {
		t.Helper()
		if err := s.PrepareTransaction(ctx, api.JournalEntry{TxnID: id, HostID: "h", RuleID: "r", Transactional: true, Phase: "prepared", Cursor: -1, CreatedAt: time.Now().UTC()}, nil); err != nil {
			t.Fatal(err)
		}
	}
	order := func(id uuid.UUID) (int64, bool) {
		t.Helper()
		seq, known, err := s.StartOrder(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return seq, known
	}
	a := sampleTransaction(t, api.StatusCommitted, "r", "h")
	prepare(a.TransactionID)
	seqA, known := order(a.TransactionID)
	if !known {
		t.Fatal("a prepared entry has no start order")
	}
	if err := s.PersistResult(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearJournalEntry(ctx, a.TransactionID); err != nil {
		t.Fatal(err)
	}
	if seq, known := order(a.TransactionID); !known || seq != seqA {
		t.Fatalf("the committed transaction lost its start order with its journal entry: %d %v, want %d", seq, known, seqA)
	}
	// Recording the outcome again, with no journal entry, keeps the order.
	if err := s.PersistResult(ctx, a); err != nil {
		t.Fatal(err)
	}
	if seq, known := order(a.TransactionID); !known || seq != seqA {
		t.Fatalf("a second record of the outcome lost the start order: %d %v", seq, known)
	}
	b := uuid.New()
	prepare(b)
	if seqB, _ := order(b); seqB <= seqA {
		t.Fatalf("a later PREPARE got order %d, not after the committed transaction's %d", seqB, seqA)
	}
	// A transaction recorded without a PREPARE has no order.
	c := sampleTransaction(t, api.StatusErrored, "r", "h")
	if err := s.PersistResult(ctx, c); err != nil {
		t.Fatal(err)
	}
	if _, known := order(c.TransactionID); known {
		t.Fatal("a transaction that never prepared has a start order")
	}
	if _, known := order(uuid.New()); known {
		t.Fatal("an unknown transaction has a start order")
	}
}
