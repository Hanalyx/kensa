package engine

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// journalClearFailingStore fails only the deletion of a finished
// transaction's journal row, the last write of a clean commit.
type journalClearFailingStore struct{ *store.SQLite }

func (journalClearFailingStore) ClearJournalEntry(context.Context, uuid.UUID) error {
	return errors.New("injected: clear journal failed")
}

func cleanupFixture(t *testing.T) (string, *store.SQLite, *FakeHandler, *handler.Registry) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s.db")
	s, err := store.OpenSQLite(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	h := &FakeHandler{HandlerName: "owned", IsCapturable: true}
	reg := handler.NewRegistry()
	reg.Register(h)
	return path, s, h, reg
}

// runIdentified is runOwned with the fake target's identity recorded, so
// recovery can show the target is the machine the run changed.
func runIdentified(t *testing.T, e *Engine, h *FakeHandler, host string) (*api.Transaction, *api.TransactionResult) {
	t.Helper()
	ctx := context.Background()
	txn := &api.Transaction{ID: uuid.New(), HostID: host, RuleID: "cleanup", Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
	if err := e.prepare(ctx, txn, ownedPre(h), store.HostKeys{}, FakeObservedIdentity(FakeTargetIdentity)); err != nil {
		t.Fatal(err)
	}
	return txn, e.executePrepared(e.withExecution(ctx, txn), NewFakeTransport(), txn, txn.StartedAt, ownedPre(h), true, nil)
}

func ownedPre(h *FakeHandler) []api.PreState {
	return []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}}}
}

func newWorkOn(ctx context.Context, e *Engine, h *FakeHandler, host string) *api.TransactionResult {
	r, err := e.Run(ctx, NewFakeTransport(), &api.Transaction{ID: uuid.New(), HostID: host, RuleID: "next", Transactional: true,
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}, false)
	if err != nil {
		return &api.TransactionResult{Status: api.StatusErrored, Error: err}
	}
	return r
}

// A run that committed but could not clear its retained deadman record
// holds the host: new work there is refused with a host-held error of kind
// retained_deadman naming the run, and an acknowledged recovery that
// confirms the legs gone releases it.
//
// @spec pkg-held-host-integration
// @ac AC-13
func TestAnUnclearedDeadmanRecordHoldsTheHostUntilRecovered(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-13")
	ctx := context.Background()
	_, s, h, reg := cleanupFixture(t)
	txn, result := runIdentified(t, New(WithStore(clearFailingStore{s}), WithRegistry(reg), WithDeadman(&retainedFailureTimer{})), h, "h")
	if result.Status != api.StatusCommitted || result.Error == nil || !strings.Contains(result.Error.Error(), "injected: clear retained deadman failed") {
		t.Fatalf("the run did not commit with the failed clear reported: %s %v", result.Status, result.Error)
	}
	timer := &recordedTimer{confirm: true}
	e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer))
	refused := newWorkOn(ctx, e, h, "h")
	var held *api.HostHeldError
	if !errors.As(refused.Error, &held) || held.Kind != api.HoldRetainedDeadman || len(held.Holders) != 1 || held.Holders[0].TransactionID != txn.ID || held.Holders[0].Host != "h" || !refused.HostUnchanged {
		t.Fatalf("new work is not held by the uncleared record: %+v %v", held, refused.Error)
	}
	report, err := e.RecoverAcknowledged(ctx, NewFakeTransport(), "h", txn.ID)
	if err != nil || len(report.Acknowledged) != 1 || timer.calls != 1 {
		t.Fatalf("recovery did not release the record: %+v %v calls=%d", report, err, timer.calls)
	}
	if after := newWorkOn(ctx, e, h, "h"); after.Status != api.StatusCommitted || errors.Is(after.Error, api.ErrHostHeld) {
		t.Fatalf("the host is still held after recovery: %s %v", after.Status, after.Error)
	}
}

// A run that committed but could not delete its journal row leaves a stale
// row behind, and it holds nothing: new work on the host is admitted, an
// older interrupted entry on the host is not ordered behind it, and
// recovery neither lists nor touches it.
//
// @spec pkg-held-host-integration
// @ac AC-14
func TestAStaleJournalRowOfACommittedRunHoldsNothing(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-14")
	ctx := context.Background()
	path, s, h, reg := cleanupFixture(t)
	stale, result := runIdentified(t, New(WithStore(journalClearFailingStore{s}), WithRegistry(reg), WithDeadman(&retainedFailureTimer{})), h, "h")
	if result.Status != api.StatusCommitted || result.Error == nil || !strings.Contains(result.Error.Error(), "clear journal failed") {
		t.Fatalf("the run did not commit with the failed clear reported: %s %v", result.Status, result.Error)
	}
	if _, err := s.LoadJournalEntry(ctx, stale.ID); err != nil {
		t.Fatalf("the stale journal row is not there: %v", err)
	}
	if found, err := s.UnfinishedOn(ctx, store.HostNames("h"), uuid.Nil); err != nil || len(found) != 0 {
		t.Fatalf("the stale row is unfinished work: %+v %v", found, err)
	}
	e := New(WithStore(s), WithRegistry(reg))
	if r := newWorkOn(ctx, e, h, "h"); r.Status != api.StatusCommitted || r.Error != nil {
		t.Fatalf("new work on the host is not admitted beside the stale row: %s %v", r.Status, r.Error)
	}

	// An interrupted entry on the host, placed before the stale row in
	// start order, as a store shared with a build without the admission
	// gate can hold it.
	open := &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "open", Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
	if err := e.prepare(ctx, open, ownedPre(h), store.HostKeys{}, FakeObservedIdentity(FakeTargetIdentity)); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE recover_journal SET start_seq=(SELECT MAX(start_seq) FROM recover_journal)+1 WHERE txn_id=?`, stale.ID.String()); err != nil {
		t.Fatal(err)
	}
	if newer, err := s.NewerJournalEntries(ctx, open.ID, store.HostNames("h")); err != nil || len(newer) != 0 {
		t.Fatalf("the interrupted entry is ordered behind the stale row: %v %v", newer, err)
	}
	listed, err := s.LoadRecoverableJournalEntries(ctx)
	if err != nil || len(listed) != 1 || listed[0].TxnID != open.ID {
		t.Fatalf("recovery lists %+v, %v; want only %s", listed, err, open.ID)
	}
	report, err := e.RecoverReport(ctx, NewFakeTransport(), "h")
	if err != nil || len(report.Refusals) != 0 || len(report.Results) != 1 || report.Results[0].TransactionID != open.ID {
		t.Fatalf("recovery did not restore the interrupted entry alone: %+v %v", report, err)
	}
	if _, err := s.LoadJournalEntry(ctx, stale.ID); err != nil {
		t.Fatalf("recovery touched the stale row: %v", err)
	}
}
