package engine

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

// inMemoryStore is a non-durable [Store] kept from before the SQLite
// implementation landed. Tests use it when a real SQLite file would add
// unnecessary fixture cost. Production code wires the SQLite store via
// [Engine.WithStore].
type inMemoryStore struct {
	mu        sync.Mutex
	pre       map[uuid.UUID][]api.PreState
	results   map[uuid.UUID]*api.TransactionResult
	journal   map[uuid.UUID]api.JournalEntry
	rollbacks map[uuid.UUID][]api.RollbackResult
	deadmen   map[uuid.UUID]store.RetainedDeadman
}

func newInMemoryStore() *inMemoryStore {
	return &inMemoryStore{
		pre:       make(map[uuid.UUID][]api.PreState),
		results:   make(map[uuid.UUID]*api.TransactionResult),
		journal:   make(map[uuid.UUID]api.JournalEntry),
		rollbacks: make(map[uuid.UUID][]api.RollbackResult),
		deadmen:   make(map[uuid.UUID]store.RetainedDeadman),
	}
}

func (s *inMemoryStore) RecordDeadman(_ context.Context, id uuid.UUID, legs []store.DeadmanLeg, firesAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.journal[id]
	s.deadmen[id] = store.RetainedDeadman{TransactionID: id, HostID: entry.HostID, UniqueID: entry.HostUUID, FiresAt: firesAt, Legs: append([]store.DeadmanLeg(nil), legs...)}
	return nil
}

func (s *inMemoryStore) ClearDeadman(_ context.Context, id uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.deadmen, id)
	return nil
}

// The in-memory store keeps retained deadman records; a signature that
// drifted from the interface would drop them from every hold check.
var _ retainedDeadmanStore = (*inMemoryStore)(nil)

func (s *inMemoryStore) RetainedDeadmen(_ context.Context, keys store.HostKeys, exclude uuid.UUID) ([]store.RetainedDeadman, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.RetainedDeadman
	for id, record := range s.deadmen {
		if id != exclude && keys.Matches(record.HostID, record.UniqueID) {
			record.ByUniqueID = keys.MatchedByUniqueIDOnly(record.HostID, record.UniqueID)
			out = append(out, record)
		}
	}
	return out, nil
}

func (s *inMemoryStore) PersistPreStates(_ context.Context, txnID uuid.UUID, preStates []api.PreState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]api.PreState, len(preStates))
	copy(cp, preStates)
	s.pre[txnID] = cp
	return nil
}

func (s *inMemoryStore) PersistResult(_ context.Context, result *api.TransactionResult) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.results[result.TransactionID] = result
	return nil
}

func (s *inMemoryStore) LoadPreStates(_ context.Context, txnID uuid.UUID) ([]api.PreState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pre[txnID], nil
}

// PersistRollback implements the optional RollbackStore so engine tests can
// assert the engine records a rollback outcome after a successful revert.
func (s *inMemoryStore) PersistRollback(_ context.Context, txnID uuid.UUID, results []api.RollbackResult, rolledBackAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]api.RollbackResult, len(results))
	copy(cp, results)
	s.rollbacks[txnID] = cp
	if r, ok := s.results[txnID]; ok {
		r.Status = api.StatusRolledBack
		t := rolledBackAt
		r.RolledBackAt = &t
	}
	return nil
}

// inMemoryStore implements the optional JournalStore so engine tests
// exercise the crash-recovery journal path. "Open" mirrors the SQLite
// semantics: a journal entry with no persisted result.
func (s *inMemoryStore) PrepareTransaction(_ context.Context, entry api.JournalEntry, preStates []api.PreState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]api.PreState, len(preStates))
	copy(cp, preStates)
	s.pre[entry.TxnID] = cp
	s.journal[entry.TxnID] = entry
	return nil
}

func (s *inMemoryStore) AdvanceJournalCursor(_ context.Context, txnID uuid.UUID, cursor int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.journal[txnID]; ok {
		e.Cursor = cursor
		e.Phase = "applying"
		s.journal[txnID] = e
	}
	return nil
}

func (s *inMemoryStore) LoadOpenJournalEntries(_ context.Context) ([]api.JournalEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []api.JournalEntry
	for id, e := range s.journal {
		if _, done := s.results[id]; !done {
			out = append(out, e)
		}
	}
	return out, nil
}

func (s *inMemoryStore) ClearJournalEntry(_ context.Context, txnID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.journal, txnID)
	return nil
}

// noopDeadman is a [DeadmanArmer] that records arm/cancel calls without
// scheduling anything on the host. Replaced by the at(1)/systemd-run
// implementation. Until then control-channel-sensitive changes appear
// armed but do not have
// a real out-of-band rollback path; rules that require true atomicity
// in the presence of control-channel risk should not be remediated
// against production hosts before Week 16.
type noopDeadman struct{}

func (noopDeadman) Arm(_ context.Context, _ api.Transport, _ uuid.UUID, _ []api.PreState) (string, int64, error) {
	return "/tmp/kensa-rollback-noop.sh", time.Now().Add(120 * time.Second).Unix(), nil
}

func (noopDeadman) Cancel(_ context.Context, _ api.Transport, _ uuid.UUID) error {
	return nil
}

func (noopDeadman) DeadmanState(id uuid.UUID) (store.RetainedDeadman, bool) {
	return store.RetainedDeadman{TransactionID: id}, true
}

// noopEventBus is a no-op [EventBus] used when the caller does not wire
// a real bus. Engine hooks publish to it freely; nothing is ever
// delivered to subscribers.
type noopEventBus struct{}

func (noopEventBus) Publish(_ context.Context, _ api.Event) error { return nil }

func (noopEventBus) Subscribe(ctx context.Context, _ api.EventFilter) (<-chan api.Event, error) {
	ch := make(chan api.Event)
	go func() {
		<-ctx.Done()
		close(ch)
	}()
	return ch, nil
}
