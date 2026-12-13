package engine_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/store"
)

// Hooks interpose only on the exact durable boundary under test; embedding
// preserves the optional atomic-outcome and journal capabilities.
type cancellationStore struct {
	*store.SQLite
	cancel                                                          context.CancelFunc
	prepareErr, errorPersist, errorDelete, errorRollback, errorFlag error
	pendingAtPrepare                                                bool
	persistCalls                                                    int
}

type postRollbackReadFailureStore struct {
	*store.SQLite
	finished bool
}

func (s *postRollbackReadFailureStore) PersistRollback(ctx context.Context, id uuid.UUID, results []api.RollbackResult, at time.Time) error {
	err := s.SQLite.PersistRollback(ctx, id, results, at)
	if err == nil {
		s.finished = true
	}
	return err
}

func (s *postRollbackReadFailureStore) PersistWholeRollback(ctx context.Context, id uuid.UUID, results []api.RollbackResult, at time.Time) error {
	err := s.SQLite.PersistWholeRollback(ctx, id, results, at)
	if err == nil {
		s.finished = true
	}
	return err
}

func (s *postRollbackReadFailureStore) LoadResolution(ctx context.Context, id uuid.UUID) (*store.Resolution, error) {
	if s.finished {
		return nil, errors.New("injected post-rollback resolution read failure")
	}
	return s.SQLite.LoadResolution(ctx, id)
}

func (s *cancellationStore) PrepareTransaction(ctx context.Context, en api.JournalEntry, pre []api.PreState) error {
	return s.PrepareAdmitted(ctx, en, pre, store.HostKeys{})
}

func (s *cancellationStore) PrepareAdmitted(ctx context.Context, en api.JournalEntry, pre []api.PreState, keys store.HostKeys) error {
	if s.prepareErr != nil {
		return s.prepareErr
	}
	err := s.SQLite.PrepareAdmitted(ctx, en, pre, keys)
	if err != nil {
		return err
	}
	r, err := s.LoadResolution(ctx, en.TxnID)
	if err != nil {
		return err
	}
	s.pendingAtPrepare = r != nil && !r.Resolved && !r.QuiescenceUnknown && r.Pending == nil
	return nil
}
func (s *cancellationStore) PersistOutcome(ctx context.Context, r *api.TransactionResult, m store.Resolution) error {
	s.persistCalls++
	if s.cancel != nil {
		s.cancel()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.errorPersist != nil {
		return s.errorPersist
	}
	return s.SQLite.PersistOutcome(ctx, r, m)
}
func (s *cancellationStore) ClearJournalEntry(ctx context.Context, id uuid.UUID) error {
	if s.errorDelete != nil {
		return s.errorDelete
	}
	return s.SQLite.ClearJournalEntry(ctx, id)
}
func (s *cancellationStore) PersistRollback(ctx context.Context, id uuid.UUID, rs []api.RollbackResult, at time.Time) error {
	if s.cancel != nil {
		s.cancel()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.errorRollback != nil {
		return s.errorRollback
	}
	return s.SQLite.PersistRollback(ctx, id, rs, at)
}
func (s *cancellationStore) MarkQuiescenceUnknown(ctx context.Context, id uuid.UUID, r store.Resolution) error {
	if s.errorFlag != nil {
		return s.errorFlag
	}
	return s.SQLite.MarkQuiescenceUnknown(ctx, id, r)
}

type cancelCapture struct {
	*filecontent.Handler
	cancel   context.CancelFunc
	captures int
}

func (h *cancelCapture) Capture(ctx context.Context, tr api.Transport, p api.Params) (*api.PreState, error) {
	h.captures++
	pre, err := h.Handler.Capture(ctx, tr, p)
	h.cancel()
	return pre, err
}

// @spec engine-transaction
// @ac AC-27
func TestCancellationAfterCaptureAdmission(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-27")
	f := newCancellationFixture(t)
	f.txn.Steps = f.txn.Steps[:1]
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := &cancelCapture{Handler: filecontent.New(), cancel: cancel}
	reg := handler.NewRegistry()
	reg.Register(h)
	f.engine = engine.New(engine.WithStore(f.store), engine.WithRegistry(reg))
	r := f.run(ctx, t, f.transport)
	if h.captures != 1 || len(r.Steps) != 0 || r.Status != api.StatusErrored || !r.HostUnchanged || !errors.Is(r.Error, context.Canceled) {
		t.Fatalf("admission result=%+v capture=%d", r, h.captures)
	}
	f.expectFile(t, 0, true)
	entries, err := f.store.LoadOpenJournalEntries(context.Background())
	if err != nil || len(entries) != 0 {
		t.Fatalf("canceled PREPARE: %v %v", entries, err)
	}
}

// @spec engine-transaction
// @ac AC-37
func TestCancellationDuringTerminalRecording(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-37")
	for _, restore := range []bool{false, true} {
		t.Run(map[bool]string{false: "committed", true: "rolled_back"}[restore], func(t *testing.T) {
			f := newCancellationFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			st := &cancellationStore{SQLite: f.store, cancel: cancel}
			reg := handler.NewRegistry()
			reg.Register(filecontent.New())
			opts := []engine.Option{engine.WithStore(st), engine.WithRegistry(reg)}
			if restore {
				opts = append(opts, engine.WithForceValidateFail())
			}
			f.engine = engine.New(opts...)
			result := f.run(ctx, t, f.transport)
			want := api.StatusCommitted
			if restore {
				want = api.StatusRolledBack
			}
			if result.Status != want || result.Error != nil || st.persistCalls != 1 || ctx.Err() == nil {
				t.Fatalf("recording result=%+v persists=%d", result, st.persistCalls)
			}
			for i := range f.files {
				f.expectFile(t, i, restore)
			}
			f.expectMarker(t, true, false)
		})
	}
}

// @spec engine-transaction
// @ac AC-32
func TestCancellationCleanupAndRecordFailures(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-32")
	for _, which := range []string{"delete", "persist", "early-flag"} {
		t.Run(which, func(t *testing.T) {
			f := newQualifiedCancellationFixture(t)
			st := &cancellationStore{SQLite: f.store}
			sentinel := errors.New("fixture " + which + " failure")
			switch which {
			case "delete":
				st.errorDelete = sentinel
			case "persist":
				st.errorPersist = sentinel
				f.transport.target = f.files[1]
				f.transport.mode = "partial"
			case "early-flag":
				st.errorFlag = sentinel
				f.transport.target = f.files[1]
				f.transport.mode = "disconnect"
			}
			reg := qualifiedFixtureRegistry()
			f.engine = engine.New(engine.WithStore(st), engine.WithRegistry(reg))
			result := f.run(context.Background(), t, f.transport)
			if !errors.Is(result.Error, sentinel) {
				t.Fatalf("required error hidden: %+v", result)
			}
			entries, err := f.store.LoadOpenJournalEntries(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			switch which {
			case "delete":
				if result.Status != api.StatusCommitted || len(entries) != 0 {
					t.Fatalf("resolved delete failure replayable: %+v %v", result, entries)
				}
				f.expectMarker(t, true, false)
			case "persist":
				if result.Status != api.StatusErrored || !result.HostUnchanged || len(entries) != 1 {
					t.Fatalf("unrecorded restored result: %+v %v", result, entries)
				}
				marker, err := f.store.LoadResolution(context.Background(), f.txn.ID)
				if err != nil || marker.Resolved {
					t.Fatalf("invented terminal marker: %+v %v", marker, err)
				}
			case "early-flag":
				f.expectMarker(t, false, true)
				if len(entries) != 0 {
					t.Fatalf("terminal unknown selected: %v", entries)
				}
			}
		})
	}
}

// @spec engine-transaction
// @ac AC-33
func TestCancellationDuringManualRollback(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-33")
	for _, recordFailure := range []bool{false, true} {
		t.Run(map[bool]string{false: "recorded", true: "record-failure"}[recordFailure], func(t *testing.T) {
			f := newCancellationFixture(t)
			committed := f.run(context.Background(), t, f.transport)
			if committed.Status != api.StatusCommitted {
				t.Fatal(committed)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			st := &cancellationStore{SQLite: f.store}
			if recordFailure {
				st.errorRollback = errors.New("manual record failure")
			}
			reg := handler.NewRegistry()
			reg.Register(filecontent.New())
			e := engine.New(engine.WithStore(st), engine.WithRegistry(reg))
			// The fixture cancels after the first restoration write has happened.
			f.transport.target = f.files[2]
			f.transport.mode = "cancel-success"
			f.transport.cancel = cancel
			rr, err := e.RollbackTransaction(ctx, f.transport, &api.TransactionRecord{ID: f.txn.ID, Steps: committed.Steps, PreStates: committed.PreStates})
			if err != nil || rr == nil || !rr.Success || ctx.Err() == nil {
				t.Fatalf("manual result=%+v error=%v", rr, err)
			}
			for i := range f.files {
				f.expectFile(t, i, true)
			}
			if strings.Contains(rr.Detail, "WARNING") != recordFailure {
				t.Fatalf("record warning=%q", rr.Detail)
			}
		})
	}
}

// @spec engine-transaction
// @ac AC-34
func TestExecutePlanPreparedBeforeMutation(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-34")
	for _, arm := range []string{"fresh", "stale", "prepare-failure"} {
		t.Run(arm, func(t *testing.T) {
			f := newCancellationFixture(t)
			st := &cancellationStore{SQLite: f.store}
			reg := handler.NewRegistry()
			reg.Register(filecontent.New())
			e := engine.New(engine.WithStore(st), engine.WithRegistry(reg))
			rule := multiStepRule([]api.RemediationStep{{Mechanism: "file_content", Params: f.txn.Steps[0].Params}})
			plan, err := e.PlanTransaction(context.Background(), f.transport, rule)
			if err != nil {
				t.Fatal(err)
			}
			plan.HostID = f.txn.HostID
			if arm == "stale" {
				if err := os.WriteFile(f.files[0], []byte("external change"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if arm == "prepare-failure" {
				st.prepareErr = errors.New("prepare failed")
			}
			result, err := e.ExecutePlan(context.Background(), f.transport, plan)
			switch arm {
			case "fresh":
				if err != nil || result == nil || result.Status != api.StatusCommitted || !st.pendingAtPrepare {
					t.Fatalf("no PREPARE before mutation: %+v %v prepared=%v", result, err, st.pendingAtPrepare)
				}
				f.expectFile(t, 0, false)
			case "stale":
				var stale *api.PlanStaleError
				if !errors.As(err, &stale) || st.pendingAtPrepare {
					t.Fatalf("stale=%v prepared=%v", err, st.pendingAtPrepare)
				}
				body, _ := os.ReadFile(f.files[0])
				if string(body) != "external change" {
					t.Fatal("stale plan mutated host")
				}
			case "prepare-failure":
				if err != nil || result == nil || result.Status != api.StatusErrored || len(result.Steps) != 0 {
					t.Fatalf("failed PREPARE: %+v %v", result, err)
				}
				f.expectFile(t, 0, true)
			}
		})
	}
}

// @spec engine-transaction
// @ac AC-30
func TestQualifiedFixtureCapturedFootprint(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-30")
	for _, exists := range []bool{false, true} {
		t.Run(map[bool]string{false: "absent", true: "present"}[exists], func(t *testing.T) {
			f := newQualifiedCancellationFixture(t)
			f.txn.Steps = f.txn.Steps[:1]
			if !exists {
				if err := os.Remove(f.files[0]); err != nil {
					t.Fatal(err)
				}
			}
			if exists {
				if err := os.Chmod(f.files[0], 0640); err != nil {
					t.Fatal(err)
				}
			}
			f.transport.target = f.files[0]
			f.transport.mode = "partial"
			result := f.run(context.Background(), t, f.transport)
			if result.Status != api.StatusRolledBack || !result.HostUnchanged || result.Steps[0].Success {
				t.Fatalf("qualified restore=%+v", result)
			}
			if exists {
				f.expectFile(t, 0, true)
				info, err := os.Stat(f.files[0])
				if err != nil || info.Mode().Perm() != 0640 {
					t.Fatalf("mode not restored: %v %v", info, err)
				}
			} else if _, err := os.Stat(f.files[0]); !os.IsNotExist(err) {
				t.Fatalf("new file survives: %v", err)
			}
			f.expectMarker(t, true, false)
		})
	}
}

// Hide the optional rollback writer while retaining SQLite's safety reads.
type resolutionOnlyStore struct {
	*store.SQLite
	PersistRollback struct{}
}

// @spec engine-transaction
// @ac AC-33
func TestManualRollbackResolutionWithoutWriterAfterCancel(t *testing.T) {
	f := newCancellationFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if r := f.run(ctx, t, f.transport); r.Status != api.StatusCommitted {
		t.Fatal(r)
	}
	rec, err := f.store.Get(ctx, f.txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	reg := handler.NewRegistry()
	reg.Register(filecontent.New())
	e := engine.New(engine.WithStore(&resolutionOnlyStore{SQLite: f.store}), engine.WithRegistry(reg))
	f.transport.target, f.transport.mode, f.transport.cancel = f.files[2], "cancel-success", cancel
	r, err := e.RollbackTransaction(ctx, f.transport, rec)
	for i := range f.files {
		f.expectFile(t, i, true)
	}
	if stored, readErr := f.store.Get(context.Background(), f.txn.ID); readErr != nil || stored == nil || stored.Status != api.StatusCommitted {
		t.Fatalf("store without writer: %+v %v", stored, readErr)
	}
	if err != nil || r == nil || !r.Success || ctx.Err() != context.Canceled {
		t.Fatalf("unconfirmed inverse without rollback writer: %+v %v", r, err)
	}
}
