package engine_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
	"github.com/Hanalyx/kensa/internal/store"
)

// How the readBackHandler's rollback behaves.
const (
	// restoreCorrect runs the production rollback.
	restoreCorrect = "correct"
	// restoreWrongMode runs the production rollback and then leaves the
	// file 0644 instead of its captured 0600, while reporting success: a
	// handler that misses the mode.
	restoreWrongMode = "wrong-mode"
	// restoreUnreadable runs the production rollback, and every capture
	// after it fails, so the restoration cannot be read back.
	restoreUnreadable = "unreadable"
	// restoreFails reports a failed rollback and changes nothing.
	restoreFails = "fails"
)

// readBackHandler is the production file_content handler with a rollback
// whose outcome the test chooses.
type readBackHandler struct {
	*filecontent.Handler
	mu        sync.Mutex
	mode      string
	rollbacks int
}

func (h *readBackHandler) set(mode string) {
	h.mu.Lock()
	h.mode = mode
	h.mu.Unlock()
}

func (h *readBackHandler) Capture(ctx context.Context, tr api.Transport, params api.Params) (*api.PreState, error) {
	h.mu.Lock()
	unreadable := h.mode == restoreUnreadable && h.rollbacks > 0
	h.mu.Unlock()
	if unreadable {
		return nil, errors.New("induced read-back failure")
	}
	return h.Handler.Capture(ctx, tr, params)
}

func (h *readBackHandler) Rollback(ctx context.Context, tr api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	h.mu.Lock()
	h.rollbacks++
	mode := h.mode
	h.mu.Unlock()
	if mode == restoreFails {
		return &api.RollbackResult{Success: false, Detail: "induced rollback failure"}, nil
	}
	rr, err := h.Handler.Rollback(ctx, tr, pre)
	if err != nil || rr == nil || !rr.Success || mode != restoreWrongMode {
		return rr, err
	}
	path, _ := pre.Data["path"].(string)
	if err := os.Chmod(path, 0o644); err != nil {
		return nil, err
	}
	return rr, nil
}

// readBackFixture is a one-step file_content cancellation fixture whose
// handler is a readBackHandler in the given mode.
func readBackFixture(t *testing.T, mode string, options ...engine.Option) (*cancellationFixture, *readBackHandler) {
	t.Helper()
	f := newCancellationFixture(t)
	f.txn.Steps = f.txn.Steps[:1]
	h := &readBackHandler{Handler: filecontent.New(), mode: mode}
	registry := handler.NewRegistry()
	registry.Register(h)
	opts := []engine.Option{engine.WithStore(f.store), engine.WithRegistry(registry)}
	f.engine = engine.New(append(opts, options...)...)
	return f, h
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func loadMarker(t *testing.T, f *cancellationFixture) *store.Resolution {
	t.Helper()
	marker, err := f.store.LoadResolution(context.Background(), f.txn.ID)
	if err != nil || marker == nil {
		t.Fatalf("resolution marker: %+v %v", marker, err)
	}
	return marker
}

func rollbackDetail(r *api.TransactionResult, index int) string {
	for _, rb := range r.RollbackResults {
		if rb.StepIndex == index {
			return rb.Detail
		}
	}
	return ""
}

// @spec engine-transaction
// @ac AC-67
func TestInlineRollbackIsHeldToItsReadBack(t *testing.T) {
	t.Run("engine-transaction/AC-67/a rollback that leaves the mode wrong is not clean", func(t *testing.T) {
		f, h := readBackFixture(t, restoreWrongMode, engine.WithForceValidateFail())
		r := f.run(context.Background(), t, f.transport)
		if h.rollbacks != 1 || fileMode(t, f.files[0]) != 0o644 {
			t.Fatalf("the wrong rollback did not run as set up: rollbacks=%d mode=%o", h.rollbacks, fileMode(t, f.files[0]))
		}
		if r.Status != api.StatusRollbackFailed || r.HostUnchanged || r.RolledBackAt != nil {
			t.Fatalf("status=%s unchanged=%v rolledBackAt=%v, want rollback_failed, false and nil", r.Status, r.HostUnchanged, r.RolledBackAt)
		}
		if r.Error == nil || !strings.Contains(r.Error.Error(), "step 0: its rollback reported the step restored, but its state read back differs from the captured pre-state") {
			t.Fatalf("error does not name the diverging read-back: %v", r.Error)
		}
		if len(r.RollbackResults) != 1 || r.RollbackResults[0].Success || !strings.Contains(rollbackDetail(r, 0), "its state read back differs from the captured pre-state, so the step is not restored") || !strings.Contains(rollbackDetail(r, 0), "[post-state: DIVERGES from pre-state]") {
			t.Fatalf("rollback results: %+v, want step 0 failed with the divergence in its Detail", r.RollbackResults)
		}
		if r.Envelope == nil || len(r.Envelope.RollbackResults) != 1 || r.Envelope.RollbackResults[0].Success {
			t.Fatalf("envelope rollback results: %+v, want step 0 failed as in the result", r.Envelope)
		}
		if m := loadMarker(t, f); m.Resolved || len(m.Pending) != 1 || m.Pending[0] != 0 {
			t.Fatalf("marker: %+v, want unresolved with pending [0]", m)
		}
	})
	t.Run("engine-transaction/AC-67/a rollback that reads back equal is clean", func(t *testing.T) {
		f, _ := readBackFixture(t, restoreCorrect, engine.WithForceValidateFail())
		r := f.run(context.Background(), t, f.transport)
		f.expectFile(t, 0, true)
		if r.Status != api.StatusRolledBack || !r.HostUnchanged || r.Error != nil || !strings.Contains(rollbackDetail(r, 0), "[post-state: matches pre-state]") {
			t.Fatalf("status=%s unchanged=%v err=%v detail=%q, want a clean rolled_back", r.Status, r.HostUnchanged, r.Error, rollbackDetail(r, 0))
		}
		if m := loadMarker(t, f); !m.Resolved || len(m.Pending) != 0 {
			t.Fatalf("marker: %+v, want resolved", m)
		}
	})
}

// @spec engine-transaction
// @ac AC-68
func TestInlineRollbackThatCannotBeReadBackIsNotClean(t *testing.T) {
	t.Run("engine-transaction/AC-68/an unreadable restoration is not clean", func(t *testing.T) {
		f, _ := readBackFixture(t, restoreUnreadable, engine.WithForceValidateFail())
		r := f.run(context.Background(), t, f.transport)
		f.expectFile(t, 0, true)
		if r.Status != api.StatusRollbackFailed || r.HostUnchanged {
			t.Fatalf("status=%s unchanged=%v, want rollback_failed and false", r.Status, r.HostUnchanged)
		}
		if r.Error == nil || !strings.Contains(r.Error.Error(), "step 0: its rollback reported the step restored, but its state could not be read back") {
			t.Fatalf("error does not name the missing read-back: %v", r.Error)
		}
		if len(r.RollbackResults) != 1 || r.RollbackResults[0].Success || !strings.Contains(rollbackDetail(r, 0), "its state could not be read back, so the step is not restored") || !strings.Contains(rollbackDetail(r, 0), "[post-state: unobserved]") {
			t.Fatalf("rollback results: %+v, want step 0 failed as unobserved", r.RollbackResults)
		}
		if m := loadMarker(t, f); m.Resolved || len(m.Pending) != 1 || m.Pending[0] != 0 {
			t.Fatalf("marker: %+v, want unresolved with pending [0]", m)
		}
	})
}

// prepareInterrupted journals the fixture's transaction as interrupted
// after its step changed the file, as a run cut off during apply leaves it.
func prepareInterrupted(t *testing.T, f *cancellationFixture) {
	t.Helper()
	ctx := context.Background()
	pre, err := filecontent.New().Capture(ctx, f.transport, f.txn.Steps[0].Params)
	if err != nil {
		t.Fatal(err)
	}
	pre.StepIndex = 0
	entry := api.JournalEntry{TargetIdentity: engine.FakeObservedIdentity(engine.FakeTargetIdentity), TxnID: f.txn.ID, HostID: f.txn.HostID, RuleID: f.txn.RuleID, Transactional: true, Phase: "applying", Cursor: 0, Intent: f.txn.Steps, CreatedAt: time.Now().UTC()}
	if err := f.store.PrepareTransaction(ctx, entry, []api.PreState{*pre}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.files[0], []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// @spec engine-transaction
// @ac AC-70
func TestRecoveryIsHeldToItsReadBack(t *testing.T) {
	ctx := context.Background()
	var lastReport *engine.RecoveryReport
	replay := func(t *testing.T, mode string) (*cancellationFixture, *api.TransactionResult) {
		t.Helper()
		f, _ := readBackFixture(t, mode)
		prepareInterrupted(t, f)
		report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		if err != nil || len(report.Results) != 1 {
			t.Fatalf("recovery: %+v %v", report, err)
		}
		lastReport = report
		return f, report.Results[0]
	}
	// failedRecord checks that a diverging step is recorded as not restored
	// in the result's rollback results and in the report's step outcomes.
	failedRecord := func(t *testing.T, f *cancellationFixture, r *api.TransactionResult, want rollbackoutcome.Class) {
		t.Helper()
		if len(r.RollbackResults) != 1 || (want == rollbackoutcome.Failed) == r.RollbackResults[0].Success {
			t.Fatalf("rollback results: %+v, want step 0 class %s", r.RollbackResults, want)
		}
		if want == rollbackoutcome.Failed && !strings.Contains(r.RollbackResults[0].Detail, "so the step is not restored") {
			t.Fatalf("rollback detail %q does not name the read-back", r.RollbackResults[0].Detail)
		}
		outcomes := lastReport.StepOutcomes[f.txn.ID]
		if len(outcomes) != 1 || outcomes[0].Class != want {
			t.Fatalf("step outcomes: %+v, want step 0 %s", outcomes, want)
		}
	}
	t.Run("engine-transaction/AC-70/replay with a diverging restoration is not recovered", func(t *testing.T) {
		f, r := replay(t, restoreWrongMode)
		if r.Status != api.StatusRollbackFailed || r.HostUnchanged {
			t.Fatalf("status=%s unchanged=%v, want rollback_failed and false", r.Status, r.HostUnchanged)
		}
		if m := loadMarker(t, f); m.Resolved || len(m.Pending) != 1 || m.Pending[0] != 0 {
			t.Fatalf("marker: %+v, want unresolved with pending [0]", m)
		}
		failedRecord(t, f, r, rollbackoutcome.Failed)
	})
	t.Run("engine-transaction/AC-70/replay with a restoration that reads back equal is recovered", func(t *testing.T) {
		f, r := replay(t, restoreCorrect)
		f.expectFile(t, 0, true)
		if r.Status != api.StatusRecovered || !r.HostUnchanged || r.Error != nil {
			t.Fatalf("status=%s unchanged=%v err=%v, want recovered, true and nil", r.Status, r.HostUnchanged, r.Error)
		}
		failedRecord(t, f, r, rollbackoutcome.Restored)
	})
	resume := func(t *testing.T, mode string) (*cancellationFixture, *api.TransactionResult) {
		t.Helper()
		h := &readBackHandler{Handler: filecontent.New(), mode: restoreCorrect}
		registry := handler.NewRegistry()
		registry.Register(h)
		f, _ := cutRecovery(t, engine.WithDeadman(&legsGone{}), engine.WithRegistry(registry))
		h.set(mode)
		report, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, f.txn.ID)
		if err != nil || len(report.Results) != 1 {
			t.Fatalf("resume: %+v %v", report, err)
		}
		lastReport = report
		return f, report.Results[0]
	}
	t.Run("engine-transaction/AC-70/a resumed restoration that diverges is not rolled back", func(t *testing.T) {
		f, r := resume(t, restoreWrongMode)
		if r.Status != api.StatusRollbackFailed || r.HostUnchanged || r.Error == nil {
			t.Fatalf("status=%s unchanged=%v err=%v, want rollback_failed, false and an error", r.Status, r.HostUnchanged, r.Error)
		}
		record, err := f.store.Get(ctx, f.txn.ID)
		if err != nil || record.Status == api.StatusRolledBack {
			t.Fatalf("record: %+v %v, want it not rolled_back", record, err)
		}
		if m := loadMarker(t, f); m.Resolved || len(m.Pending) == 0 {
			t.Fatalf("marker: %+v, want unresolved with a pending step", m)
		}
		failedRecord(t, f, r, rollbackoutcome.Failed)
	})
	t.Run("engine-transaction/AC-70/a resumed restoration that reads back equal is rolled back", func(t *testing.T) {
		f, r := resume(t, restoreCorrect)
		if r.Status != api.StatusRolledBack || !r.HostUnchanged || r.Error != nil {
			t.Fatalf("status=%s unchanged=%v err=%v, want rolled_back, true and nil", r.Status, r.HostUnchanged, r.Error)
		}
		if m := loadMarker(t, f); !m.Resolved {
			t.Fatalf("marker: %+v, want resolved", m)
		}
		failedRecord(t, f, r, rollbackoutcome.Restored)
	})
}

// @spec engine-transaction
// @ac AC-71
func TestManualRollbackIsHeldToItsReadBack(t *testing.T) {
	ctx := context.Background()
	manual := func(t *testing.T, mode string) (*cancellationFixture, *api.RollbackResult) {
		t.Helper()
		f, h := readBackFixture(t, restoreFails, engine.WithForceValidateFail())
		first := f.run(ctx, t, f.transport)
		if first.Status != api.StatusRollbackFailed {
			t.Fatalf("set-up run status=%s, want rollback_failed", first.Status)
		}
		h.set(mode)
		record, err := f.store.Get(ctx, f.txn.ID)
		if err != nil {
			t.Fatal(err)
		}
		res, err := f.engine.RollbackTransaction(ctx, f.transport, record)
		if err != nil || res == nil {
			t.Fatalf("manual rollback: %+v %v", res, err)
		}
		return f, res
	}
	t.Run("engine-transaction/AC-71/a manual restoration that diverges is a failure", func(t *testing.T) {
		f, res := manual(t, restoreWrongMode)
		if res.Success || !strings.Contains(res.Detail, "its state read back differs from the captured pre-state") {
			t.Fatalf("manual result: %+v, want a failure naming the diverging read-back", res)
		}
		record, err := f.store.Get(ctx, f.txn.ID)
		if err != nil || record.Status != api.StatusRollbackFailed {
			t.Fatalf("record: %+v %v, want rollback_failed", record, err)
		}
		if m := loadMarker(t, f); m.Resolved || len(m.Pending) != 1 || m.Pending[0] != 0 {
			t.Fatalf("marker: %+v, want unresolved with pending [0]", m)
		}
	})
	t.Run("engine-transaction/AC-71/a manual restoration whose journal cannot be read is a failure", func(t *testing.T) {
		f, h := readBackFixture(t, restoreFails, engine.WithForceValidateFail())
		if first := f.run(ctx, t, f.transport); first.Status != api.StatusRollbackFailed {
			t.Fatalf("set-up run status=%s, want rollback_failed", first.Status)
		}
		h.set(restoreCorrect)
		record, err := f.store.Get(ctx, f.txn.ID)
		if err != nil {
			t.Fatal(err)
		}
		registry := handler.NewRegistry()
		registry.Register(h)
		flaky := &journalReadFailsOn{SQLite: f.store, failOn: 2}
		res, err := engine.New(engine.WithStore(flaky), engine.WithRegistry(registry)).RollbackTransaction(ctx, f.transport, record)
		if err != nil || res == nil {
			t.Fatalf("manual rollback: %+v %v", res, err)
		}
		if flaky.reads < 2 {
			t.Fatalf("the journal was read %d times; the read-back's read never happened", flaky.reads)
		}
		f.expectFile(t, 0, true)
		if res.Success || !strings.Contains(res.Detail, "its state could not be read back") {
			t.Fatalf("manual result: %+v, want a failure: the read-back could not be made", res)
		}
		if m := loadMarker(t, f); m.Resolved || len(m.Pending) != 1 || m.Pending[0] != 0 {
			t.Fatalf("marker: %+v, want unresolved with pending [0]", m)
		}
	})
	t.Run("engine-transaction/AC-71/a manual restoration that reads back equal succeeds", func(t *testing.T) {
		f, res := manual(t, restoreCorrect)
		f.expectFile(t, 0, true)
		if !res.Success {
			t.Fatalf("manual result: %+v, want success", res)
		}
		record, err := f.store.Get(ctx, f.txn.ID)
		if err != nil || record.Status != api.StatusRolledBack {
			t.Fatalf("record: %+v %v, want rolled_back", record, err)
		}
	})
}

// journalReadFailsOn is the SQLite store whose failOn-th journal read fails.
type journalReadFailsOn struct {
	*store.SQLite
	failOn int
	reads  int
}

func (s *journalReadFailsOn) LoadJournalEntry(ctx context.Context, id uuid.UUID) (api.JournalEntry, error) {
	s.reads++
	if s.reads == s.failOn {
		return api.JournalEntry{}, errors.New("journal read failed")
	}
	return s.SQLite.LoadJournalEntry(ctx, id)
}

// journalMangledOn is the SQLite store whose failOn-th journal read returns
// the entry changed by mangle.
type journalMangledOn struct {
	*store.SQLite
	failOn int
	reads  int
	mangle func(*api.JournalEntry)
}

func (s *journalMangledOn) LoadJournalEntry(ctx context.Context, id uuid.UUID) (api.JournalEntry, error) {
	s.reads++
	e, err := s.SQLite.LoadJournalEntry(ctx, id)
	if err == nil && s.reads == s.failOn {
		s.mangle(&e)
	}
	return e, err
}

// A manual rollback of a step whose kept journal entry does not hold it
// exactly once with its parameters is a failure: the step cannot be read
// back, so it is not taken as restored.
//
// @spec engine-transaction
// @ac AC-77
func TestManualRollbackWithAMalformedJournalIsNotClean(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name   string
		mangle func(*api.JournalEntry)
	}{
		{"the step appears twice", func(e *api.JournalEntry) { e.Intent = append(e.Intent, e.Intent[0]) }},
		{"the step has no parameters", func(e *api.JournalEntry) { e.Intent[0].Params = nil }},
		{"the step is missing", func(e *api.JournalEntry) { e.Intent = nil }},
	} {
		t.Run("engine-transaction/AC-77/"+c.name, func(t *testing.T) {
			f, h := readBackFixture(t, restoreFails, engine.WithForceValidateFail())
			if first := f.run(ctx, t, f.transport); first.Status != api.StatusRollbackFailed {
				t.Fatalf("set-up run status=%s, want rollback_failed", first.Status)
			}
			h.set(restoreCorrect)
			record, err := f.store.Get(ctx, f.txn.ID)
			if err != nil {
				t.Fatal(err)
			}
			registry := handler.NewRegistry()
			registry.Register(h)
			mangled := &journalMangledOn{SQLite: f.store, failOn: 2, mangle: c.mangle}
			res, err := engine.New(engine.WithStore(mangled), engine.WithRegistry(registry)).RollbackTransaction(ctx, f.transport, record)
			if err != nil || res == nil {
				t.Fatalf("manual rollback: %+v %v", res, err)
			}
			if mangled.reads < 2 {
				t.Fatalf("the journal was read %d times; the read-back's read never happened", mangled.reads)
			}
			if res.Success || !strings.Contains(res.Detail, "its state could not be read back") {
				t.Fatalf("manual result: %+v, want a failure: the step could not be read back", res)
			}
			if m := loadMarker(t, f); m.Resolved || len(m.Pending) != 1 || m.Pending[0] != 0 {
				t.Fatalf("marker: %+v, want unresolved with pending [0]", m)
			}
		})
	}
}
