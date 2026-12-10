package engine_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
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

// snapshotOnRestore copies the store's committed state at the moment the
// recovery sends its first restoring command for file 0: what a recovery
// process killed at that moment (SIGKILL, SIGINT, power loss) leaves behind.
func snapshotOnRestore(t *testing.T, f *cancellationFixture, mode string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "killed.db")
	f.transport.mu.Lock()
	f.transport.target, f.transport.mode, f.transport.consumed = f.files[0], mode, false
	f.transport.onTarget = func() {
		// One snapshot: the kill happens once.
		f.transport.mu.Lock()
		f.transport.onTarget = nil
		f.transport.mu.Unlock()
		db, err := sql.Open("sqlite", f.db)
		if err != nil {
			t.Error(err)
			return
		}
		defer db.Close()
		if _, err := db.Exec("VACUUM INTO ?", path); err != nil {
			t.Error(err)
		}
	}
	f.transport.mu.Unlock()
	t.Cleanup(func() {
		f.transport.mu.Lock()
		f.transport.onTarget = nil
		f.transport.mu.Unlock()
	})
	return path
}

// afterTheKill opens the snapshot as the next process on the controller
// would find it.
func afterTheKill(t *testing.T, path string, options ...engine.Option) (*engine.Engine, *store.SQLite) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("no restoring command reached the host: %v", err)
	}
	s, err := store.OpenSQLite(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	r := handler.NewRegistry()
	r.Register(filecontent.New())
	return engine.New(append([]engine.Option{engine.WithStore(s), engine.WithRegistry(r)}, options...)...), s
}

// workOn runs new work on the fixture's host that writes file 2.
func workOn(t *testing.T, e *engine.Engine, f *cancellationFixture) *api.TransactionResult {
	t.Helper()
	txn := &api.Transaction{ID: uuid.New(), RuleID: "new-work", HostID: f.txn.HostID, Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{f.txn.Steps[0]}}
	txn.Steps[0].Params = api.Params{"path": f.files[2], "content": "new work\n", "mode": "0600"}
	result, err := e.Run(context.Background(), f.transport, txn, false)
	if err != nil || result == nil {
		t.Fatalf("new work: %+v %v", result, err)
	}
	return result
}

func gatedBy(t *testing.T, f *cancellationFixture, r *api.TransactionResult) {
	t.Helper()
	if r.Status != api.StatusErrored || !r.HostUnchanged || r.Error == nil ||
		!strings.Contains(r.Error.Error(), "retained deadman work: transaction "+f.txn.ID.String()) {
		t.Fatalf("new work was admitted while a restoration of %s was pending: %+v %v", f.txn.ID, r, r.Error)
	}
	if got, _ := os.ReadFile(f.files[2]); string(got) != f.before[2] {
		t.Fatalf("refused new work changed the host: %q", got)
	}
}

// onlyTheAcknowledgmentResumes: after a killed restoration, its completion
// is unknown. A plain recovery refuses and changes nothing; the
// acknowledgment resumes the restoration, and new work is admitted once
// nothing is pending.
func onlyTheAcknowledgmentResumes(t *testing.T, e *engine.Engine, f *cancellationFixture) {
	t.Helper()
	ctx := context.Background()
	if err := os.WriteFile(f.files[0], []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.rearm("")
	report, err := e.RecoverReport(ctx, f.transport, f.txn.HostID)
	if err != nil || len(report.Results) != 0 || len(report.Refusals) != 1 ||
		!strings.Contains(report.Refusals[0].Findings[0].Detail, "remote completion is unknown") {
		t.Fatalf("a plain recovery went past a killed restoration: %+v %v", report, err)
	}
	if got, _ := os.ReadFile(f.files[0]); string(got) != "changed\n" {
		t.Fatalf("the refused recovery changed file 0: %q", got)
	}
	gatedBy(t, f, workOn(t, e, f))
	// A restoration killed before its first outcome reports recovered; one
	// killed while resuming reports rolled_back.
	report, err = e.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, f.txn.ID)
	if err != nil || len(report.Results) != 1 ||
		(report.Results[0].Status != api.StatusRolledBack && report.Results[0].Status != api.StatusRecovered) {
		var r *api.TransactionResult
		if report != nil && len(report.Results) == 1 {
			r = report.Results[0]
		}
		t.Fatalf("the acknowledgment did not resume the killed restoration: %+v %+v %v", report, r, err)
	}
	f.expectFile(t, 0, true)
	f.expectFile(t, 1, true)
	if r := workOn(t, e, f); r.Status != api.StatusCommitted {
		t.Fatalf("new work after the resumed restoration was not admitted: %+v %v", r, r.Error)
	}
}

// preparedEntry is cutRecoveryAfter's interrupted two-step entry, with no
// recovery run yet.
func preparedEntry(t *testing.T, legs bool, options ...engine.Option) *cancellationFixture {
	t.Helper()
	f := newCancellationFixture(t, options...)
	ctx := context.Background()
	f.txn.Steps = f.txn.Steps[:2]
	var pres []api.PreState
	for i := range f.txn.Steps {
		pre, err := filecontent.New().Capture(ctx, f.transport, f.txn.Steps[i].Params)
		if err != nil {
			t.Fatal(err)
		}
		pre.StepIndex = i
		pres = append(pres, *pre)
	}
	if err := f.store.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: engine.FakeObservedIdentity(engine.FakeTargetIdentity), TxnID: f.txn.ID, HostID: f.txn.HostID, RuleID: f.txn.RuleID, Transactional: true, Phase: "applying", Cursor: 1, Intent: f.txn.Steps, CreatedAt: time.Now().UTC()}, pres); err != nil {
		t.Fatal(err)
	}
	for i := range f.txn.Steps {
		if err := os.WriteFile(f.files[i], []byte("changed\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if legs {
		recorded := []store.DeadmanLeg{{Scheduler: "systemd-run", JobID: "kensa-rollback-" + f.txn.ID.String()}, {Scheduler: "at", JobID: "7"}}
		if err := f.store.RecordDeadman(ctx, f.txn.ID, recorded, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// A restoration that is pending keeps the host gated from its first
// restoring command to the write that records its outcome. A recovery
// killed while it restores, plain or under an acknowledgment, leaves the
// host gated, so new work is refused and nothing later replays the
// restoration over it. A restoration that fails cleanly keeps the gate
// too; only an outcome with nothing pending removes it.
//
// @spec recovery-replay
// @ac AC-25
func TestAPendingRestorationKeepsTheHostGated(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-25")
	ctx := context.Background()

	for _, legs := range []bool{true, false} {
		name := "a plain recovery of an entry with no recorded legs, killed while restoring"
		if legs {
			name = "a plain recovery that canceled the recorded legs, killed while restoring"
		}
		t.Run(name, func(t *testing.T) {
			f := preparedEntry(t, legs, engine.WithDeadman(&legsGone{}))
			killed := snapshotOnRestore(t, f, "")
			if _, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID); err != nil {
				t.Fatal(err)
			}
			next, _ := afterTheKill(t, killed, engine.WithDeadman(&legsGone{}))
			gatedBy(t, f, workOn(t, next, f))
			onlyTheAcknowledgmentResumes(t, next, f)
		})
	}

	t.Run("an acknowledged resume killed while restoring", func(t *testing.T) {
		f, _ := cutRecoveryAfter(t, nil, engine.WithDeadman(&legsGone{}))
		killed := snapshotOnRestore(t, f, "")
		if _, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, f.txn.ID); err != nil {
			t.Fatal(err)
		}
		next, _ := afterTheKill(t, killed, engine.WithDeadman(&legsGone{}))
		gatedBy(t, f, workOn(t, next, f))
		onlyTheAcknowledgmentResumes(t, next, f)
	})

	t.Run("a resume that fails cleanly stays gated until a resume completes", func(t *testing.T) {
		f, _ := cutRecoveryAfter(t, nil, engine.WithDeadman(&legsGone{}))
		f.rearm("partial")
		report, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, f.txn.ID)
		if err != nil || len(report.Results) != 1 || report.Results[0].Status != api.StatusRollbackFailed {
			t.Fatalf("fixture: a clean failure: %+v %v", report, err)
		}
		gatedBy(t, f, workOn(t, f.engine, f))

		f.rearm("")
		report, err = f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		if err != nil || len(report.Results) != 1 || report.Results[0].Status != api.StatusRolledBack {
			t.Fatalf("the gated entry did not resume: %+v %v", report, err)
		}
		f.expectFile(t, 0, true)
		f.expectFile(t, 1, true)
		if r := workOn(t, f.engine, f); r.Status != api.StatusCommitted {
			t.Fatalf("new work after the completed resume was not admitted: %+v %v", r, r.Error)
		}
	})
}

// A recovery whose restoration fails with a definite error keeps its
// journal entry while a step is pending, so a later recovery resumes it.
//
// @spec recovery-journal
// @ac AC-12
func TestADefiniteRestorationFailureKeepsItsJournal(t *testing.T) {
	t.Log("// @spec recovery-journal\n// @ac AC-12")
	ctx := context.Background()
	f := preparedEntry(t, false, engine.WithDeadman(&legsGone{}))
	f.rearm("partial")
	report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
	if err != nil || len(report.Results) != 1 || report.Results[0].Status != api.StatusRollbackFailed {
		t.Fatalf("fixture: a definite failure: %+v %v", report, err)
	}
	marker, err := f.store.LoadResolution(ctx, f.txn.ID)
	if err != nil || marker == nil || marker.Resolved || len(marker.Pending) == 0 {
		t.Fatalf("fixture: nothing pending: %+v %v", marker, err)
	}
	if !journalOpen(t, f) {
		t.Fatalf("the journal entry was deleted with step %v pending", marker.Pending)
	}

	f.rearm("")
	report, err = f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
	if err != nil || len(report.Results) != 1 || report.Results[0].Status != api.StatusRolledBack {
		t.Fatalf("a rerun did not resume the pending step: %+v %v", report, err)
	}
	f.expectFile(t, 0, true)
	f.expectFile(t, 1, true)
	if journalOpen(t, f) {
		t.Fatal("the journal entry stayed after nothing was left pending")
	}
}

// Two interrupted entries on one host, each with recorded legs, do not
// refuse each other forever: a recovery cancels its own legs before it
// checks the other's, keeps its own gate when it is refused, and a gate
// whose restoration is not running does not stop another entry's
// restoration. New work stays refused until both are restored.
//
// @spec recovery-replay
// @ac AC-25
func TestTwoGatedEntriesOnOneHostBothRestore(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-25")
	ctx := context.Background()
	f := preparedEntry(t, true, engine.WithDeadman(&legsGone{}))
	second := uuid.New()
	step := f.txn.Steps[0]
	step.Params = api.Params{"path": f.files[2], "content": "second\n", "mode": "0600"}
	pre, err := filecontent.New().Capture(ctx, f.transport, step.Params)
	if err != nil {
		t.Fatal(err)
	}
	pre.StepIndex = 0
	if err := f.store.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: engine.FakeObservedIdentity(engine.FakeTargetIdentity), TxnID: second, HostID: f.txn.HostID, RuleID: "second", Transactional: true, Phase: "applying", Cursor: 1, Intent: []api.Step{step}, CreatedAt: time.Now().UTC()}, []api.PreState{*pre}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.files[2], []byte("second\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordDeadman(ctx, second, []store.DeadmanLeg{{Scheduler: "at", JobID: "9"}}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	restored := map[uuid.UUID]bool{}
	for run := 1; run <= 3 && len(restored) < 2; run++ {
		report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range report.Results {
			if r.Status == api.StatusRecovered {
				restored[r.TransactionID] = true
			}
		}
		if len(restored) < 2 {
			retained, err := f.store.RetainedDeadmen(ctx, store.HostNames(f.txn.HostID), uuid.Nil)
			if err != nil || len(retained) == 0 {
				t.Fatalf("run %d: an entry is still unrestored but the host is not gated: %+v %v", run, retained, err)
			}
		}
	}
	if !restored[f.txn.ID] || !restored[second] {
		t.Fatalf("the two entries did not both restore within three runs: %v", restored)
	}
	f.expectFile(t, 0, true)
	f.expectFile(t, 1, true)
	if got, _ := os.ReadFile(f.files[2]); string(got) != f.before[2] {
		t.Fatalf("the second entry's file was not restored: %q", got)
	}
	if retained, err := f.store.RetainedDeadmen(ctx, store.HostNames(f.txn.HostID), uuid.Nil); err != nil || len(retained) != 0 {
		t.Fatalf("a gate stayed after both restored: %+v %v", retained, err)
	}
}
