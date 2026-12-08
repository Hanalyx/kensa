package engine_test

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
)

// cutRecovery prepares a two-step interrupted transaction, changes both
// files, and runs a recovery whose connection is lost on step 0's
// restoration (the write runs; its completion is lost).
func cutRecovery(t *testing.T, options ...engine.Option) (*cancellationFixture, *api.TransactionResult) {
	t.Helper()
	return cutRecoveryAfter(t, nil, options...)
}

// cutRecoveryAfter is cutRecovery with a hook that runs once the entry is
// prepared and before recovery starts.
func cutRecoveryAfter(t *testing.T, prepared func(*cancellationFixture), options ...engine.Option) (*cancellationFixture, *api.TransactionResult) {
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
	if prepared != nil {
		prepared(f)
	}
	f.transport.target, f.transport.mode = f.files[0], "disconnect"
	report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
	if err != nil || len(report.Results) != 1 {
		t.Fatalf("cut recovery: %+v %v", report, err)
	}
	return f, report.Results[0]
}

func (f *cancellationFixture) rearm(mode string) {
	f.transport.mu.Lock()
	f.transport.target, f.transport.mode, f.transport.consumed = f.files[0], mode, false
	f.transport.mu.Unlock()
}

func journalOpen(t *testing.T, f *cancellationFixture) bool {
	t.Helper()
	db, err := sql.Open("sqlite", f.db)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM recover_journal WHERE txn_id=?", f.txn.ID.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// A recovery cut off partway is resumed: a rerun names it instead of
// reporting nothing, and an acknowledgment restores only its pending
// steps and completes the entry. A cut during the resume keeps the step
// pending and marks the record unknown again.
//
// @spec recovery-replay
// @ac AC-21
func TestACutRecoveryResumesItsPendingSteps(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-21")
	ctx := context.Background()
	cutSays := func(t *testing.T, r *api.TransactionResult) {
		t.Helper()
		if r.Error == nil || !strings.Contains(r.Error.Error(), "steps [1] were restored; the restoration of steps [0] may or may not have run") ||
			!strings.Contains(r.Error.Error(), "--acknowledge-quiescence, which resumes the pending steps") {
			t.Fatalf("the cut outcome does not say what may have run and what restores the host: %v", r.Error)
		}
	}

	t.Run("a rerun names the cut entry", func(t *testing.T) {
		f, first := cutRecovery(t, engine.WithDeadman(&legsGone{}))
		cutSays(t, first)
		report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		if err != nil || len(report.Refusals) != 1 || report.Refusals[0].TransactionID != f.txn.ID ||
			!strings.Contains(report.Refusals[0].Findings[0].Detail, "--acknowledge-quiescence") {
			t.Fatalf("a rerun did not name the cut entry: %+v %v", report, err)
		}
	})

	t.Run("an acknowledgment resumes and completes the entry", func(t *testing.T) {
		f, _ := cutRecovery(t, engine.WithDeadman(&legsGone{}))
		// The host changes again before the resume; only the pending step
		// is written back, so step 1's change stays.
		for i := range f.files[:2] {
			if err := os.WriteFile(f.files[i], []byte("changed again\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		report, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, f.txn.ID)
		if err != nil || len(report.Results) != 1 || len(report.Refusals) != 0 {
			t.Fatalf("the acknowledgment did not resume: %+v %v", report, err)
		}
		r := report.Results[0]
		if r.Status != api.StatusRolledBack || !r.HostUnchanged || r.Error != nil || len(r.RollbackResults) != 1 || r.RollbackResults[0].StepIndex != 0 {
			t.Fatalf("resume outcome: status=%s unchanged=%v err=%v rollbacks=%+v", r.Status, r.HostUnchanged, r.Error, r.RollbackResults)
		}
		f.expectFile(t, 0, true)
		if b, _ := os.ReadFile(f.files[1]); string(b) != "changed again\n" {
			t.Fatalf("a step that was already restored was written again: %q", b)
		}
		marker, _ := f.store.LoadResolution(ctx, f.txn.ID)
		record, _ := f.store.Get(ctx, f.txn.ID)
		if marker == nil || !marker.Resolved || len(marker.Pending) != 0 || record == nil || record.Status != api.StatusRolledBack || journalOpen(t, f) {
			t.Fatalf("the entry is not complete: marker=%+v record=%v journal=%v", marker, record.Status, journalOpen(t, f))
		}
		report, err = f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		if err != nil || len(report.Results)+len(report.Refusals) != 0 {
			t.Fatalf("a completed entry was picked up again: %+v %v", report, err)
		}
	})

	t.Run("a cut during the resume keeps the step pending", func(t *testing.T) {
		f, _ := cutRecovery(t, engine.WithDeadman(&legsGone{}))
		f.rearm("disconnect")
		report, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, f.txn.ID)
		if err != nil || len(report.Results) != 1 {
			t.Fatalf("resume: %+v %v", report, err)
		}
		r := report.Results[0]
		if r.Status != api.StatusRollbackFailed || r.HostUnchanged {
			t.Fatalf("a cut resume reads as complete: %s %v", r.Status, r.HostUnchanged)
		}
		if r.Error == nil || !strings.Contains(r.Error.Error(), "the restoration of steps [0] may or may not have run") {
			t.Fatalf("a cut resume does not say so: %v", r.Error)
		}
		marker, _ := f.store.LoadResolution(ctx, f.txn.ID)
		if marker == nil || marker.Resolved || !marker.QuiescenceUnknown || len(marker.Pending) != 1 || marker.Pending[0] != 0 || !journalOpen(t, f) {
			t.Fatalf("a cut resume lost its pending step: %+v", marker)
		}
		f.rearm("")
		report, err = f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, f.txn.ID)
		if err != nil || len(report.Results) != 1 || report.Results[0].Status != api.StatusRolledBack {
			t.Fatalf("a second acknowledgment did not complete the entry: %+v %v", report, err)
		}
	})

	t.Run("a clean failure resumes on a plain rerun", func(t *testing.T) {
		f, _ := cutRecovery(t, engine.WithDeadman(&legsGone{}))
		f.rearm("partial")
		report, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, f.txn.ID)
		if err != nil || len(report.Results) != 1 || report.Results[0].Status != api.StatusRollbackFailed {
			t.Fatalf("a failed resume: %+v %v", report, err)
		}
		marker, _ := f.store.LoadResolution(ctx, f.txn.ID)
		if marker == nil || marker.QuiescenceUnknown || len(marker.Pending) != 1 || !journalOpen(t, f) {
			t.Fatalf("a cleanly failed resume: %+v", marker)
		}
		f.rearm("")
		report, err = f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		if err != nil || len(report.Results) != 1 || report.Results[0].Status != api.StatusRolledBack {
			t.Fatalf("a plain rerun did not resume: %+v %v", report, err)
		}
		f.expectFile(t, 0, true)
	})

	t.Run("a run's own cut outcome is not resumed by recovery", func(t *testing.T) {
		f := newCancellationFixture(t)
		f.txn.Steps = f.txn.Steps[:2]
		f.transport.target, f.transport.mode = f.files[1], "disconnect"
		result, _ := f.engine.Run(ctx, f.transport, f.txn, false)
		marker, _ := f.store.LoadResolution(ctx, f.txn.ID)
		record, _ := f.store.Get(ctx, f.txn.ID)
		if result == nil || record == nil || marker == nil || len(marker.Pending) == 0 || !marker.QuiescenceUnknown {
			t.Fatalf("fixture: the run did not leave an unknown outcome with pending steps: %+v %+v", result, marker)
		}
		f.rearm("")
		before := make([]string, len(f.files))
		for i := range f.files {
			b, _ := os.ReadFile(f.files[i])
			before[i] = string(b)
		}
		report, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, f.txn.ID)
		if err != nil || len(report.Acknowledged) != 1 || len(report.Results) != 0 {
			t.Fatalf("recovery restored a run's outcome: status=%s %+v %v", record.Status, report, err)
		}
		for i := range f.files {
			if b, _ := os.ReadFile(f.files[i]); string(b) != before[i] {
				t.Fatalf("file %d changed: %q", i, b)
			}
		}
	})
	t.Run("an errored outcome after a cut still says what may have run", func(t *testing.T) {
		f, first := cutRecovery(t, engine.WithSigner(signFailSigner{}), engine.WithDeadman(&legsGone{}))
		if first.Status != api.StatusErrored {
			t.Fatalf("the signer failure did not demote the outcome: %s", first.Status)
		}
		cutSays(t, first)
		// The advice it printed must hold: the acknowledgment resumes.
		report, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, f.txn.ID)
		if err != nil || len(report.Results) != 1 {
			t.Fatalf("the printed advice does not resume an errored cut: %+v %v", report, err)
		}
		f.expectFile(t, 0, true)
	})
}

// Pruning keeps a recovery that did not finish, and the pre-states its
// resume restores from, however old it is.
//
// @spec cli-history-prune
// @ac AC-11
func TestPruneKeepsAnUnfinishedRestoration(t *testing.T) {
	t.Log("// @spec cli-history-prune\n// @ac AC-11")
	ctx := context.Background()
	f, _ := cutRecovery(t, engine.WithDeadman(&legsGone{}))
	report, err := f.store.PruneSessions(ctx, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// The cut restoration keeps its gate leg, so prune counts it with the
	// retained deadman work.
	if report.TransactionsDeleted != 0 || report.DeadmanTransactionsRetained != 1 {
		t.Fatalf("prune: %+v", report)
	}
	resumed, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, f.txn.ID)
	if err != nil || len(resumed.Results) != 1 || resumed.Results[0].Status != api.StatusRolledBack {
		t.Fatalf("the pruned store cannot resume the restoration: %+v %v", resumed, err)
	}
	f.expectFile(t, 0, true)
	// Once complete, it is ordinary history again.
	report, err = f.store.PruneSessions(ctx, time.Now().Add(time.Hour))
	if err != nil || report.TransactionsDeleted != 1 || report.UnfinishedRestorationsRetained != 0 || report.DeadmanTransactionsRetained != 0 {
		t.Fatalf("a completed restoration is still kept: %+v %v", report, err)
	}
}
