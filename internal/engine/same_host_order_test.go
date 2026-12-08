package engine_test

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/store"
)

// Entries on one host restore newest first, by the order they started, so
// two entries that changed one file leave it at its bytes from before
// both. Acknowledgments land even while another entry is pending, and the
// pair ends at the bytes from before both.
//
// @spec recovery-replay
// @ac AC-26
func TestTwoEntriesOnOneFileEndAtTheOriginalBytes(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-26")
	ctx := context.Background()

	t.Run("neither records timers: one run restores the newer first", func(t *testing.T) {
		f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
		older := entryOn(t, f, 0, "by older\n", nil, false)
		newer := entryOn(t, f, 0, "by newer\n", nil, false)
		report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		if err != nil || len(report.Results) != 2 || len(report.Refusals) != 0 {
			t.Fatalf("one run did not restore both: %+v %v", report, err)
		}
		if report.Results[0].TransactionID != newer || report.Results[1].TransactionID != older {
			t.Fatalf("restored %s then %s, want the newer %s first", report.Results[0].TransactionID, report.Results[1].TransactionID, newer)
		}
		fileIs(t, f, 0, f.before[0])
	})

	t.Run("the older one's completion is unknown", func(t *testing.T) {
		f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
		older := entryOn(t, f, 0, "by older\n", atLeg("9"), true)
		newer := entryOn(t, f, 0, "by newer\n", atLeg("8"), false)
		steps := []func() (*engine.RecoveryReport, error){
			func() (*engine.RecoveryReport, error) { return f.engine.RecoverReport(ctx, f.transport, f.txn.HostID) },
			func() (*engine.RecoveryReport, error) {
				return f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, older)
			},
			func() (*engine.RecoveryReport, error) { return f.engine.RecoverReport(ctx, f.transport, f.txn.HostID) },
			func() (*engine.RecoveryReport, error) { return f.engine.RecoverReport(ctx, f.transport, f.txn.HostID) },
		}
		for _, step := range steps {
			if _, err := step(); err != nil {
				t.Fatal(err)
			}
		}
		if !settled(t, f, older) || !settled(t, f, newer) {
			t.Fatal("the pair did not converge")
		}
		fileIs(t, f, 0, f.before[0])
	})

	t.Run("both completions unknown: both acknowledgments land", func(t *testing.T) {
		f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
		older := entryOn(t, f, 0, "by older\n", atLeg("9"), true)
		newer := entryOn(t, f, 0, "by newer\n", atLeg("8"), true)
		for _, id := range []uuid.UUID{older, newer} {
			if _, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, id); err != nil {
				t.Fatal(err)
			}
		}
		for run := 0; run < 2; run++ {
			if _, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID); err != nil {
				t.Fatal(err)
			}
		}
		if !settled(t, f, older) || !settled(t, f, newer) {
			t.Fatal("two acknowledged entries did not converge")
		}
		fileIs(t, f, 0, f.before[0])
		if r := workOn(t, f.engine, f); r.Status != api.StatusCommitted {
			t.Fatalf("new work after both restored was not admitted: %+v %v", r, r.Error)
		}
	})
}

// An older entry asked to restore while a newer entry on the same host is
// pending is refused, and the refusal names the newer transaction to
// recover first. Its acknowledgment still lands: its own legs, confirmed
// gone, are replaced by its restoration gate with completion known, and
// nothing on the host changes.
//
// @spec recovery-replay
// @ac AC-27
func TestAnOlderEntryWaitsForTheNewerOne(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-27")
	ctx := context.Background()
	f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
	older := entryOn(t, f, 0, "by older\n", atLeg("9"), true)
	newer := entryOn(t, f, 0, "by newer\n", nil, false)

	report, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, older)
	if err != nil || len(report.Results) != 0 || len(report.Refusals) != 1 {
		t.Fatalf("the older entry was not refused: %+v %v", report, err)
	}
	if detail := report.Refusals[0].Findings[0].Detail; !strings.Contains(detail, newer.String()) || !strings.Contains(detail, "first") {
		t.Fatalf("the refusal does not name the newer transaction to recover first: %s", detail)
	}
	fileIs(t, f, 0, "by newer\n")
	m, err := f.store.LoadResolution(ctx, older)
	if err != nil {
		t.Fatal(err)
	}
	if m.QuiescenceUnknown || len(m.DeadmanLegs) != 1 || m.DeadmanLegs[0] != store.RestorationGate(older) {
		t.Fatalf("the refused acknowledgment did not land as an idle restoration gate: %+v", m)
	}
	if r := workOn(t, f.engine, f); r.Status != api.StatusErrored || !r.HostUnchanged {
		t.Fatalf("new work was admitted while both entries are pending: %+v %v", r, r.Error)
	} else if msg := r.Error.Error(); !strings.Contains(msg, "resume it with a plain kensa recover") ||
		strings.Index(msg, "plain kensa recover") > strings.Index(msg, "--acknowledge-quiescence") {
		t.Fatalf("the refusal of new work does not name a plain recover first for an idle gate: %s", msg)
	}

	report, err = f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
	if err != nil || len(report.Results) != 2 {
		t.Fatalf("a plain run after the acknowledgment did not restore both: %+v %v", report, err)
	}
	if report.Results[0].TransactionID != newer {
		t.Fatalf("the older entry restored before the newer one: %s first", report.Results[0].TransactionID)
	}
	fileIs(t, f, 0, f.before[0])
}

// Any newer entry on the host with steps still to restore holds an older
// one back, whoever wrote its outcome: a newer pending recovery, and a
// newer run's own rollback_failed outcome, which the refusal says to
// restore with kensa rollback --txn. A newer entry on another host, and a
// newer one with nothing left to restore, have no bearing.
//
// @spec recovery-replay
// @ac AC-27
func TestOnlyANewerEntryWithStepsLeftHoldsAnOlderEntry(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-27")
	ctx := context.Background()
	held := map[string]string{"a run's own failed outcome": "kensa rollback --txn", "a pending recovery": "recover it first"}
	for _, arm := range []string{"a run's own failed outcome", "another host", "a pending recovery", "a run that restored everything"} {
		t.Run(arm, func(t *testing.T) {
			rig := newIdentityRig(t)
			older := rig.crash("h", []api.Step{step(0, "cap_a")}, []api.PreState{pre(0, "cap_a", true)})
			host := "h"
			if arm == "another host" {
				host = "elsewhere"
			}
			newer := rig.crash(host, []api.Step{step(0, "cap_b")}, []api.PreState{pre(0, "cap_b", true)})
			switch arm {
			case "a run's own failed outcome":
				replayTerminal(t, rig, newer, api.StatusRollbackFailed, store.Resolution{Pending: []int{0}})
			case "a run that restored everything":
				replayTerminal(t, rig, newer, api.StatusRollbackFailed, store.Resolution{Resolved: true})
			case "a pending recovery":
				// The newer entry waits for an acknowledgment, so it stays pending.
				if err := rig.st.MarkQuiescenceUnknown(ctx, newer, store.Resolution{Pending: []int{0}}); err != nil {
					t.Fatal(err)
				}
			}
			report, err := rig.engine().RecoverReport(ctx, engine.NewFakeTransport(), "h")
			if err != nil {
				t.Fatal(err)
			}
			if advice, ok := held[arm]; ok {
				found := false
				for _, r := range report.Refusals {
					found = found || (r.TransactionID == older && r.Findings[0].Code == engine.FindingNewerRestorationPending &&
						strings.Contains(r.Findings[0].Detail, newer.String()) && strings.Contains(r.Findings[0].Detail, advice))
				}
				if !found || len(rig.log.snapshot()) != 0 {
					t.Fatalf("the older entry restored past a newer one with steps left: %+v %v", report, rig.log.snapshot())
				}
				return
			}
			if got := rig.log.snapshot(); len(got) != 1 || len(report.Refusals) != 0 {
				t.Fatalf("the older entry was held back by %s: %v %+v", arm, got, report)
			}
		})
	}
}

// A newer run whose own rollback failed with a step pending holds the older
// interrupted entry on the same file back. Restoring the newer one with
// kensa rollback --txn, then recovering the older one, leaves the file at
// its bytes from before both.
//
// @spec recovery-replay
// @ac AC-27
func TestANewerRunOutcomeRestoresBeforeAnOlderEntry(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-27")
	ctx := context.Background()
	f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
	older := entryOn(t, f, 0, "by older\n", nil, false)
	newer := entryOn(t, f, 0, "by newer\n", nil, false)
	runRollbackFailed(t, f, newer)

	report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
	if err != nil || len(report.Results) != 0 || len(report.Refusals) != 1 || report.Refusals[0].TransactionID != older {
		t.Fatalf("the older entry was not held back: %+v %v", report, err)
	}
	if d := report.Refusals[0].Findings[0].Detail; !strings.Contains(d, "kensa rollback --txn "+newer.String()) {
		t.Fatalf("the refusal does not name the newer run's rollback: %s", d)
	}
	fileIs(t, f, 0, "by newer\n")

	record, err := f.store.Get(ctx, newer)
	if err != nil {
		t.Fatal(err)
	}
	if rb, err := f.engine.RollbackTransaction(ctx, f.transport, record); err != nil || !rb.Success {
		t.Fatalf("the newer run was not rolled back: %+v %v", rb, err)
	}
	fileIs(t, f, 0, "by older\n")

	report, err = f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
	if err != nil || len(report.Results) != 1 || report.Results[0].TransactionID != older || len(report.Refusals) != 0 {
		t.Fatalf("the older entry did not recover after the newer was rolled back: %+v %v", report, err)
	}
	fileIs(t, f, 0, f.before[0])
}

// runRollbackFailed records what a run whose own rollback failed writes for
// a one-step entry: a rollback_failed outcome with the applied step in its
// envelope and the step pending.
func runRollbackFailed(t *testing.T, f *cancellationFixture, id uuid.UUID) {
	t.Helper()
	runRollbackFailedWith(t, f, id, store.Resolution{Pending: []int{0}})
}

func runRollbackFailedWith(t *testing.T, f *cancellationFixture, id uuid.UUID, marker store.Resolution) {
	t.Helper()
	ctx := context.Background()
	pres, err := f.store.LoadPreStates(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	applied := []api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: true}}
	result := &api.TransactionResult{TransactionID: id, Status: api.StatusRollbackFailed, StartedAt: now, FinishedAt: now,
		Steps: applied, PreStates: pres,
		RollbackResults: []api.RollbackResult{{StepIndex: 0, Mechanism: "file_content", Detail: "restore failed", Source: "auto", ExecutedAt: now}},
		Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: id, RuleID: "run", HostID: f.txn.HostID,
			Decision: api.StatusRollbackFailed, ApplySteps: applied, StartedAt: now, FinishedAt: now, Signature: []byte{}}}
	if err := f.store.PersistOutcome(ctx, result, marker); err != nil {
		t.Fatal(err)
	}
}

// Following only the advice recovery prints converges when a newer run's
// own rollback failed beside an older entry that waits on an idle gate:
// whether the older entry's acknowledgment wrote that gate, or a plain
// recovery parked it there. The refusal names kensa rollback --txn for the
// newer run, the manual rollback is not refused by the older entry's idle
// gate, and the next recovery restores the older one. The file ends at its
// bytes from before both, and new work is then admitted.
//
// @spec recovery-replay
// @ac AC-27
func TestThePrintedAdviceConvergesBesideAnIdleGate(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-27")
	ctx := context.Background()
	for _, arm := range []string{"the older entry acknowledged with no legs", "the older entry parked by a plain recover"} {
		t.Run(arm, func(t *testing.T) {
			f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
			var older uuid.UUID
			if arm == "the older entry acknowledged with no legs" {
				older = entryOn(t, f, 0, "by older\n", nil, true)
			} else {
				older = entryOn(t, f, 0, "by older\n", atLeg("9"), false)
			}
			newer := entryOn(t, f, 0, "by newer\n", nil, false)
			runRollbackFailed(t, f, newer)

			var report *engine.RecoveryReport
			var err error
			if arm == "the older entry acknowledged with no legs" {
				report, err = f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, older)
			} else {
				report, err = f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
			}
			if err != nil || len(report.Refusals) != 1 || report.Refusals[0].TransactionID != older {
				t.Fatalf("the older entry was not refused: %+v %v", report, err)
			}
			advice := "kensa rollback --txn " + newer.String()
			if d := report.Refusals[0].Findings[0].Detail; !strings.Contains(d, advice) {
				t.Fatalf("the refusal does not print %q: %s", advice, d)
			}
			m, err := f.store.LoadResolution(ctx, older)
			if err != nil || m == nil || len(m.DeadmanLegs) != 1 || m.DeadmanLegs[0] != store.RestorationGate(older) || m.QuiescenceUnknown {
				t.Fatalf("the older entry does not wait on an idle gate: %+v %v", m, err)
			}

			record, err := f.store.Get(ctx, newer)
			if err != nil {
				t.Fatal(err)
			}
			if rb, err := f.engine.RollbackTransaction(ctx, f.transport, record); err != nil || !rb.Success {
				t.Fatalf("the printed advice, %s, was refused: %+v %v", advice, rb, err)
			}
			fileIs(t, f, 0, "by older\n")

			report, err = f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
			if err != nil || len(report.Results) != 1 || report.Results[0].TransactionID != older || len(report.Refusals) != 0 {
				t.Fatalf("the next recovery did not restore the older entry: %+v %v", report, err)
			}
			fileIs(t, f, 0, f.before[0])
			if !settled(t, f, older) {
				t.Fatal("the older entry is not settled")
			}
			if r := workOn(t, f.engine, f); r.Status != api.StatusCommitted {
				t.Fatalf("new work was not admitted after both restored: %+v %v", r, r.Error)
			}
		})
	}
}

// A manual rollback still waits for another entry's running restoration
// gate and for its recorded timers: only an older entry's idle gate is
// skipped.
//
// @spec recovery-replay
// @ac AC-29
func TestAManualRollbackStillWaitsForRunningGatesAndTimers(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-29")
	ctx := context.Background()
	for _, arm := range []string{"a running gate", "recorded timers"} {
		t.Run(arm, func(t *testing.T) {
			f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
			older := entryOn(t, f, 0, "by older\n", atLeg("9"), false)
			if arm == "a running gate" {
				if err := f.store.BeginRestoration(ctx, older); err != nil {
					t.Fatal(err)
				}
			}
			newer := entryOn(t, f, 0, "by newer\n", nil, false)
			runRollbackFailed(t, f, newer)
			record, err := f.store.Get(ctx, newer)
			if err != nil {
				t.Fatal(err)
			}
			if rb, err := f.engine.RollbackTransaction(ctx, f.transport, record); err == nil || (rb != nil && rb.Success) {
				t.Fatalf("a manual rollback went ahead beside %s: %+v %v", arm, rb, err)
			}
			fileIs(t, f, 0, "by newer\n")
		})
	}
}

// A manual rollback that leaves no step pending but a residual status no
// restoration can undo names that residual, never an empty pending list.
//
// @spec recovery-replay
// @ac AC-30
func TestAnIncompleteManualRollbackNamesWhatIsLeft(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-30")
	ctx := context.Background()
	f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
	id := entryOn(t, f, 0, "by run\n", nil, false)
	runRollbackFailedWith(t, f, id, store.Resolution{Pending: []int{0}, Unrestorable: true, Residual: api.StatusRollbackFailed})
	record, err := f.store.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := f.engine.RollbackTransaction(ctx, f.transport, record)
	if err != nil || rb.Success {
		t.Fatalf("the manual rollback was not reported incomplete: %+v %v", rb, err)
	}
	if strings.Contains(rb.Detail, "[]") || !strings.Contains(rb.Detail, "residual status rollback_failed is unrestorable") {
		t.Fatalf("the incomplete rollback does not name what is left: %s", rb.Detail)
	}
	fileIs(t, f, 0, f.before[0])
}

// parkOnOwnGate leaves the newest entry on file 0 waiting on its own idle
// restoration gate with its step pending: its recovery fails cleanly.
func parkOnOwnGate(t *testing.T, f *cancellationFixture, id uuid.UUID) {
	t.Helper()
	f.rearm("partial")
	report, err := f.engine.RecoverReport(context.Background(), f.transport, f.txn.HostID)
	f.rearm("")
	if err != nil || len(report.Results) != 1 || report.Results[0].TransactionID != id || report.Results[0].Status != api.StatusRollbackFailed {
		t.Fatalf("the entry's recovery did not fail cleanly: %+v %v", report, err)
	}
	m, err := f.store.LoadResolution(context.Background(), id)
	if err != nil || m == nil || len(m.DeadmanLegs) != 1 || m.DeadmanLegs[0] != store.RestorationGate(id) || m.QuiescenceUnknown || len(m.Pending) == 0 {
		t.Fatalf("the entry does not wait on its own idle gate: %+v %v", m, err)
	}
}

// commitOn runs a transaction that changes file to content and commits.
func commitOn(t *testing.T, f *cancellationFixture, file int, content string) uuid.UUID {
	t.Helper()
	txn := &api.Transaction{ID: uuid.New(), RuleID: "commit-" + content, HostID: f.txn.HostID, Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{f.txn.Steps[0]}}
	txn.Steps[0].Params = api.Params{"path": f.files[file], "content": content, "mode": "0600"}
	r, err := f.engine.Run(context.Background(), f.transport, txn, false)
	if err != nil || r == nil || r.Status != api.StatusCommitted {
		t.Fatalf("the transaction did not commit: %+v %v", r, err)
	}
	return txn.ID
}

// A manual rollback passes only the idle gates of transactions prepared
// before its target, by the start order the target's journal entry or, once
// that is gone, its transactions row records. On one shared file: a
// committed target newer than an acknowledged holder, or a run target newer
// than a gated one, rolls back first and the recovery then finishes the
// older one; an older target, or one recorded by an earlier release beside
// a gate prepared since, is refused before any change, naming a plain
// recover and this rollback again, and following that ends at the bytes
// from before both. The target's own gate names the plain recover that
// finishes it. A target whose order is unknown is refused and the refusal
// says so, says releasing the gate does not establish it, and names no
// plain recover.
//
// @spec recovery-replay
// @ac AC-29
func TestAManualRollbackPassesOnlyOlderIdleGates(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-29")
	ctx := context.Background()
	rollback := func(t *testing.T, f *cancellationFixture, id uuid.UUID) (*api.RollbackResult, error) {
		t.Helper()
		record, err := f.store.Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return f.engine.RollbackTransaction(ctx, f.transport, record)
	}
	recoverResumes := func(t *testing.T, f *cancellationFixture, id uuid.UUID) {
		t.Helper()
		report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		if err != nil || len(report.Results) != 1 || report.Results[0].TransactionID != id || len(report.Refusals) != 0 {
			t.Fatalf("the plain recover did not resume %s: %+v %v", id, report, err)
		}
	}
	end := func(t *testing.T, f *cancellationFixture) {
		t.Helper()
		fileIs(t, f, 0, f.before[0])
		if r := workOn(t, f.engine, f); r.Status != api.StatusCommitted {
			t.Fatalf("new work was not admitted: %+v %v", r, r.Error)
		}
	}
	t.Run("a committed target newer than a holder that was acknowledged, on one file", func(t *testing.T) {
		// The holder's completion is unknown and it records no timers, so
		// the target is admitted beside it. Its acknowledgment lands, sends
		// no restoring command, and parks it on its idle gate behind the
		// newer committed target.
		f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
		holder := entryOn(t, f, 0, "by holder\n", nil, true)
		target := commitOn(t, f, 0, "by target\n")
		ack, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, holder)
		if err != nil || len(ack.Refusals) != 1 || !strings.Contains(ack.Refusals[0].Findings[0].Detail, "kensa rollback --txn "+target.String()) {
			t.Fatalf("the acknowledged holder was not refused behind the newer committed target: %+v %v", ack, err)
		}
		fileIs(t, f, 0, "by target\n")
		if rb, err := rollback(t, f, target); err != nil || !rb.Success {
			t.Fatalf("the newer committed target was not rolled back first: %+v %v", rb, err)
		}
		fileIs(t, f, 0, "by holder\n")
		recoverResumes(t, f, holder)
		end(t, f)
	})
	t.Run("a run outcome newer than the gated transaction on one file", func(t *testing.T) {
		f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
		holder := entryOn(t, f, 0, "by holder\n", nil, false)
		target := entryOn(t, f, 0, "by target\n", nil, false)
		runRollbackFailed(t, f, target)
		// Recovery refuses the holder, naming the newer run, and parks it
		// on its idle gate.
		report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		if err != nil || len(report.Refusals) != 1 || report.Refusals[0].TransactionID != holder {
			t.Fatalf("the holder was not refused behind the newer run: %+v %v", report, err)
		}
		if rb, err := rollback(t, f, target); err != nil || !rb.Success {
			t.Fatalf("the newer run outcome was not rolled back first: %+v %v", rb, err)
		}
		recoverResumes(t, f, holder)
		end(t, f)
	})
	for _, kind := range []string{"a committed target", "a run outcome"} {
		t.Run(kind+" older than the gated transaction on one file", func(t *testing.T) {
			f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
			var target uuid.UUID
			if kind == "a committed target" {
				target = commitOn(t, f, 0, "by target\n")
			} else {
				target = entryOn(t, f, 0, "by target\n", nil, false)
				runRollbackFailed(t, f, target)
			}
			holder := entryOn(t, f, 0, "by holder\n", nil, false)
			parkOnOwnGate(t, f, holder)
			before, _ := os.ReadFile(f.files[0])
			rb, err := rollback(t, f, target)
			if err == nil {
				t.Fatalf("the older target was rolled back before the newer gated one: %+v", rb)
			}
			if msg := err.Error(); !strings.Contains(msg, holder.String()+" on this host was prepared after "+target.String()) ||
				!strings.Contains(msg, "run a plain kensa recover --host") || !strings.Contains(msg, "then run this rollback again") ||
				strings.Contains(msg, "new work") || strings.Contains(msg, "timer") {
				t.Fatalf("the refusal does not name the plain recover and the rerun: %s", msg)
			}
			fileIs(t, f, 0, string(before))
			recoverResumes(t, f, holder)
			fileIs(t, f, 0, "by target\n")
			if rb, err := rollback(t, f, target); err != nil || rb == nil {
				t.Fatalf("the rerun rollback did not run: %+v %v", rb, err)
			}
			end(t, f)
		})
	}
	t.Run("the target holding the idle gate itself", func(t *testing.T) {
		f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
		target := entryOn(t, f, 0, "by target\n", nil, false)
		parkOnOwnGate(t, f, target)
		before, _ := os.ReadFile(f.files[0])
		_, err := rollback(t, f, target)
		if err == nil || !strings.Contains(err.Error(), target.String()+" waits on its own restoration gate") || !strings.Contains(err.Error(), "a plain kensa recover --host") {
			t.Fatalf("the rollback on its own gate was not refused with the plain recover: %v", err)
		}
		fileIs(t, f, 0, string(before))
		recoverResumes(t, f, target)
		end(t, f)
	})
	t.Run("a target with no recorded order", func(t *testing.T) {
		f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
		target := commitOn(t, f, 0, "by target\n")
		holder := entryOn(t, f, 0, "by holder\n", nil, false)
		parkOnOwnGate(t, f, holder)
		db, err := sql.Open("sqlite", f.db)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("UPDATE transactions SET start_seq=NULL WHERE id=?", target.String()); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		before, _ := os.ReadFile(f.files[0])
		_, err = rollback(t, f, target)
		if err == nil || !strings.Contains(err.Error(), target.String()+" has no recorded start order") || !strings.Contains(err.Error(), "is unknown") ||
			!strings.Contains(err.Error(), "releasing the gate does not establish the order") || !strings.Contains(err.Error(), "Check the host's state") ||
			strings.Contains(err.Error(), "plain kensa recover") {
			t.Fatalf("the rollback with no recorded order was not refused as unordered: %v", err)
		}
		fileIs(t, f, 0, string(before))
	})
	t.Run("a target recorded by an earlier release beside a holder prepared since", func(t *testing.T) {
		// Order 0 is what migration gives a transaction whose journal entry
		// was already gone; every order since is above the mark.
		f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
		target := commitOn(t, f, 0, "by target\n")
		holder := entryOn(t, f, 0, "by holder\n", nil, false)
		parkOnOwnGate(t, f, holder)
		setOrder(t, f, "UPDATE transactions SET start_seq=0 WHERE id=?", target.String())
		before, _ := os.ReadFile(f.files[0])
		_, err := rollback(t, f, target)
		if err == nil || !strings.Contains(err.Error(), holder.String()+" on this host was prepared after "+target.String()) || !strings.Contains(err.Error(), "then run this rollback again") {
			t.Fatalf("the legacy target was not ordered before the holder: %v", err)
		}
		fileIs(t, f, 0, string(before))
		recoverResumes(t, f, holder)
		if rb, err := rollback(t, f, target); err != nil || rb == nil {
			t.Fatalf("the rerun rollback did not run: %+v %v", rb, err)
		}
		end(t, f)
	})
	t.Run("a target recorded by an earlier release beside a holder from before the upgrade", func(t *testing.T) {
		f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
		target := commitOn(t, f, 0, "by target\n")
		holder := entryOn(t, f, 0, "by holder\n", nil, false)
		parkOnOwnGate(t, f, holder)
		setOrder(t, f, "UPDATE transactions SET start_seq=0 WHERE id=?", target.String())
		setOrder(t, f, "UPDATE start_order_mark SET legacy_max=(SELECT start_seq FROM recover_journal WHERE txn_id=?)", holder.String())
		before, _ := os.ReadFile(f.files[0])
		_, err := rollback(t, f, target)
		if err == nil || !strings.Contains(err.Error(), "was recorded by an earlier release and "+holder.String()+" was prepared before the upgrade") ||
			!strings.Contains(err.Error(), "releasing the gate does not establish the order") || strings.Contains(err.Error(), "plain kensa recover") {
			t.Fatalf("the rollback with an unknown legacy order was not refused as unordered: %v", err)
		}
		fileIs(t, f, 0, string(before))
	})
	t.Run("a gated transaction with no recorded order, only in an edited store", func(t *testing.T) {
		f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
		target := commitOn(t, f, 1, "by target\n")
		holder := entryOn(t, f, 0, "by holder\n", nil, false)
		parkOnOwnGate(t, f, holder)
		db, err := sql.Open("sqlite", f.db)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("UPDATE recover_journal SET start_seq=NULL WHERE txn_id=?", holder.String()); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		before, _ := os.ReadFile(f.files[1])
		_, err = rollback(t, f, target)
		if err == nil || !strings.Contains(err.Error(), holder.String()+" has no recorded start order, which only an edited store leaves") || !strings.Contains(err.Error(), "is unknown") ||
			strings.Contains(err.Error(), "plain kensa recover") {
			t.Fatalf("the rollback beside a gate with no recorded order was not refused as unordered: %v", err)
		}
		fileIs(t, f, 1, string(before))
	})
}

// setOrder runs one statement on the fixture's store, as an edited or
// migrated store would have it.
func setOrder(t *testing.T, f *cancellationFixture, stmt string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", f.db)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(stmt, args...); err != nil {
		t.Fatal(err)
	}
}

// entryOnFiles is entryOn for a transaction with one file_content step per
// file, each writing content, left open with no timers.
func entryOnFiles(t *testing.T, f *cancellationFixture, files []int, content string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	var steps []api.Step
	var pres []api.PreState
	for i, file := range files {
		step := api.Step{Index: i, Mechanism: "file_content", Params: api.Params{"path": f.files[file], "content": content, "mode": "0600"}}
		pre, err := filecontent.New().Capture(ctx, f.transport, step.Params)
		if err != nil {
			t.Fatal(err)
		}
		pre.StepIndex = i
		steps = append(steps, step)
		pres = append(pres, *pre)
	}
	id := uuid.New()
	if err := f.store.PrepareTransaction(ctx, api.JournalEntry{TxnID: id, HostID: f.txn.HostID, RuleID: "entry-" + content, Transactional: true,
		Phase: "applying", Cursor: len(steps) - 1, Intent: steps, CreatedAt: time.Now().UTC()}, pres); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if err := os.WriteFile(f.files[file], []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

// Recovery does not restore an entry while a transaction prepared after it
// on the host still carries its change, a committed one above all, whose
// journal entry is gone. It refuses before any restoring command and names
// kensa rollback --txn for the newer transaction. A two-step holder whose
// recovery would restore one step and fail the other is therefore never
// partly restored under the newer change, and the newer target's rollback,
// which passes the holder's older gate, cannot overwrite a restored step.
// Following the printed text ends with every file at its bytes from before
// both.
//
// @spec recovery-replay
// @ac AC-29
// @ac AC-32
func TestRecoveryWaitsForANewerCommittedChange(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-29\n// @ac AC-32")
	ctx := context.Background()
	rollback := func(t *testing.T, f *cancellationFixture, id uuid.UUID) (*api.RollbackResult, error) {
		t.Helper()
		record, err := f.store.Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return f.engine.RollbackTransaction(ctx, f.transport, record)
	}
	t.Run("a two-step holder beside a newer committed target on one of its files", func(t *testing.T) {
		f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
		holder := entryOnFiles(t, f, []int{0, 1}, "by holder\n")
		target := commitOn(t, f, 1, "by target\n")
		// The holder's restoration of file 0 would fail; recovery must not
		// reach it, nor restore file 1 under the target.
		f.rearm("partial")
		report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		f.rearm("")
		if err != nil || len(report.Results) != 0 || len(report.Refusals) != 1 || report.Refusals[0].TransactionID != holder ||
			!strings.Contains(report.Refusals[0].Findings[0].Detail, "kensa rollback --txn "+target.String()) {
			t.Fatalf("the holder's recovery was not refused behind the newer committed target: %+v %v", report, err)
		}
		fileIs(t, f, 0, "by holder\n")
		fileIs(t, f, 1, "by target\n")
		if rb, err := rollback(t, f, target); err != nil || !rb.Success {
			t.Fatalf("the named rollback did not run: %+v %v", rb, err)
		}
		fileIs(t, f, 1, "by holder\n")
		report, err = f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		if err != nil || len(report.Results) != 1 || report.Results[0].TransactionID != holder || len(report.Refusals) != 0 {
			t.Fatalf("the holder was not recovered after the rollback: %+v %v", report, err)
		}
		fileIs(t, f, 0, f.before[0])
		fileIs(t, f, 1, f.before[1])
		if r := workOn(t, f.engine, f); r.Status != api.StatusCommitted {
			t.Fatalf("new work was not admitted: %+v %v", r, r.Error)
		}
	})
	t.Run("an older entry, a committed target and a newer entry on its idle gate", func(t *testing.T) {
		// O and T change file 1; N changes file 0 and its restoration
		// fails cleanly once, so it waits on its idle gate.
		f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
		older := entryOn(t, f, 1, "by older\n", nil, false)
		target := commitOn(t, f, 1, "by target\n")
		newer := entryOn(t, f, 0, "by newer\n", nil, false)
		f.rearm("partial")
		report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		f.rearm("")
		if err != nil || len(report.Results) != 1 || report.Results[0].TransactionID != newer || len(report.Refusals) != 1 || report.Refusals[0].TransactionID != older {
			t.Fatalf("the first recovery did not park the newer entry and refuse the older one: %+v %v", report, err)
		}
		fileIs(t, f, 1, "by target\n")
		// The operator rolls back the target; the newer entry's gate
		// refuses it, naming a plain recover and then the rollback again.
		_, err = rollback(t, f, target)
		if err == nil || !strings.Contains(err.Error(), newer.String()+" on this host was prepared after "+target.String()) || !strings.Contains(err.Error(), "then run this rollback again") {
			t.Fatalf("the rollback of the target was not refused behind the newer gate: %v", err)
		}
		// The plain recover finishes the newer entry and refuses the older
		// one, naming the target's rollback.
		report, err = f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		if err != nil || len(report.Results) != 1 || report.Results[0].TransactionID != newer || len(report.Refusals) != 1 ||
			report.Refusals[0].TransactionID != older || !strings.Contains(report.Refusals[0].Findings[0].Detail, "kensa rollback --txn "+target.String()) {
			t.Fatalf("the plain recover restored the older entry under the committed target: %+v %v", report, err)
		}
		fileIs(t, f, 1, "by target\n")
		if rb, err := rollback(t, f, target); err != nil || !rb.Success {
			t.Fatalf("the rerun rollback did not run: %+v %v", rb, err)
		}
		report, err = f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		if err != nil || len(report.Results) != 1 || report.Results[0].TransactionID != older || len(report.Refusals) != 0 {
			t.Fatalf("the older entry was not recovered last: %+v %v", report, err)
		}
		fileIs(t, f, 0, f.before[0])
		fileIs(t, f, 1, f.before[1])
		if r := workOn(t, f.engine, f); r.Status != api.StatusCommitted {
			t.Fatalf("new work was not admitted: %+v %v", r, r.Error)
		}
	})
	t.Run("a committed target that was rolled back carries no change", func(t *testing.T) {
		// A committed target that was rolled back carries no change: the
		// older entry recovers.
		f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
		older := entryOn(t, f, 1, "by older\n", nil, false)
		target := commitOn(t, f, 1, "by target\n")
		if rb, err := rollback(t, f, target); err != nil || !rb.Success {
			t.Fatalf("the target was not rolled back: %+v %v", rb, err)
		}
		report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		if err != nil || len(report.Results) != 1 || report.Results[0].TransactionID != older || len(report.Refusals) != 0 {
			t.Fatalf("the older entry was refused behind a rolled-back transaction: %+v %v", report, err)
		}
		fileIs(t, f, 1, f.before[1])
	})
	t.Run("a newer change with no recorded order", func(t *testing.T) {
		f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
		older := entryOn(t, f, 1, "by older\n", nil, false)
		target := commitOn(t, f, 1, "by target\n")
		setOrder(t, f, "UPDATE transactions SET start_seq=NULL WHERE id=?", target.String())
		report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		if err != nil || len(report.Results) != 0 || len(report.Refusals) != 1 || report.Refusals[0].TransactionID != older ||
			!strings.Contains(report.Refusals[0].Findings[0].Detail, "is unknown: it has no recorded start order (it never prepared, or the store was edited)") ||
			!strings.Contains(report.Refusals[0].Findings[0].Detail, "check the host's state") {
			t.Fatalf("the older entry was not refused beside a change with no recorded order: %+v %v", report, err)
		}
		fileIs(t, f, 1, "by target\n")
	})
}

// A recovery whose restoration fails cleanly reports the failed step with
// its cause, for the CLI to print; a resumed one that fails again does too.
//
// @spec recovery-replay
// @ac AC-30
func TestARecoveryReportsWhyARestorationFailed(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-30")
	ctx := context.Background()
	f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
	id := entryOn(t, f, 0, "by entry\n", nil, false)
	for _, pass := range []string{"first", "resumed"} {
		f.rearm("partial")
		report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		f.rearm("")
		if err != nil || len(report.Results) != 1 || report.Results[0].TransactionID != id {
			t.Fatalf("%s recovery: %+v %v", pass, report, err)
		}
		named := false
		for _, rr := range report.Results[0].RollbackResults {
			named = named || (!rr.Success && rr.StepIndex == 0 && rr.Mechanism == "file_content" && rr.Detail != "")
		}
		if !named {
			t.Fatalf("the %s recovery does not report the failed step with a cause: %+v", pass, report.Results[0].RollbackResults)
		}
		if pass == "resumed" {
			e := report.Results[0].Error
			if e == nil || !strings.Contains(e.Error(), "pending step indices [0] remain unrestored; 1 recorded deadman or restoration-gate legs remain") {
				t.Fatalf("the resumed restoration does not name what is left: %v", e)
			}
		}
	}
}

// The refusal of new work behind an idle restoration gate, whose
// completion is known, names a plain kensa recover first and says the
// acknowledgment is not needed.
//
// @spec recovery-replay
// @ac AC-31
func TestAnIdleGateRefusalNamesAPlainRecoverFirst(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-31")
	f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
	id := entryOn(t, f, 0, "by entry\n", nil, false)
	parkOnOwnGate(t, f, id)
	r := workOn(t, f.engine, f)
	if r.Status != api.StatusErrored || !r.HostUnchanged || r.Error == nil {
		t.Fatalf("new work was admitted beside an idle gate: %+v %v", r, r.Error)
	}
	msg := r.Error.Error()
	plain, ack := strings.Index(msg, "resume it with a plain kensa recover --host"), strings.Index(msg, "--acknowledge-quiescence")
	if plain < 0 || ack < plain || !strings.Contains(msg, "is not needed for it") || !strings.Contains(msg, id.String()) {
		t.Fatalf("the refusal does not name a plain recover first for %s: %s", id, msg)
	}
}
