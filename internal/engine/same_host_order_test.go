package engine_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/store"
)

// Entries on one host restore newest first, by the order they started, so
// two entries that changed one file leave it at its bytes from before
// both. Acknowledgments land even while another entry is pending, and the
// pair converges.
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

// A manual rollback passes only the idle gates of entries prepared before
// its target. Beside a newer entry's idle gate, beside any idle gate when
// the target has no recorded order, and on the target holding the idle gate itself it is
// refused before any change, naming a plain recover; following that advice,
// then the rollback, converges.
//
// @spec recovery-replay
// @ac AC-29
func TestAManualRollbackPassesOnlyOlderIdleGates(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-29")
	ctx := context.Background()
	for _, arm := range []string{"an older run outcome beside a newer idle gate", "a committed transaction beside an idle gate", "the target holding the idle gate itself"} {
		t.Run(arm, func(t *testing.T) {
			f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
			var target, holder uuid.UUID
			file, want := 0, f.before[0]
			switch arm {
			case "an older run outcome beside a newer idle gate":
				target = entryOn(t, f, 0, "by older\n", nil, false)
				runRollbackFailed(t, f, target)
				holder = entryOn(t, f, 0, "by newer\n", nil, false)
				parkOnOwnGate(t, f, holder)
			case "a committed transaction beside an idle gate":
				committed := workOn(t, f.engine, f)
				if committed.Status != api.StatusCommitted {
					t.Fatalf("the transaction did not commit: %+v %v", committed, committed.Error)
				}
				target, file, want = committed.TransactionID, 2, f.before[2]
				holder = entryOn(t, f, 0, "by newer\n", nil, false)
				parkOnOwnGate(t, f, holder)
			case "the target holding the idle gate itself":
				target = entryOn(t, f, 0, "by entry\n", nil, false)
				parkOnOwnGate(t, f, target)
				holder = target
			}
			beforeFiles := [3]string{}
			for i := range beforeFiles {
				b, _ := os.ReadFile(f.files[i])
				beforeFiles[i] = string(b)
			}
			record, err := f.store.Get(ctx, target)
			if err != nil {
				t.Fatal(err)
			}
			rb, err := f.engine.RollbackTransaction(ctx, f.transport, record)
			if err == nil {
				t.Fatalf("the manual rollback went ahead beside %s: %+v", arm, rb)
			}
			if msg := err.Error(); !strings.Contains(msg, "resume it with a plain kensa recover") || !strings.Contains(msg, holder.String()) {
				t.Fatalf("the refusal does not name a plain recover for %s: %s", holder, msg)
			}
			for i := range beforeFiles {
				fileIs(t, f, i, beforeFiles[i])
			}

			report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
			if err != nil || len(report.Results) != 1 || report.Results[0].TransactionID != holder || len(report.Refusals) != 0 {
				t.Fatalf("the plain recover did not resume %s: %+v %v", holder, report, err)
			}
			if arm != "the target holding the idle gate itself" {
				record, err = f.store.Get(ctx, target)
				if err != nil {
					t.Fatal(err)
				}
				if rb, err := f.engine.RollbackTransaction(ctx, f.transport, record); err != nil || rb.Success != true {
					t.Fatalf("the manual rollback after the advice did not run: %+v %v", rb, err)
				}
			}
			fileIs(t, f, file, want)
			fileIs(t, f, 0, f.before[0])
			if r := workOn(t, f.engine, f); r.Status != api.StatusCommitted {
				t.Fatalf("new work was not admitted: %+v %v", r, r.Error)
			}
		})
	}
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
