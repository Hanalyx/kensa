package engine_test

import (
	"context"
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
	if err := f.store.PersistOutcome(ctx, result, store.Resolution{Pending: []int{0}}); err != nil {
		t.Fatal(err)
	}
}
