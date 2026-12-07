package engine_test

import (
	"context"
	"strings"
	"testing"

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

// Only a newer entry that recovery may still restore holds an older one
// back. A newer entry whose outcome a run wrote is restored by kensa
// rollback --txn, not by recovery, and a newer entry on another host has
// no bearing; neither keeps the older entry from restoring.
//
// @spec recovery-replay
// @ac AC-27
func TestOnlyANewerPendingRestorationHoldsAnOlderEntry(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-27")
	ctx := context.Background()
	for _, arm := range []string{"a run's own failed outcome", "another host", "a pending recovery"} {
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
			if arm == "a pending recovery" {
				held := false
				for _, r := range report.Refusals {
					held = held || (r.TransactionID == older && r.Findings[0].Code == engine.FindingNewerRestorationPending &&
						strings.Contains(r.Findings[0].Detail, newer.String()))
				}
				if !held || len(rig.log.snapshot()) != 0 {
					t.Fatalf("the older entry restored past a newer pending one: %+v %v", report, rig.log.snapshot())
				}
				return
			}
			if got := rig.log.snapshot(); len(got) != 1 || len(report.Refusals) != 0 {
				t.Fatalf("the older entry was held back by %s: %v %+v", arm, got, report)
			}
		})
	}
}
