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

// A recovery that cancels the entry's recorded legs, confirms them gone,
// and then loses its connection while restoring keeps new work on the host
// refused until the acknowledgment: the cut restoration may still be
// running there. The record keeps the transaction's restoration gate, a
// leg of its own kind that refusals name as such and that is released
// without asking the host. A clean failure after
// the same cancel keeps the gate while its step is pending, and an entry
// with no recorded legs is gated the same way.
//
// @spec recovery-replay
// @ac AC-24
func TestACutRecoveryKeepsNewWorkOutUntilTheAcknowledgment(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-24")
	ctx := context.Background()
	recordLegs := func(f *cancellationFixture) {
		legs := []store.DeadmanLeg{{Scheduler: "systemd-run", JobID: "kensa-rollback-" + f.txn.ID.String()}, {Scheduler: "at", JobID: "7"}}
		if err := f.store.RecordDeadman(ctx, f.txn.ID, legs, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	newWork := func(t *testing.T, f *cancellationFixture) *api.TransactionResult {
		t.Helper()
		txn := &api.Transaction{ID: uuid.New(), RuleID: "new-work", HostID: f.txn.HostID, Transactional: true, StartedAt: time.Now().UTC(),
			Steps: []api.Step{f.txn.Steps[0]}}
		txn.Steps[0].Params = api.Params{"path": f.files[2], "content": "new work\n", "mode": "0600"}
		result, err := f.engine.Run(ctx, f.transport, txn, false)
		if err != nil || result == nil {
			t.Fatalf("new work: %+v %v", result, err)
		}
		return result
	}
	refused := func(t *testing.T, f *cancellationFixture, r *api.TransactionResult) {
		t.Helper()
		if r.Status != api.StatusErrored || !r.HostUnchanged || r.Error == nil ||
			!strings.Contains(r.Error.Error(), "retained deadman work: transaction "+f.txn.ID.String()) ||
			!strings.Contains(r.Error.Error(), "the restoration gate of transaction "+f.txn.ID.String()) {
			t.Fatalf("new work after a cut recovery was not refused by the restoration gate: %+v %v", r, r.Error)
		}
		if got, _ := os.ReadFile(f.files[2]); string(got) != f.before[2] {
			t.Fatalf("refused new work changed the host: %q", got)
		}
	}

	t.Run("new work is refused until the acknowledgment, then admitted", func(t *testing.T) {
		timer := &legsGone{}
		f, cut := cutRecoveryAfter(t, recordLegs, engine.WithDeadman(timer))
		if timer.calls != 1 || cut.Status != api.StatusRollbackFailed {
			t.Fatalf("fixture: the legs were not canceled before the cut restoration: calls=%d %+v", timer.calls, cut)
		}
		retained, err := f.store.RetainedDeadmen(ctx, store.HostNames(f.txn.HostID), uuid.Nil)
		if err != nil || len(retained) != 1 || len(retained[0].Legs) != 1 ||
			retained[0].Legs[0] != store.RestorationGate(f.txn.ID) {
			t.Fatalf("the cut recovery left no gate: %+v %v", retained, err)
		}
		refused(t, f, newWork(t, f))

		f.rearm("")
		report, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, f.txn.ID)
		if err != nil || len(report.Results) != 1 || report.Results[0].Status != api.StatusRolledBack || timer.calls != 1 {
			t.Fatalf("the acknowledgment did not release the gate without the deadman and resume: calls=%d %+v %v", timer.calls, report, err)
		}
		if retained, err := f.store.RetainedDeadmen(ctx, store.HostNames(f.txn.HostID), uuid.Nil); err != nil || len(retained) != 0 {
			t.Fatalf("the gate stayed after the acknowledgment: %+v %v", retained, err)
		}
		if r := newWork(t, f); r.Status != api.StatusCommitted {
			t.Fatalf("new work after the acknowledgment was not admitted: %+v %v", r, r.Error)
		}
	})

	t.Run("a cut during the resume keeps the gate", func(t *testing.T) {
		f, _ := cutRecoveryAfter(t, recordLegs, engine.WithDeadman(&legsGone{}))
		f.rearm("disconnect")
		report, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, f.txn.ID)
		if err != nil || len(report.Results) != 1 || report.Results[0].Status == api.StatusRolledBack {
			t.Fatalf("fixture: the resume was not cut: %+v %v", report, err)
		}
		refused(t, f, newWork(t, f))
	})

	t.Run("a clean failure after the cancel keeps the gate", func(t *testing.T) {
		cut, _ := cutRecoveryAfter(t, recordLegs, engine.WithDeadman(&legsGone{}))
		cut.rearm("partial")
		report, err := cut.engine.RecoverAcknowledged(ctx, cut.transport, cut.txn.HostID, cut.txn.ID)
		if err != nil || len(report.Results) != 1 || report.Results[0].Status != api.StatusRollbackFailed {
			t.Fatalf("fixture: a clean failure: %+v %v", report, err)
		}
		marker, _ := cut.store.LoadResolution(ctx, cut.txn.ID)
		if marker == nil || marker.QuiescenceUnknown || len(marker.Pending) == 0 ||
			len(marker.DeadmanLegs) != 1 || marker.DeadmanLegs[0] != store.RestorationGate(cut.txn.ID) {
			t.Fatalf("a clean failure with a pending step dropped the gate, or left completion unknown: %+v", marker)
		}
	})

	t.Run("a cut recovery of an entry with no recorded legs is gated too", func(t *testing.T) {
		f, _ := cutRecovery(t, engine.WithDeadman(&legsGone{}))
		retained, err := f.store.RetainedDeadmen(ctx, store.HostNames(f.txn.HostID), uuid.Nil)
		if err != nil || len(retained) != 1 || len(retained[0].Legs) != 1 || retained[0].Legs[0] != store.RestorationGate(f.txn.ID) {
			t.Fatalf("an entry with no legs was not gated: %+v %v", retained, err)
		}
		refused(t, f, newWork(t, f))
	})
}
