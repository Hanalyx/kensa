package engine_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/store"
)

// @spec cli-history-prune
// @ac AC-11
func TestPrunePreservesRecoveryBeforeState(t *testing.T) {
	t.Log("// @spec cli-history-prune\n// @ac AC-11")
	ctx := context.Background()
	f := newCancellationFixture(t)
	f.txn.Steps = f.txn.Steps[:1]
	pre, err := filecontent.New().Capture(ctx, f.transport, f.txn.Steps[0].Params)
	if err != nil {
		t.Fatal(err)
	}
	pre.StepIndex = 0
	now := time.Now().UTC()
	entry := api.JournalEntry{TxnID: f.txn.ID, HostID: f.txn.HostID, RuleID: f.txn.RuleID, Transactional: true, Phase: "applying", Cursor: 0, Intent: f.txn.Steps, CreatedAt: now}
	if err := f.store.PrepareTransaction(ctx, entry, []api.PreState{*pre}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.files[0], []byte("changed-0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r := &api.TransactionResult{TransactionID: f.txn.ID, Status: api.StatusRollbackFailed, StartedAt: now, FinishedAt: now, Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: f.txn.ID, HostID: f.txn.HostID, RuleID: f.txn.RuleID, Decision: api.StatusRollbackFailed, StartedAt: now, FinishedAt: now, Signature: []byte{}}}
	if err := f.store.PersistOutcome(ctx, r, store.Resolution{Pending: []int{0}}); err != nil {
		t.Fatal(err)
	}
	report, err := f.store.PruneSessions(ctx, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	states, err := f.store.LoadPreStates(ctx, f.txn.ID)
	if err != nil || len(states) != 1 {
		t.Fatalf("prune destroyed undo data: states=%+v err=%v report=%+v", states, err, report)
	}
	recovered, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
	if err != nil || len(recovered.Refusals) != 0 || len(recovered.Results) != 1 || recovered.Results[0].Status != api.StatusRecovered {
		t.Fatalf("recovery after prune=%+v %v", recovered, err)
	}
	f.expectFile(t, 0, true)
	f.expectMarker(t, true, false)
}
