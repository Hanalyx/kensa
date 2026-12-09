package kensa

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

// The --start pre-check sees every target a member's own rollback restores:
// a member's step recorded as failed but still pending on its safety record
// is restored by its rollback from its saved state, so a newer change Kensa
// cannot restore that reaches only that step is named before any change,
// not by the member's own check partway through the session.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestThePreCheckCountsAMembersPendingSteps(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	member := uuid.New()
	pre := []api.PreState{{StepIndex: 0, Mechanism: "file_content", Capturable: true, CapturedAt: now, Data: map[string]interface{}{"path": "/boot/grub2/grub.cfg", "content": "x"}}}
	intent := []api.Step{{Index: 0, Mechanism: "file_content"}}
	if err := st.PrepareTransaction(ctx, api.JournalEntry{TxnID: member, HostID: "web1", RuleID: "grub-cfg", Phase: "applying", Intent: intent, CreatedAt: now}, pre); err != nil {
		t.Fatal(err)
	}
	steps := []api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: false, Detail: "completion lost"}}
	en := &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: member, RuleID: "grub-cfg", HostID: "web1", Decision: api.StatusErrored, StartedAt: now, FinishedAt: now, ApplySteps: steps, PreStateBundle: pre, Signature: []byte{}}
	res := api.TransactionResult{TransactionID: member, Status: api.StatusErrored, StartedAt: now, FinishedAt: now, Steps: steps, Envelope: en}
	if err := st.PersistOutcome(ctx, &res, store.Resolution{Pending: []int{0}}); err != nil {
		t.Fatal(err)
	}
	sess := &store.Session{ID: uuid.New(), StartedAt: now, Hostname: "web1", Subcommand: "remediate"}
	if err := st.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if err := st.AttachTransaction(ctx, member, sess.ID); err != nil {
		t.Fatal(err)
	}

	// The member's open safety record keeps the engine from running on the
	// host, so the newer run is recorded as the engine records one.
	newer := struct{ ID uuid.UUID }{uuid.New()}
	gsteps := []api.StepResult{{StepIndex: 0, Mechanism: "grub_parameter_set", Capturable: false, Success: true}}
	gpre := []api.PreState{{StepIndex: 0, Mechanism: "grub_parameter_set", Capturable: false, CapturedAt: now, Data: map[string]interface{}{}}}
	if err := st.PrepareTransaction(ctx, api.JournalEntry{TxnID: newer.ID, HostID: "web1", RuleID: "grub-audit", Phase: "applying", Intent: []api.Step{{Index: 0, Mechanism: "grub_parameter_set"}}, CreatedAt: now}, gpre); err != nil {
		t.Fatal(err)
	}
	gen := &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: newer.ID, RuleID: "grub-audit", HostID: "web1", Decision: api.StatusCommitted, StartedAt: now, FinishedAt: now, ApplySteps: gsteps, PreStateBundle: gpre, Signature: []byte{}}
	gres := api.TransactionResult{TransactionID: newer.ID, Status: api.StatusCommitted, StartedAt: now, FinishedAt: now, Steps: gsteps, Envelope: gen}
	if err := st.PersistOutcome(ctx, &gres, store.Resolution{Resolved: true}); err != nil {
		t.Fatal(err)
	}

	holders, err := (&Service{store: st}).UnrestorableHoldersForSession(ctx, sess.ID, []store.TxnRef{{TxnID: member, RuleID: "grub-cfg"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(holders) != 1 || holders[0].TransactionID != newer.ID {
		t.Fatalf("the pre-check did not name the newer grub change over the member's pending step: %+v", holders)
	}
}
