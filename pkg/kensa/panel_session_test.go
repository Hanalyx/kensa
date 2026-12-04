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

// @spec transaction-log
// @ac AC-19
func TestCanceledPostMutationSessionUsesOwnedContext(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-19")
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "session.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	id := uuid.New()
	en := &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: id, RuleID: "fixture", HostID: "fixture", Decision: api.StatusRollbackFailed, StartedAt: now, FinishedAt: now, Signature: []byte{}}
	if err := st.PrepareTransaction(ctx, api.JournalEntry{TxnID: id, HostID: "fixture", RuleID: "fixture", Phase: "applying", CreatedAt: now}, nil); err != nil {
		t.Fatal(err)
	}
	r := api.TransactionResult{TransactionID: id, Status: api.StatusRollbackFailed, StartedAt: now, FinishedAt: now, Envelope: en}
	if err := st.PersistOutcome(ctx, &r, store.Resolution{QuiescenceUnknown: true}); err != nil {
		t.Fatal(err)
	}
	svc := &Service{store: st}
	caller, cancel := context.WithCancel(ctx)
	cancel()
	session, err := svc.RecordRemediateSession(caller, "fixture", &api.RemediationResult{Transactions: []api.TransactionResult{r}})
	if err != nil || session == uuid.Nil {
		t.Fatalf("canceled caller lost post-mutation session: %s %v", session, err)
	}
	entries, err := st.LoadOpenJournalEntries(ctx)
	if err != nil || len(entries) != 1 || entries[0].SessionID != session.String() {
		t.Fatalf("journal session missing: %+v %v", entries, err)
	}
}
