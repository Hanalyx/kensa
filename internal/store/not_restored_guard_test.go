package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// notRestoredFixture records a committed transaction with a command_exec
// step, its safety record set to res.
func notRestoredFixture(t *testing.T, res Resolution) (*SQLite, uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	st, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()
	id := uuid.New()
	pre := []api.PreState{{StepIndex: 0, Mechanism: "command_exec", Capturable: false, CapturedAt: now, Data: map[string]interface{}{}}}
	if err := st.PrepareTransaction(ctx, api.JournalEntry{TxnID: id, HostID: "web1", RuleID: "r", Phase: "applying", Intent: []api.Step{{Index: 0, Mechanism: "command_exec"}}, CreatedAt: now}, pre); err != nil {
		t.Fatal(err)
	}
	steps := []api.StepResult{{StepIndex: 0, Mechanism: "command_exec", Capturable: false, Success: true}}
	en := &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: id, RuleID: "r", HostID: "web1", Decision: api.StatusCommitted, StartedAt: now, FinishedAt: now, ApplySteps: steps, PreStateBundle: pre, Signature: []byte{}}
	tr := api.TransactionResult{TransactionID: id, Status: api.StatusCommitted, StartedAt: now, FinishedAt: now, Steps: steps, Envelope: en}
	if err := st.PersistOutcome(ctx, &tr, res); err != nil {
		t.Fatal(err)
	}
	return st, id
}

func rollbackEventCount(t *testing.T, st *SQLite, id uuid.UUID) int {
	t.Helper()
	var n int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM rollback_events WHERE transaction_id = ?`, id.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// PersistNotRestored records nothing for a transaction whose safety record
// is unresolved, nothing when a step given as restored was not restored, and
// never records a step left in place as a successful rollback event.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestPersistNotRestoredRecordsOnlyWhatItMayClaim(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	ctx := context.Background()
	now := time.Now().UTC()
	left := []api.RollbackResult{{StepIndex: 0, Mechanism: "command_exec", Detail: "step 0 (command_exec) was not restored: no rollback restores it"}}

	t.Run("an unresolved safety record", func(t *testing.T) {
		st, id := notRestoredFixture(t, Resolution{Pending: []int{0}})
		err := st.PersistNotRestored(ctx, id, nil, left, now)
		if err == nil || !strings.Contains(err.Error(), "is unresolved") || rollbackEventCount(t, st, id) != 0 {
			t.Fatalf("an outcome was recorded over an unresolved safety record: %v", err)
		}
	})
	t.Run("a restored step that was not restored", func(t *testing.T) {
		st, id := notRestoredFixture(t, Resolution{Resolved: true})
		restored := []api.RollbackResult{{StepIndex: 1, Mechanism: "file_content", Success: false}}
		err := st.PersistNotRestored(ctx, id, restored, left, now)
		if err == nil || !strings.Contains(err.Error(), "was not restored") || rollbackEventCount(t, st, id) != 0 {
			t.Fatalf("a step that was not restored was recorded as restored: %v", err)
		}
	})
	t.Run("a step left in place given as successful", func(t *testing.T) {
		st, id := notRestoredFixture(t, Resolution{Resolved: true})
		given := []api.RollbackResult{{StepIndex: 0, Mechanism: "command_exec", Success: true, Detail: left[0].Detail}}
		if err := st.PersistNotRestored(ctx, id, nil, given, now); err != nil {
			t.Fatal(err)
		}
		var ok int
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM rollback_events WHERE transaction_id = ? AND success = 1`, id.String()).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		if ok != 0 || rollbackEventCount(t, st, id) != 1 {
			t.Fatalf("a step left in place was recorded as a successful rollback (%d successful)", ok)
		}
	})
}
