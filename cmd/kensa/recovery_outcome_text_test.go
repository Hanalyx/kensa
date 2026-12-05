package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/store"
)

// @spec recovery-replay
// @ac AC-20
func TestFailedRecoveryOutputIsNotSuccess(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-20")
	var out, diagnostic bytes.Buffer
	r := &engine.RecoveryReport{Results: []*api.TransactionResult{{Status: api.StatusRollbackFailed, HostUnchanged: false, Error: errors.New("inverse failed")}}}
	err := renderRecoverReport(&out, &diagnostic, r, "h")
	if err == nil {
		t.Errorf("failed recovery exited successfully: %s", out.String())
	}
	if strings.Contains(out.String(), "  recovered ") {
		t.Errorf("failed outcome labeled recovered: %s", out.String())
	}
	if !strings.Contains(out.String()+diagnostic.String(), "inverse failed") {
		t.Errorf("failure detail hidden: %s %s", out.String(), diagnostic.String())
	}
}

func TestRecoveryRefusalHasSingleCommandPrefix(t *testing.T) {
	for _, arm := range []string{"engine-refusal", "selected-host", "missing-transaction", "recover-lock", "engine-error"} {
		t.Run(arm, func(t *testing.T) {
			var err error
			switch arm {
			case "engine-refusal":
				dbPath, _, id := panelUnknownCLIFixture(t)
				db, openErr := sql.Open("sqlite", dbPath)
				if openErr != nil {
					t.Fatal(openErr)
				}
				if _, openErr = db.Exec(`UPDATE pre_states SET mechanism='unregistered-prefix-probe' WHERE transaction_id=?`, id.String()); openErr != nil {
					t.Fatal(openErr)
				}
				if openErr = db.Close(); openErr != nil {
					t.Fatal(openErr)
				}
				err = runRecover(context.Background(), dbPath, []string{"--host", "fixture.invalid", "--user", "fixture", "--txn", id.String(), "--acknowledge-quiescence"})
			case "selected-host":
				dbPath, _, id := panelUnknownCLIFixture(t)
				err = runRecover(context.Background(), dbPath, []string{"--host", "other.invalid", "--txn", id.String(), "--acknowledge-quiescence"})
			case "missing-transaction":
				dbPath, _, _ := panelUnknownCLIFixture(t)
				err = runRecover(context.Background(), dbPath, []string{"--host", "fixture.invalid", "--txn", uuid.New().String(), "--acknowledge-quiescence"})
			case "recover-lock":
				dbPath, _, _ := panelUnknownCLIFixture(t)
				lock, lockErr := store.AcquireRecoverLock(store.RecoverLockPath(dbPath), true)
				if lockErr != nil {
					t.Fatal(lockErr)
				}
				defer lock.Release() //nolint:errcheck // test cleanup cannot affect the asserted command error
				err = runRecover(context.Background(), dbPath, []string{"--host", "fixture.invalid"})
			case "engine-error":
				dbPath, _, id := panelUnknownCLIFixture(t)
				db, openErr := sql.Open("sqlite", dbPath)
				if openErr != nil {
					t.Fatal(openErr)
				}
				for _, query := range []string{
					`DELETE FROM transactions WHERE id=?`,
					`UPDATE transaction_resolution SET quiescence_unknown=0 WHERE txn_id=?`,
				} {
					if _, openErr = db.Exec(query, id.String()); openErr != nil {
						t.Fatal(openErr)
					}
				}
				if openErr = db.Close(); openErr != nil {
					t.Fatal(openErr)
				}
				err = runRecover(context.Background(), dbPath, []string{"--host", "fixture.invalid", "--user", "fixture", "--txn", id.String(), "--acknowledge-quiescence"})
			}
			if err == nil || strings.HasPrefix(err.Error(), "recover:") {
				t.Fatalf("inner layer supplied command prefix: %v", err)
			}
			wrapped := fmt.Errorf("kensa recover: %w", err)
			if strings.Count(wrapped.Error(), "recover:") != 1 {
				t.Fatalf("duplicate recover prefix: %v", wrapped)
			}
		})
	}
}
