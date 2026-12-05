package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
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
	for _, arm := range []string{"engine-refusal", "selected-host", "missing-transaction"} {
		t.Run(arm, func(t *testing.T) {
			var err error
			switch arm {
			case "engine-refusal":
				problem := &engine.RecoveryRefusedError{Refusals: []engine.RecoveryRefusal{{}}}
				err = problem
			case "selected-host":
				dbPath, _, id := panelUnknownCLIFixture(t)
				err = runRecover(context.Background(), dbPath, []string{"--host", "other.invalid", "--txn", id.String(), "--acknowledge-quiescence"})
			case "missing-transaction":
				dbPath, _, _ := panelUnknownCLIFixture(t)
				err = runRecover(context.Background(), dbPath, []string{"--host", "fixture.invalid", "--txn", uuid.New().String(), "--acknowledge-quiescence"})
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
