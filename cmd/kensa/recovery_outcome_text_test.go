package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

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
	problem := &engine.RecoveryRefusedError{Refusals: []engine.RecoveryRefusal{{}}}
	err := fmt.Errorf("recover: %w", problem)
	if strings.Count(err.Error(), "recover:") != 1 {
		t.Fatalf("duplicate recover prefix: %v", err)
	}
}
