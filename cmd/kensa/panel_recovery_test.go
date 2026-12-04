package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/store"
)

func panelUnknownCLIFixture(t *testing.T) (dbPath string, path string, id uuid.UUID) {
	t.Helper()
	dir := t.TempDir()
	path = filepath.Join(dir, "target")
	if err := os.WriteFile(path, []byte("before\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	pre, err := filecontent.New().Capture(ctx, local.New(), api.Params{"path": path, "content": "changed\n"})
	if err != nil {
		t.Fatal(err)
	}
	pre.StepIndex = 0
	dbPath = filepath.Join(dir, "store.db")
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	id = uuid.New()
	now := time.Now().UTC()
	steps := []api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: true}}
	if err := s.PrepareTransaction(ctx, api.JournalEntry{TxnID: id, HostID: "fixture.invalid", RuleID: "fixture", CreatedAt: now, Intent: []api.Step{{Index: 0, Mechanism: "file_content", Params: api.Params{"path": path, "content": "changed\n"}}}}, []api.PreState{*pre}); err != nil {
		t.Fatal(err)
	}
	result := &api.TransactionResult{TransactionID: id, Status: api.StatusRollbackFailed, Steps: steps, StartedAt: now, FinishedAt: now, Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: id, HostID: "fixture.invalid", RuleID: "fixture", Decision: api.StatusRollbackFailed, StartedAt: now, FinishedAt: now, ApplySteps: steps, Signature: []byte{}}}
	if err := s.PersistOutcome(ctx, result, store.Resolution{QuiescenceUnknown: true, Pending: []int{0}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("changed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// The CLI still constructs its actual SSH transport; this task-only shim
	// handles its connection and executes only the isolated fixture commands.
	shim := filepath.Join(dir, "ssh")
	body := "#!/bin/sh\nfor arg do last=$arg; done\ncase \"$*\" in *ControlMaster*|*' -O '*) exit 0;; esac\nexec sh -c \"$last\"\n"
	if err := os.WriteFile(shim, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("KENSA_NO_AGENT", "1")
	t.Setenv("KENSA_SIGNING_KEY", "")
	return dbPath, path, id
}

// @spec engine-transaction
// @ac AC-42
func TestCLIRollbackRefusesUnknownQuiescence(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-42")
	dbPath, path, id := panelUnknownCLIFixture(t)
	ctx := context.Background()
	err := runRollback(ctx, dbPath, []string{"--host", "fixture.invalid", "--user", "fixture", "--txn", id.String()})
	if err == nil || !strings.Contains(err.Error(), "kensa recover --host fixture.invalid --txn "+id.String()+" --acknowledge-quiescence") {
		t.Fatalf("CLI admitted unknown rollback: %v", err)
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil || string(after) != "changed\n" {
		t.Fatalf("CLI restored while writer may run: %q %v", after, readErr)
	}
}
func TestRecoverAcknowledgmentNoWorkMessage(t *testing.T) {
	var out, errout bytes.Buffer
	report := &engine.RecoveryReport{Acknowledged: []uuid.UUID{uuid.New()}}
	if err := renderRecoverReport(&out, &errout, report, "fixture"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "no interrupted") || !strings.Contains(out.String(), "no restorable") {
		t.Fatalf("misleading acknowledgment: %s", out.String())
	}
	var help bytes.Buffer
	printRecoverUsage(&help)
	if strings.Contains(help.String(), `\n`) {
		t.Fatalf("literal escaped newline in help: %s", help.String())
	}
}

func TestRefusedRecoveryDoesNotClaimAcknowledgment(t *testing.T) {
	dbPath, _, id := panelUnknownCLIFixture(t)
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(time.Second)
	later := uuid.New()
	r := &api.TransactionResult{TransactionID: later, Status: api.StatusCommitted, StartedAt: now, FinishedAt: now, Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: later, HostID: "fixture.invalid", RuleID: "fixture", Decision: api.StatusCommitted, StartedAt: now, FinishedAt: now, Signature: []byte{}}}
	if err := s.PersistResult(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	outputPath := filepath.Join(t.TempDir(), "stderr")
	f, err := os.Create(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stderr
	os.Stderr = f
	defer func() { os.Stderr = original; _ = f.Close() }()
	err = runRecover(ctx, dbPath, []string{"--host", "fixture.invalid", "--user", "fixture", "--txn", id.String(), "--acknowledge-quiescence"})
	if err == nil {
		t.Fatal("superseded fixture unexpectedly admitted")
	}
	raw, readErr := os.ReadFile(outputPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if strings.Contains(string(raw), "acknowledgment recorded") {
		t.Fatalf("refusal claimed a nonexistent acknowledgment: %s", raw)
	}
}
