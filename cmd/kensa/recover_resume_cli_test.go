package main

import (
	"bytes"
	"context"
	"errors"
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
	"github.com/Hanalyx/kensa/internal/targetenv"
	"github.com/Hanalyx/kensa/internal/transport/sshtest"
)

// cutRecoveryCLIFixture stores what a recovery whose connection was lost
// leaves behind: an outcome recovery wrote, demoted to errored, with step 0
// pending and unknown quiescence. The file is still changed.
func cutRecoveryCLIFixture(t *testing.T) (dbPath, path string, id uuid.UUID) {
	t.Helper()
	dir := t.TempDir()
	path = filepath.Join(dir, "target")
	if err := os.WriteFile(path, []byte("before\n"), 0o600); err != nil {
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
	if err := s.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: cliFixtureIdentity(), TxnID: id, HostID: "fixture.invalid", RuleID: "fixture", Transactional: true, CreatedAt: now, Intent: []api.Step{{Index: 0, Mechanism: "file_content", Params: api.Params{"path": path, "content": "changed\n"}}}}, []api.PreState{*pre}); err != nil {
		t.Fatal(err)
	}
	rollbacks := []api.RollbackResult{{StepIndex: 0, Mechanism: "file_content", Source: "recovery", Detail: "completion lost"}}
	result := &api.TransactionResult{TransactionID: id, Status: api.StatusErrored, RollbackResults: rollbacks, StartedAt: now, FinishedAt: now,
		Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: id, HostID: "fixture.invalid", RuleID: "fixture", Decision: api.StatusErrored, StartedAt: now, FinishedAt: now, RollbackResults: rollbacks, Signature: []byte{}}}
	if err := s.PersistOutcome(ctx, result, store.Resolution{QuiescenceUnknown: true, WorkQuiescenceUnknown: true, Pending: []int{0}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(dir, "ssh")
	body := "#!/bin/sh\n" + sshtest.MasterShell + "kensa_master \"$@\"\nfor arg do last=$arg; done\nkensa_unwrap\n" + cliProbeCase() + "exec sh -c \"$last\"\n"
	if err := os.WriteFile(shim, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	t.Setenv("KENSA_NO_AGENT", "1")
	t.Setenv("KENSA_SIGNING_KEY", "")
	return dbPath, path, id
}

// A recovery cut off partway, demoted to errored, is resumed by the
// acknowledgment its own text names: the command connects, restores the
// pending step, and completes the entry.
//
// @spec recovery-replay
// @ac AC-21
func TestRecoverResumesACutRecovery(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-21")
	dbPath, path, id := cutRecoveryCLIFixture(t)
	ctx := context.Background()
	if err := runRecover(ctx, dbPath, []string{"--txn", id.String(), "--acknowledge-quiescence"}); err != nil {
		t.Fatalf("the acknowledgment did not resume the cut recovery: %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "before\n" {
		t.Fatalf("the pending step was not restored: %q %v", b, err)
	}
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	marker, err := s.LoadResolution(ctx, id)
	record, rerr := s.Get(ctx, id)
	if err != nil || rerr != nil || marker == nil || !marker.Resolved || record.Status != api.StatusRolledBack {
		t.Fatalf("the entry is not complete: %+v %v %v %v", marker, record, err, rerr)
	}
}

// The text after a cut recovery reaches the operator whatever its final
// status, a completed resume reads as recovered, and unchecked agent legs
// name the reboot safe point.
//
// @spec recovery-replay
// @ac AC-22
func TestRenderRecoverReportAfterACut(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-22")
	cut := "the connection to the host was lost during recovery: steps [] were restored; the restoration of steps [0] may or may not have run"
	for _, status := range []api.TransactionStatus{api.StatusErrored, api.StatusRollbackFailed} {
		t.Run(string(status), func(t *testing.T) {
			var out, errOut bytes.Buffer
			r := &api.TransactionResult{TransactionID: uuid.New(), Status: status, Error: errors.New(cut), Envelope: &api.EvidenceEnvelope{RuleID: "r"}}
			err := renderRecoverReport(&out, &errOut, &engine.RecoveryReport{Results: []*api.TransactionResult{r}}, "h")
			if err == nil || !strings.Contains(errOut.String(), cut) {
				t.Fatalf("the cut text did not reach the operator: err=%v stderr=%q", err, errOut.String())
			}
		})
	}
	t.Run("a completed resume", func(t *testing.T) {
		var out, errOut bytes.Buffer
		r := &api.TransactionResult{TransactionID: uuid.New(), Status: api.StatusRolledBack, HostUnchanged: true, Envelope: &api.EvidenceEnvelope{RuleID: "r"}}
		if err := renderRecoverReport(&out, &errOut, &engine.RecoveryReport{Results: []*api.TransactionResult{r}}, "h"); err != nil || !strings.Contains(out.String(), "  recovered ") {
			t.Fatalf("a completed resume reads as a failure: %v %q", err, out.String())
		}
	})
	t.Run("agent legs released on a changed boot id", func(t *testing.T) {
		var out, errOut bytes.Buffer
		id := uuid.New()
		r := engine.AgentLegsReboot{TransactionID: id, ArmedBootID: "11111111-2222-4333-8444-555555555555", BootIDNow: "0b1d2c3e-4f50-4617-8293-a4b5c6d7e8f9"}
		_ = renderRecoverReport(&out, &errOut, &engine.RecoveryReport{Acknowledged: []uuid.UUID{id}, AgentLegsAfterReboot: []engine.AgentLegsReboot{r}}, "h")
		text := errOut.String()
		if !strings.Contains(text, "can no longer fire") || !strings.Contains(text, r.ArmedBootID) || !strings.Contains(text, r.BootIDNow) ||
			!strings.Contains(text, "may have run before the boot id changed") || strings.Contains(text, "were restored") {
			t.Fatalf("the released agent legs are not stated as they were shown: %q", text)
		}
	})
}
