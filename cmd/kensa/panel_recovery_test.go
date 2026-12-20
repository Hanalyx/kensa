package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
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

// panelIncompleteRollbackFixture records a run whose last step failed and
// is pending; with residual, the run also applied a step it could not
// capture, which no restoration undoes.
func panelIncompleteRollbackFixture(t *testing.T, stepCount int, residual bool) (dbPath string, paths []string, id uuid.UUID) {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	localTransport := local.New()
	intent := make([]api.Step, 0, stepCount)
	pre := make([]api.PreState, 0, stepCount)
	results := make([]api.StepResult, 0, stepCount)
	for i := range stepCount {
		path := filepath.Join(dir, fmt.Sprintf("target-%d", i))
		if err := os.WriteFile(path, []byte(fmt.Sprintf("before-%d\n", i)), 0600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
		step := api.Step{Index: i, Mechanism: "file_content", Params: api.Params{"path": path, "content": fmt.Sprintf("changed-%d\n", i)}}
		captured, err := filecontent.New().Capture(ctx, localTransport, step.Params)
		if err != nil {
			t.Fatal(err)
		}
		captured.StepIndex = i
		intent = append(intent, step)
		pre = append(pre, *captured)
		results = append(results, api.StepResult{StepIndex: i, Mechanism: "file_content", Capturable: true, Success: i != stepCount-1})
	}
	dbPath = filepath.Join(dir, "store.db")
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	id = uuid.New()
	now := time.Now().UTC()
	if err := s.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: cliFixtureIdentity(), TxnID: id, HostID: "fixture.invalid", RuleID: "incomplete", Transactional: true, Phase: "applying", Cursor: stepCount - 1, Intent: intent, CreatedAt: now}, pre); err != nil {
		t.Fatal(err)
	}
	for i, path := range paths {
		if err := os.WriteFile(path, []byte(fmt.Sprintf("changed-%d\n", i)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result := &api.TransactionResult{
		TransactionID: id, Status: api.StatusRollbackFailed, Steps: results,
		StartedAt: now, FinishedAt: now,
		Envelope: &api.EvidenceEnvelope{
			SchemaVersion: "v2", TransactionID: id, HostID: "fixture.invalid",
			RuleID: "incomplete", Decision: api.StatusRollbackFailed,
			StartedAt: now, FinishedAt: now, ApplySteps: results, Signature: []byte{},
		},
	}
	marker := store.Resolution{Pending: []int{stepCount - 1}}
	if residual {
		results = append(results, api.StepResult{StepIndex: stepCount, Mechanism: "command_exec", Success: true})
		result.Steps, result.Envelope.ApplySteps = results, results
		marker.Unrestorable, marker.Residual = true, api.StatusRollbackFailed
	}
	if err := s.PersistOutcome(ctx, result, marker); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(dir, "ssh")
	body := "#!/bin/sh\n" + sshtest.MasterShell + "kensa_master \"$@\"\nfor arg do last=$arg; done\nkensa_unwrap\n" + cliProbeCase() + "exec sh -c \"$last\"\n"
	if err := os.WriteFile(shim, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	t.Setenv("KENSA_NO_AGENT", "1")
	t.Setenv("KENSA_SIGNING_KEY", "")
	return dbPath, paths, id
}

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
	if err := s.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: cliFixtureIdentity(), TxnID: id, HostID: "fixture.invalid", RuleID: "fixture", CreatedAt: now, Intent: []api.Step{{Index: 0, Mechanism: "file_content", Params: api.Params{"path": path, "content": "changed\n"}}}}, []api.PreState{*pre}); err != nil {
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
	body := "#!/bin/sh\n" + sshtest.MasterShell + "kensa_master \"$@\"\nfor arg do last=$arg; done\nkensa_unwrap\n" + cliProbeCase() + "exec sh -c \"$last\"\n"
	if err := os.WriteFile(shim, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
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
	if err == nil || !strings.Contains(err.Error(), "kensa --db "+shellWord(dbPath)+" recover --host fixture.invalid --txn "+id.String()+" --acknowledge-quiescence") {
		t.Fatalf("CLI admitted unknown rollback: %v", err)
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil || string(after) != "changed\n" {
		t.Fatalf("CLI restored while writer may run: %q %v", after, readErr)
	}
}

// kensa rollback --txn restores a run's pending failed step with the
// others and exits 0. When the run also applied a step it could not
// capture, the rollback restores every captured step, says it is
// incomplete, and exits nonzero.
//
// @spec engine-transaction
// @ac AC-48
func TestCLIRollbackTxnExitsNonzeroWhenIncomplete(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-48")
	for _, stepCount := range []int{1, 2} {
		for _, residual := range []bool{false, true} {
			t.Run(fmt.Sprintf("steps-%d/residual-%v", stepCount, residual), func(t *testing.T) {
				dbPath, paths, id := panelIncompleteRollbackFixture(t, stepCount, residual)
				err := runRollback(context.Background(), dbPath, []string{"--host", "fixture.invalid", "--user", "fixture", "--txn", id.String(), "--quiet"})
				if residual && (err == nil || !strings.Contains(err.Error(), "incomplete")) {
					t.Fatalf("incomplete rollback exited successfully: %v", err)
				}
				if !residual && err != nil {
					t.Fatalf("the rollback of the pending failed step failed: %v", err)
				}
				for i, path := range paths {
					body, readErr := os.ReadFile(path)
					if want := fmt.Sprintf("before-%d\n", i); readErr != nil || string(body) != want {
						t.Fatalf("step %d bytes=%q want=%q error=%v", i, body, want, readErr)
					}
				}
			})
		}
	}
}
func TestRecoverAcknowledgmentNoWorkMessage(t *testing.T) {
	var out, errout bytes.Buffer
	report := &engine.RecoveryReport{Acknowledged: []uuid.UUID{uuid.New()}}
	if err := renderRecoverReport(&out, &errout, report, "fixture"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "no interrupted") || !strings.Contains(out.String(), "no restoration") {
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
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE pre_states SET mechanism='unregistered-fixture' WHERE transaction_id=?", id.String()); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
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
		t.Fatal("identity-refused fixture unexpectedly admitted")
	}
	raw, readErr := os.ReadFile(outputPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if strings.Contains(string(raw), "acknowledgment recorded") {
		t.Fatalf("refusal claimed a nonexistent acknowledgment: %s", raw)
	}
}

// @spec recovery-replay
// @ac AC-18
func TestTerminalIDClearanceDoesNotConnect(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-18")
	dbPath, path, id := panelUnknownCLIFixture(t)
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"UPDATE transactions SET host_id='' WHERE id=?", "UPDATE recover_journal SET host_id='' WHERE txn_id=?"} {
		if _, err := db.Exec(q, id.String()); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(t.TempDir(), "network-probe")
	t.Setenv("KENSA_TEST_CLEARANCE_SSH_PROBE", probe)
	script := "#!/bin/sh\nprintf attempted > \"$KENSA_TEST_CLEARANCE_SSH_PROBE\"\nexit 99\n"
	if err := os.WriteFile(filepath.Join(filepath.Dir(dbPath), "ssh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if err := runRecover(context.Background(), dbPath, []string{"--txn", id.String(), "--acknowledge-quiescence"}); err != nil {
		t.Fatalf("UUID-only terminal clearance failed: %v", err)
	}
	if _, err := os.Stat(probe); !os.IsNotExist(err) {
		t.Fatalf("metadata-only clearance connected: %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil || string(body) != "changed\n" {
		t.Fatalf("clearance restored terminal: %q %v", body, err)
	}
	st, err := store.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	marker, err := st.LoadResolution(context.Background(), id)
	if err != nil || marker.QuiescenceUnknown || marker.Resolved {
		t.Fatalf("clearance state: %+v %v", marker, err)
	}
	record, err := st.Get(context.Background(), id)
	if err != nil || record.HostID != "" {
		t.Fatalf("host wiring changed: %+v %v", record, err)
	}
}

// @spec recovery-replay
// @ac AC-18
func TestOpenIDClearanceCannotInventHost(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-18")
	dbPath, path, id := panelUnknownCLIFixture(t)
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("DELETE FROM transactions WHERE id=?", id.String()); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("UPDATE recover_journal SET host_id='' WHERE txn_id=?", id.String()); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	err = runRecover(context.Background(), dbPath, []string{"--host", "fixture.invalid", "--user", "fixture", "--txn", id.String(), "--acknowledge-quiescence"})
	if err == nil || !strings.Contains(err.Error(), "stored host") {
		t.Errorf("open empty host accepted or wrong refusal: %v", err)
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil || string(after) != "changed\n" {
		t.Errorf("open entry restored to supplied host: %q %v", after, readErr)
	}
	st, e := store.OpenSQLite(context.Background(), dbPath)
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	m, e := st.LoadResolution(context.Background(), id)
	if e != nil || m == nil || !m.QuiescenceUnknown {
		t.Errorf("empty identity marker cleared: %+v %v", m, e)
	}
}

// kensa recover does not report a transaction whose command_exec may have
// run as a clean recovery, whether recover finished it (recovered) or
// resumed its restoration (rolled back): it names that step and exits
// nonzero.
//
// @spec recovery-replay
// @ac AC-33
func TestRecoverNamesAStepItCannotRestore(t *testing.T) {
	t.Run("recovery-replay/AC-33", func(t *testing.T) {})
	for _, status := range []api.TransactionStatus{api.StatusRecovered, api.StatusRolledBack} {
		t.Run(string(status), func(t *testing.T) {
			id := uuid.New()
			report := &engine.RecoveryReport{Results: []*api.TransactionResult{{
				TransactionID: id, Status: status, HostUnchanged: false,
				PreStates: []api.PreState{{StepIndex: 0, Mechanism: "file_content", Capturable: true}, {StepIndex: 1, Mechanism: "command_exec", Capturable: false}},
			}}}
			var out, errout bytes.Buffer
			err := renderRecoverReport(&out, &errout, report, "fixture")
			if err == nil {
				t.Fatal("recover exited zero over a command_exec that may have run")
			}
			if strings.Contains(out.String(), "  recovered "+id.String()) {
				t.Errorf("reported as a clean recovery: %s", out.String())
			}
			if want := "step 1 (command_exec) may have run before the run was cut off, and no rollback restores it"; !strings.Contains(errout.String(), want) {
				t.Errorf("the step is not named: %s", errout.String())
			}
			if strings.Contains(errout.String(), "(file_content) may have run") {
				t.Errorf("a capturable step is named as one no rollback restores: %s", errout.String())
			}
		})
	}
}
