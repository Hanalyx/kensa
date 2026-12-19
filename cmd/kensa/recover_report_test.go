package main

import (
	"bytes"
	"context"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/store"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/transport/sshtest"
)

func recoveredResult(rule string) *api.TransactionResult {
	return &api.TransactionResult{
		TransactionID: uuid.New(), Status: api.StatusRecovered, HostUnchanged: true,
		Envelope: &api.EvidenceEnvelope{RuleID: rule},
	}
}

func refusal(rule string) engine.RecoveryRefusal {
	return engine.RecoveryRefusal{TransactionID: uuid.New(), RuleID: rule, Findings: []engine.RecoveryFinding{
		{Code: engine.FindingUnknownMechanism, StepIndex: 0, Mechanism: "ghost", Detail: "no handler is registered for this mechanism"},
	}}
}

// @spec recovery-replay
// @ac AC-09
func TestRenderRecoverReport(t *testing.T) {
	t.Log("// @spec recovery-replay")
	t.Log("// @ac AC-09")

	t.Run("nothing to do", func(t *testing.T) {
		var out, errOut bytes.Buffer
		if err := renderRecoverReport(&out, &errOut, &engine.RecoveryReport{}, "h"); err != nil {
			t.Fatalf("err = %v, want nil", err)
		}
		if !strings.Contains(out.String(), "no interrupted transactions found") {
			t.Errorf("out = %q", out.String())
		}
	})

	t.Run("results only", func(t *testing.T) {
		var out, errOut bytes.Buffer
		rep := &engine.RecoveryReport{Results: []*api.TransactionResult{recoveredResult("rule-ok")}}
		if err := renderRecoverReport(&out, &errOut, rep, "h"); err != nil {
			t.Fatalf("err = %v, want nil", err)
		}
		if !strings.Contains(out.String(), "recovered") || !strings.Contains(out.String(), "rule=rule-ok") {
			t.Errorf("out = %q", out.String())
		}
		if errOut.Len() != 0 {
			t.Errorf("unexpected stderr: %q", errOut.String())
		}
	})

	t.Run("refusals only", func(t *testing.T) {
		var out, errOut bytes.Buffer
		rep := &engine.RecoveryReport{Refusals: []engine.RecoveryRefusal{refusal("rule-bad")}}
		err := renderRecoverReport(&out, &errOut, rep, "h")
		if err == nil {
			t.Fatal("a refusal must make the command fail")
		}
		if IsUsageError(err) {
			t.Error("a refusal is not a usage error; it must exit 1, not 2")
		}
		// Today's wording would claim there was nothing to recover.
		if strings.Contains(out.String(), "no interrupted transactions found") {
			t.Error("a refused entry was reported as nothing to recover")
		}
		e := errOut.String()
		for _, want := range []string{"refused", "rule=rule-bad", "unknown_mechanism", `mechanism="ghost"`, "stays open", "check whether the host"} {
			if !strings.Contains(e, want) {
				t.Errorf("stderr missing %q: %q", want, e)
			}
		}
	})

	t.Run("mixed keeps the compensated results", func(t *testing.T) {
		var out, errOut bytes.Buffer
		rep := &engine.RecoveryReport{
			Results:  []*api.TransactionResult{recoveredResult("rule-ok")},
			Refusals: []engine.RecoveryRefusal{refusal("rule-bad")},
		}
		if err := renderRecoverReport(&out, &errOut, rep, "h"); err == nil {
			t.Fatal("a refusal must make the command fail")
		}
		if !strings.Contains(out.String(), "rule=rule-ok") || !strings.Contains(out.String(), "compensated 1") {
			t.Errorf("the compensated entry was dropped from the output: %q", out.String())
		}
		if !strings.Contains(errOut.String(), "rule=rule-bad") {
			t.Errorf("the refusal is missing: %q", errOut.String())
		}
	})
}

// A restoration that failed names the step, its mechanism and the cause,
// so the operator can fix the host before a plain recover resumes it.
//
// @spec recovery-replay
// @ac AC-30
func TestRecoverPrintsWhyARestorationFailed(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-30")
	var out, errOut bytes.Buffer
	r := &api.TransactionResult{TransactionID: uuid.New(), Status: api.StatusRollbackFailed,
		Envelope: &api.EvidenceEnvelope{RuleID: "rule-cf"},
		RollbackResults: []api.RollbackResult{
			{StepIndex: 1, Mechanism: "service_enabled", Success: true},
			{StepIndex: 0, Mechanism: "file_content", Success: false, Detail: "write /etc/proof: is a directory"},
		}}
	if err := renderRecoverReport(&out, &errOut, &engine.RecoveryReport{Results: []*api.TransactionResult{r}}, "h"); err == nil {
		t.Fatal("a failed restoration must make the command fail")
	}
	e := errOut.String()
	if !strings.Contains(e, "step 0 (file_content) was not restored: write /etc/proof: is a directory") {
		t.Fatalf("stderr does not name the failed step and its cause: %q", e)
	}
	if strings.Contains(e, "step 1") {
		t.Fatalf("a restored step was reported as failed: %q", e)
	}
}

// A recovery whose connection is lost after a restoration write ran does
// not report that step as not restored: whether it restored is not known,
// and here it did. The cut text names it as unconfirmed, with the
// acknowledgment that resumes it.
//
// @spec recovery-replay
// @ac AC-30
func TestACutRecoveryDoesNotReportAnUnconfirmedStepAsUnrestored(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-30")
	dir := t.TempDir()
	path := filepath.Join(dir, "target")
	if err := os.WriteFile(path, []byte("before\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	pre, err := filecontent.New().Capture(ctx, local.New(), api.Params{"path": path, "content": "changed\n"})
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "store.db")
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	if err := s.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: cliFixtureIdentity(), TxnID: id, HostID: "fixture.invalid", RuleID: "fixture", Transactional: true, Phase: "applying", Cursor: 0, CreatedAt: time.Now().UTC(),
		Intent: []api.Step{{Index: 0, Mechanism: "file_content", Params: api.Params{"path": path, "content": "changed\n"}}}}, []api.PreState{*pre}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The ssh stand-in runs the restoration write, then reports the
	// connection lost (exit 255), once. The write may follow the path
	// guard's shell prelude, so its printf may start any line; a printf
	// inside the prelude's own functions does not start a line.
	cut := filepath.Join(dir, "cut")
	if err := os.WriteFile(cut, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(dir, "ssh")
	body := "#!/bin/sh\n" + sshtest.MasterShell + "kensa_master \"$@\"\nfor arg do last=$arg; done\nkensa_unwrap\n" + cliProbeCase() +
		"case \"$last\" in \"printf \"*'" + path + "'*|*\"\nprintf '%s' \"*'" + path + "'*) if [ -e '" + cut + "' ]; then rm -f '" + cut + "'; sh -c \"$last\"; exit 255; fi;; esac\n" +
		"exec sh -c \"$last\"\n"
	if err := os.WriteFile(shim, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	t.Setenv("KENSA_NO_AGENT", "1")
	t.Setenv("KENSA_SIGNING_KEY", "")
	oldErr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	errC := make(chan string)
	go func() { b, _ := io.ReadAll(r); errC <- string(b) }()
	rerr := runRecover(ctx, dbPath, []string{"--host=fixture.invalid"})
	_ = w.Close()
	os.Stderr = oldErr
	stderr := <-errC
	if _, err := os.Stat(cut); !os.IsNotExist(err) {
		t.Fatalf("the connection was not cut: %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "before\n" {
		t.Fatalf("the restoration write did not run before the cut: %q %v", b, err)
	}
	if rerr == nil || !strings.Contains(stderr, "the restoration of steps [0] may or may not have run") {
		t.Fatalf("the cut is not reported: err=%v stderr=%q", rerr, stderr)
	}
	if strings.Contains(stderr, "was not restored") {
		t.Fatalf("a step whose restoration completion was lost is reported as not restored: %q", stderr)
	}
}

// kensa rollback --txn of a finished transaction is refused while another
// transaction on its host is unfinished: the refusal names that one and
// the plain recover that finishes it, and the host is unchanged.
//
// @spec recovery-replay
// @ac AC-29
func TestAManualRollbackRefusalNamesTheHostsUnfinishedTransaction(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-29")
	dir := t.TempDir()
	ctx := context.Background()
	dbPath := filepath.Join(dir, "store.db")
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	target := uuid.New()
	// The target's journal records the machine the stand-in answers as, so
	// the rollback's identity check passes and the refusal is the host's.
	if err := s.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: cliFixtureIdentity(), TxnID: target, HostID: "fixture.invalid", RuleID: "fixture", CreatedAt: now}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.PersistResult(ctx, &api.TransactionResult{TransactionID: target, Status: api.StatusCommitted, StartedAt: now, FinishedAt: now,
		Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: target, HostID: "fixture.invalid", RuleID: "fixture", Decision: api.StatusCommitted, StartedAt: now, FinishedAt: now, Signature: []byte{}}}); err != nil {
		t.Fatal(err)
	}
	// An interrupted transaction prepared after the target.
	holder := uuid.New()
	if err := s.PrepareTransaction(ctx, api.JournalEntry{TxnID: holder, HostID: "fixture.invalid", RuleID: "fixture", Transactional: true, Phase: "applying", CreatedAt: now}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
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
	code, _, stderr := runCLIAll(t, "--db="+dbPath, "rollback", "--host=fixture.invalid", "--txn="+target.String())
	if code == 0 {
		t.Fatalf("the rollback was not refused: %q", stderr)
	}
	for _, want := range []string{"manual rollback refused", "the host has an unfinished transaction", "transaction " + holder.String() + " has no recorded outcome: it is still running, or it was interrupted", "plain kensa --db " + shellWord(dbPath) + " recover --host fixture.invalid"} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("the refusal does not say %q: %q", want, stderr)
		}
	}
}
