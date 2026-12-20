package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/targetid"
	"github.com/Hanalyx/kensa/internal/transport/sshtest"
)

// In agent mode, a rollback refused on identity is refused before the
// agent's connection is opened: on a different machine, or with a token that
// is not the one the refusal printed, the agent is never copied or started,
// even when the agent's connection reaches that same machine.
//
// @spec target-identity
// @ac AC-03
// @ac AC-20
func TestCLIRollbackRefusedOnIdentityStartsNoAgent(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-03\n// @ac AC-20")
	ctx := context.Background()
	for _, mode := range []string{"txn", "start", "wrong-token"} {
		t.Run(mode, func(t *testing.T) {
			recorded, want := cliFixtureIdentity(), api.ErrTargetMismatch
			if mode == "wrong-token" {
				// No recorded identity: refused with a token, and a token
				// that is not that one is refused before the agent starts.
				recorded, want = nil, api.ErrTargetUnverified
			}
			dbPath, paths, ids, sessID := committedFixture(t, []*api.TargetIdentity{recorded}, mode == "start")
			dir := filepath.Dir(dbPath)
			before := storeRows(t, dbPath)
			args := []string{"--txn", ids[0].String()}
			switch mode {
			case "start":
				args = []string{"--start", sessID.String()}
			case "wrong-token":
				args = append(args, "--accept-target=kt1-00000000000000000000000000000000")
			}
			args = append(args, "--host", "fixture.invalid", "--user", "fixture", "--quiet")
			// Both connections reach the replacement machine.
			plainLog, agentLog := installSplitRoute(t, dir, replacementMachine(), replacementMachine())
			var err error
			_ = captureStderr(t, func() { err = runRollback(ctx, dbPath, args) })
			if !errors.Is(err, want) {
				t.Fatalf("a rollback on another machine was not refused on identity: %v", err)
			}
			if agentStarted(t, agentLog) {
				t.Fatal("the agent bootstrap ran on a machine the identity check refused")
			}
			noCommands(t, plainLog)
			expectFiles(t, paths, "changed")
			if after := storeRows(t, dbPath); after != before {
				t.Fatalf("the refusal changed the store:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
	}
}

// The command line's own identity read is not the last word: the engine
// reads the identity again on the connection that does the work. A target
// that matches the first read and has become another machine by the second
// is refused, and nothing runs on it.
//
// @spec target-identity
// @ac AC-03
func TestCLIRollbackTxnRechecksOnTheWorkingConnection(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-03")
	ctx := context.Background()
	dbPath, paths, ids, _ := committedFixture(t, []*api.TargetIdentity{cliFixtureIdentity()}, false)
	dir := filepath.Dir(dbPath)
	counter, log := filepath.Join(dir, "probes"), filepath.Join(dir, "commands.log")
	for _, p := range []string{counter, log} {
		if strings.ContainsAny(p, "'\"$`\\") {
			t.Skip("temporary path needs quoting: " + p)
		}
	}
	// The first identity read answers as the recorded machine, every later
	// one as the replacement. Every other command is logged and fails.
	probe := "case \"$last\" in *'" + targetid.ProbeTag + "'*)\n" +
		"n=$(cat '" + counter + "' 2>/dev/null || echo 0); n=$((n+1)); echo $n > '" + counter + "'\n" +
		"if [ \"$n\" -le 1 ]; then\n" + answer(engine.FakeTargetIdentity) + "else\n" + answer(replacementMachine()) + "fi\nexit 0;;\nesac\n"
	installShim(t, dir, "#!/bin/sh\n"+sshtest.MasterShell+"kensa_master \"$@\"\nfor arg do last=$arg; done\nkensa_unwrap\n"+
		probe+"printf '%s\\n' \"$last\" >> '"+log+"'\nexit 97\n")
	before := storeRows(t, dbPath)
	var err error
	_ = captureStderr(t, func() {
		err = runRollback(ctx, dbPath, []string{"--txn", ids[0].String(), "--host", "fixture.invalid", "--user", "fixture", "--quiet"})
	})
	if !errors.Is(err, api.ErrTargetMismatch) {
		t.Fatalf("a target that changed after the first read was not refused as a different machine: %v", err)
	}
	if b, rerr := os.ReadFile(counter); rerr != nil || strings.TrimSpace(string(b)) != "2" {
		t.Fatalf("want two identity reads, got %q (%v)", b, rerr)
	}
	noCommands(t, log)
	expectFiles(t, paths, "changed")
	if after := storeRows(t, dbPath); after != before {
		t.Fatalf("the refusal changed the store:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// answer is the shell that prints the probe answer of machine id.
func answer(id api.TargetIdentity) string {
	c := cliProbeCaseAs(id)
	i, j := strings.Index(c, "printf"), strings.Index(c, "; exit 0;;")
	return c[i:j] + "\n"
}
