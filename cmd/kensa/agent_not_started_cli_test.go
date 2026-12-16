package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
)

// In agent mode, recover decides from its first identity read whether to
// start the agent. When that read reaches another machine the agent is not
// started, and when the engine's own read then reaches the recorded
// machine, the entry is refused rather than restored through the shell
// handlers in the agent's place.
//
// @spec target-identity
// @ac AC-31
func TestCLIRecoverRefusesWhenAgentModeDidNotStartTheAgent(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-31")
	if !inFixtureOwner(t) {
		return
	}
	ctx := context.Background()
	dbPath, paths, _, _ := interruptedFixture(t, []*api.TargetIdentity{cliFixtureIdentity()}, false)
	dir := filepath.Dir(dbPath)
	recorded := newMarkRoute(t, dir, "a", engine.FakeTargetIdentity)
	recorded.mark(t, engine.FakeTargetIdentity.InstanceID)
	recorded.exec = true
	other := newMarkRoute(t, dir, "b", engine.FakeTargetIdentity)
	other.mark(t, otherMachine().InstanceID)
	// The first identity read reaches the other machine; every later
	// command, the engine's read included, reaches the recorded one.
	installCountedRoute(t, dir, other, 1, recorded, recorded)
	agent := installFakeAgent(t)

	var err error
	stderr := captureStderr(t, func() {
		err = runRecover(ctx, dbPath, []string{"--host", "fixture.invalid", "--user", "fixture"})
	})
	if err == nil || !strings.Contains(stderr+err.Error(), "agent mode was requested and the kensa agent was not started") {
		t.Fatalf("recover did not refuse for the agent that was not started: %v\n%s", err, stderr)
	}
	if opened, rollbacks := agent.counts(); opened != 0 || rollbacks != 0 {
		t.Fatalf("the agent was used: opened=%d rollbacks=%d", opened, rollbacks)
	}
	expectFiles(t, paths, "changed")
}
