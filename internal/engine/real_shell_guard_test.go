package engine_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/targetid"
)

// The target-identity probe reads, and at PREPARE writes, /var/lib/kensa on
// the machine it reaches. A fixture in this package that runs commands on
// this machine's real shell must answer the probe itself (answerIdentityProbe
// or probeAnswerScript) and pass every command it is about to run through
// realShellMayRun (or guardScript, for a fake ssh script). A probe that
// reaches a guarded fixture's real shell anyway is refused, and the test
// binary fails. The target-identity tests' machine fixture is not guarded: it
// runs the real probe with every path moved under the test's temporary
// directory. The cmd/kensa and pkg/kensa tests have no such guard; their
// fixtures answer the probe themselves.

// probesOnRealShell holds every probe that reached a real-shell fixture.
var probesOnRealShell struct {
	sync.Mutex
	commands []string
}

// answerIdentityProbe answers the target-identity probe as
// engine.FakeTargetIdentity, and reports whether command was the probe.
func answerIdentityProbe(command string) (*api.CommandResult, bool) {
	if !strings.Contains(command, targetid.ProbeTag) {
		return nil, false
	}
	id := engine.FakeTargetIdentity
	return engine.FakeProbeResult(command, &id), true
}

// realShellMayRun reports whether command may run on this machine's real
// shell. It records a command that carries the identity probe and returns
// false; the caller then refuses to run it.
func realShellMayRun(command string) bool {
	if !strings.Contains(command, targetid.ProbeTag) {
		return true
	}
	probesOnRealShell.Lock()
	probesOnRealShell.commands = append(probesOnRealShell.commands, command)
	probesOnRealShell.Unlock()
	return false
}

// probeAnswerScript is a fragment for a fake ssh script whose command is
// in $command: it answers the identity probe as engine.FakeTargetIdentity.
func probeAnswerScript() string {
	answer := engine.FakeProbeResult(targetid.ProbeTag+" read", &engine.FakeTargetIdentity).Stdout
	if strings.ContainsAny(answer, "'") {
		panic("fixture probe answer needs quoting")
	}
	return "case \"$command\" in *'" + targetid.ProbeTag + "'*) printf '%s\\n' '" + answer + "'; exit 0;; esac\n"
}

// guardScript is a fragment for a fake ssh script whose command is in
// $command, placed just before the script runs it: a command that carries
// the identity probe is logged and refused, and the test fails.
func guardScript(t *testing.T, dir string) string {
	t.Helper()
	log := filepath.Join(dir, "probe-on-real-shell")
	if strings.ContainsAny(log, "'\"$`\\") {
		t.Skip("temporary path needs quoting: " + log)
	}
	t.Cleanup(func() {
		if b, err := os.ReadFile(log); err == nil && len(b) > 0 {
			t.Errorf("the target-identity probe reached this machine's real shell:\n%.300s", b)
		}
	})
	return "case \"$command\" in *'" + targetid.ProbeTag + "'*) printf '%s\\n' \"$command\" >> '" + log + "'; exit 97;; esac\n"
}

func TestMain(m *testing.M) {
	code := m.Run()
	probesOnRealShell.Lock()
	reached := probesOnRealShell.commands
	probesOnRealShell.Unlock()
	if len(reached) > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: the target-identity probe reached this machine's real shell %d time(s); first:\n%.300s\n", len(reached), reached[0])
		code = 1
	}
	os.Exit(code)
}
