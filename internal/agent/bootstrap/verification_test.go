package bootstrap

import (
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// TestEnsureAgentRequiresExecutable verifies that a successful installation
// alone cannot authorize dispatch to an unusable binary.
//
// @spec agent-bootstrap
// @ac AC-06
func TestEnsureAgentRequiresExecutable(t *testing.T) {
	local, digest := writeFixture(t, []byte("test agent"))
	tr := &queueFakeTransport{probeResults: []*api.CommandResult{{ExitCode: 1}, {ExitCode: 1}}}
	path, err := EnsureAgent(t.Context(), tr, local)
	if !tr.installCalled || len(tr.putHistory) != 1 || tr.probeCalls != 2 {
		t.Fatalf("expected one upload and install between two probes, got %v", tr.runHistory)
	}
	target := systemCacheDir + "/agent-" + digest
	if tr.runHistory[len(tr.runHistory)-1] != "test -x "+shellQuote(target) {
		t.Fatalf("final probe did not check the installed binary: %v", tr.runHistory)
	}
	if path != "" || err == nil || !strings.Contains(err.Error(), target) || !strings.Contains(err.Error(), "not executable") {
		t.Fatalf("expected refusal identifying the installed file, got path=%q err=%v", path, err)
	}
	t.Log("// @spec agent-bootstrap")
	t.Log("// @ac AC-06")
}
