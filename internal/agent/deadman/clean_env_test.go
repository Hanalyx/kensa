package deadman

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A recovery command runs from a clean environment: what the agent process
// carries (an exported SHELLOPTS, a function, GLOBIGNORE) doesn't reach it.
//
// @spec transport-clean-environment
// @ac AC-03
func TestArmerRecoveryRunsInACleanEnvironment(t *testing.T) {
	t.Setenv("SHELLOPTS", "noglob")
	t.Setenv("BASH_FUNC_grep%%", "() { echo FUNC; }")
	t.Setenv("GLOBIGNORE", "*")
	t.Setenv("KENSA_AGENT_LEAK", "1")
	out := filepath.Join(t.TempDir(), "env")
	a := New()
	if _, err := a.ArmDeadman("txn-clean-env", 50*time.Millisecond, []string{"env > " + out}); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if b, err := os.ReadFile(out); err == nil && len(b) > 0 {
			got = b
			break
		}
	}
	t.Run("transport-clean-environment/AC-03/deadman recovery", func(t *testing.T) {
		if got == nil {
			t.Fatal("the recovery command did not run")
		}
		for _, bad := range []string{"SHELLOPTS=", "BASH_FUNC", "GLOBIGNORE=", "KENSA_AGENT_LEAK="} {
			if strings.Contains(string(got), bad) {
				t.Errorf("recovery environment has %q:\n%s", bad, got)
			}
		}
		if !strings.Contains(string(got), "PATH=/usr/sbin:/usr/bin:/sbin:/bin:") {
			t.Errorf("recovery PATH is not the fixed one:\n%s", got)
		}
	})
}
