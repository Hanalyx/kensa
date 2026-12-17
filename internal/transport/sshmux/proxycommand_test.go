package sshmux

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

// ssh runs a ProxyCommand as `exec <command>` under the user's shell. The
// command must parse in a POSIX shell, print its reason, and fail; a command
// that does not parse still fails, but says nothing, so the operator would
// see no reason for the lost connection.
//
// @spec ssh-connection
// @ac AC-03
func TestNoDirectConnectionRunsAndSaysWhy(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-03")
	for _, shell := range []string{"sh", "bash"} {
		if _, err := exec.LookPath(shell); err != nil {
			continue
		}
		out, err := exec.Command(shell, "-c", "exec "+NoDirectConnection).CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 {
			t.Errorf("%s: exit %v, want 1: %s", shell, err, out)
		}
		for _, w := range []string{"kensa: the SSH control connection is gone or expired, or it refused this session", "does not open a direct connection"} {
			if !strings.Contains(string(out), w) {
				t.Errorf("%s: output %q lacks %q", shell, out, w)
			}
		}
	}
}
