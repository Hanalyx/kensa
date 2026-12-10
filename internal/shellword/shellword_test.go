package shellword

import (
	"os/exec"
	"testing"
)

// A quoted word reaches a POSIX shell as the one word it was.
//
// @spec pkg-held-host-integration
// @ac AC-12
func TestQuoteRoundTripsThroughAShell(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-12")
	for _, s := range []string{"/var/lib/openwatch/kensa/remediation.db", "a b", "it's", "$(x)`y`", "", "-n", "a\nb", "*"} {
		out, err := exec.Command("sh", "-c", "printf '%s' "+Quote(s)).Output()
		if err != nil || string(out) != s {
			t.Errorf("Quote(%q) = %s reads back as %q, %v", s, Quote(s), out, err)
		}
	}
	if Quote("/srv/kensa/results.db") != "/srv/kensa/results.db" {
		t.Error("a safe path is quoted")
	}
}
