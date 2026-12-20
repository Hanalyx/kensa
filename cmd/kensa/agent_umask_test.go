package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The agent creates drop-in directories itself (os.MkdirAll). Started from
// a shell with umask 077, it must still create them 0755.
//
// @spec transport-clean-environment
// @ac AC-08
func TestAgentUmaskIs022(t *testing.T) {
	t.Log("// @spec transport-clean-environment\n// @ac AC-08")
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	setAgentUmask()
	d := filepath.Join(t.TempDir(), "sysctl.d", "sub")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Dir(d), d} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o755 {
			t.Errorf("%s has mode %o, want 755", p, fi.Mode().Perm())
		}
	}
}
