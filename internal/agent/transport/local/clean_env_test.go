package local

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The local transport starts every script from a clean environment, so what
// the agent process carries doesn't reach it, and globbing works.
//
// @spec transport-clean-environment
// @ac AC-03
func TestRunStartsFromACleanEnvironment(t *testing.T) {
	t.Setenv("SHELLOPTS", "noglob")
	t.Setenv("BASHOPTS", "failglob")
	t.Setenv("BASH_FUNC_grep%%", "() { echo FUNC; }")
	t.Setenv("GLOBIGNORE", "*")
	t.Setenv("KENSA_AGENT_LEAK", "1")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.conf"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := New(WithSudo(false)).Run(context.Background(), "set -- "+dir+"/*.conf; echo \"glob=$1\"; echo \"grep=$(grep -c x "+dir+"/a.conf)\"; env")
	if err != nil {
		t.Fatal(err)
	}
	t.Run("transport-clean-environment/AC-03/local transport", func(t *testing.T) {
		for _, want := range []string{"glob=" + dir + "/a.conf", "grep=1", "PATH=/usr/sbin:/usr/bin:/sbin:/bin:"} {
			if !strings.Contains(res.Stdout, want) {
				t.Errorf("output lacks %q:\n%s", want, res.Stdout)
			}
		}
		for _, bad := range []string{"SHELLOPTS=", "BASHOPTS=", "BASH_FUNC", "GLOBIGNORE=", "KENSA_AGENT_LEAK="} {
			if strings.Contains(res.Stdout, bad) {
				t.Errorf("environment has %q:\n%s", bad, res.Stdout)
			}
		}
	})
}
