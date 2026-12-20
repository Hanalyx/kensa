package targetenv

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A login shell or a parent process with umask 077 must not reach a target
// script: env -i does not reset the umask, so every form sets 022 itself,
// and a directory the script creates is 0755.
//
// @spec transport-clean-environment
// @ac AC-08
func TestFormsSetUmask022(t *testing.T) {
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	dir := t.TempDir()
	script := func(name string) string {
		return "umask; mkdir -p " + Quote(filepath.Join(dir, name, "sub"))
	}
	run := func(t *testing.T, name string, argv []string) {
		t.Helper()
		out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		if got := strings.TrimSpace(string(out)); got != "0022" {
			t.Errorf("the script's umask is %q, want 0022", got)
		}
		for _, p := range []string{filepath.Join(dir, name), filepath.Join(dir, name, "sub")} {
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o755 {
				t.Errorf("%s has mode %o, want 755", p, fi.Mode().Perm())
			}
		}
	}
	t.Run("transport-clean-environment/AC-08/Argv", func(t *testing.T) {
		run(t, "argv", Argv(script("argv")))
	})
	t.Run("transport-clean-environment/AC-08/Remote through a login shell with umask 077", func(t *testing.T) {
		login := "umask 077; " + Remote(script("remote"), false, false)
		run(t, "remote", []string{"/bin/sh", "-c", login})
	})
}
