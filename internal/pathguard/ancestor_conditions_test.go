package pathguard

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// ownerShim fakes stat -c %u: the given directories report a user's uid and
// every other existing path reports root, so each ancestor condition can be
// met alone, and the test runs the same as a user or as root.
func ownerShim(t *testing.T, userOwned ...string) string {
	t.Helper()
	realStat, err := exec.LookPath("stat")
	if err != nil {
		t.Skip("stat not found")
	}
	cases := "''"
	if len(userOwned) > 0 {
		cases = strings.Join(userOwned, "|")
	}
	bin := t.TempDir()
	script := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = -c ] && [ \"$2\" = %%u ]; then case \"$3\" in %s) echo 1000; exit 0;; esac; %s -c %%u \"$3\" >/dev/null || exit 1; echo 0; exit 0; fi\nexec %s \"$@\"\n",
		cases, realStat, realStat)
	if err := os.WriteFile(filepath.Join(bin, "stat"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"readlink", "grep", "cut", "tr"} {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("%s not found", name)
		}
		if err := os.Symlink(p, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	return bin
}

// Each ancestor condition refuses on its own. A root-owned parent link in a
// root-owned directory whose target sits under a user-owned directory is
// refused, and so is a root-owned parent link to a root-owned target that sits
// in a user-owned directory. The same layouts with no user-owned directory
// pass.
// @spec handler-file-permissions
// @ac AC-14
func TestLeaf_EachAncestorConditionRefusesAlone(t *testing.T) {
	t.Run("handler-file-permissions/AC-14", func(t *testing.T) {})
	// The temporary directories take the umask; set every one the guard
	// walks so only the shim decides the result.
	fs := t.TempDir()
	if err := os.Chmod(fs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(fs), 0o755); err != nil {
		t.Fatal(err)
	}
	mkdir := func(p string) string {
		t.Helper()
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	link := func(target, at string) string {
		t.Helper()
		if err := os.Symlink(target, at); err != nil {
			t.Fatal(err)
		}
		return at
	}

	// The link's directory is root-owned; its target's parent is not.
	etc := mkdir(filepath.Join(fs, "etc"))
	targetParent := mkdir(filepath.Join(fs, "users"))
	target := mkdir(filepath.Join(targetParent, "lib"))
	toUserTree := link(target, filepath.Join(etc, "lib"))
	wantRefused(t, run(t, ownerShim(t, targetParent), Leaf(filepath.Join(toUserTree, "x"))),
		"the link's target sits under a user-owned directory")
	wantPassed(t, run(t, ownerShim(t), Leaf(filepath.Join(toUserTree, "x"))))

	// The link's directory is user-owned; its target and the target's
	// ancestors are root-owned.
	linkDir := mkdir(filepath.Join(fs, "home"))
	rootTarget := mkdir(filepath.Join(fs, "share"))
	inUserDir := link(rootTarget, filepath.Join(linkDir, "lib"))
	wantRefused(t, run(t, ownerShim(t, linkDir), Leaf(filepath.Join(inUserDir, "x"))),
		"the link sits in a user-owned directory")
	wantPassed(t, run(t, ownerShim(t), Leaf(filepath.Join(inUserDir, "x"))))
}
