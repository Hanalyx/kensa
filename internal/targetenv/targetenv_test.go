package targetenv

import (
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const env = "/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin:/snap/bin "

const head = "exec " + env

// @spec transport-clean-environment
// @ac AC-01
func TestRemoteForms(t *testing.T) {
	const script = "grep -c x '/etc/a b'"
	q := `'umask 022; grep -c x '\''/etc/a b'\'''`
	for _, tc := range []struct {
		name           string
		sudo, password bool
		want           string
	}{
		{"sudo off", false, false, head + "/bin/sh -c " + q},
		{"sudo on", true, false, head + "sudo -n " + env + "/bin/sh -c " + q},
		{"sudo with a password", true, true, head + "sudo -S -p '' " + env + "/bin/sh -c " + q},
	} {
		t.Run("transport-clean-environment/AC-01/"+tc.name, func(t *testing.T) {
			if got := Remote(script, tc.sudo, tc.password); got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
	t.Run("transport-clean-environment/AC-01/argv forms", func(t *testing.T) {
		want := []string{"/usr/bin/env", "-i", "PATH=" + Path, "/bin/sh", "-c", "umask 022; " + script}
		if got := Argv(script); strings.Join(got, "\x00") != strings.Join(want, "\x00") {
			t.Errorf("Argv = %q", got)
		}
		want = []string{"/usr/bin/env", "-i", "PATH=" + Path, "sudo", "-n", "/usr/bin/env", "-i", "PATH=" + Path, "/bin/sh", "-c", "umask 022; " + script}
		if got := SudoArgv(script); strings.Join(got, "\x00") != strings.Join(want, "\x00") {
			t.Errorf("SudoArgv = %q", got)
		}
	})
}

// Every byte from 0x01 to 0xff survives Quote and the remote form: a login
// shell parses the argument, execs env and sh, and the script prints back
// exactly what it was given.
//
// @spec transport-clean-environment
// @ac AC-01
func TestQuoteRoundTrip(t *testing.T) {
	var b strings.Builder
	for c := 1; c <= 0xff; c++ {
		b.WriteByte(byte(c))
	}
	payload := b.String()
	script := "printf '%s' " + Quote(payload)
	t.Run("transport-clean-environment/AC-01/every byte", func(t *testing.T) {
		out, err := exec.Command("/bin/sh", "-c", Remote(script, false, false)).Output()
		if err != nil {
			t.Fatal(err)
		}
		if string(out) != payload {
			t.Errorf("round trip changed the bytes: got %d bytes, want %d", len(out), len(payload))
		}
	})
}

// @spec transport-clean-environment
// @ac AC-04
func TestArgumentLength(t *testing.T) {
	for _, s := range []string{"", "true", "a'b'c", strings.Repeat("'", 1000), strings.Repeat("x", 4096)} {
		longest := 0
		for _, f := range [][2]bool{{false, false}, {true, false}, {true, true}} {
			if n := len(Remote(s, f[0], f[1])); n > longest {
				longest = n
			}
		}
		t.Run("transport-clean-environment/AC-04/"+strings.ReplaceAll(s[:min(len(s), 8)], "'", "q"), func(t *testing.T) {
			if got := ArgumentLength(s); got != longest {
				t.Errorf("ArgumentLength = %d, longest form is %d", got, longest)
			}
			if got, want := ArgumentLength(s), len(s)+3*strings.Count(s, "'")+len(Remote("", true, true)); got != want {
				t.Errorf("ArgumentLength = %d, want the fixed prefix plus quote growth %d", got, want)
			}
		})
	}
}

// @spec transport-clean-environment
// @ac AC-06
func TestRemoteKeepsStatusAndOutput(t *testing.T) {
	t.Run("transport-clean-environment/AC-06/exit 7 and both streams", func(t *testing.T) {
		c := exec.Command("/bin/sh", "-c", Remote("echo out; echo err >&2; exit 7", false, false))
		var stdout, stderr strings.Builder
		c.Stdout, c.Stderr = &stdout, &stderr
		err := c.Run()
		ee, ok := err.(*exec.ExitError)
		if !ok || ee.ExitCode() != 7 {
			t.Fatalf("err = %v, want exit 7", err)
		}
		if stdout.String() != "out\n" || stderr.String() != "err\n" {
			t.Errorf("stdout %q stderr %q", stdout.String(), stderr.String())
		}
	})
}

// hostileRC is what a login shell's startup file might set. BASH_ENV makes
// a non-interactive bash read it, as sshd's bash reads ~/.bashrc.
const hostileRC = `set -f -u -C
shopt -s failglob nullglob dotglob nocaseglob expand_aliases
GLOBIGNORE='*'
grep() { echo FUNC-grep; }
export -f grep
export SHELLOPTS BASHOPTS
alias ls='echo ALIAS-ls'
`

// probe reports the shell state a script sees.
const probe = `echo "opts=$-"
set -- /etc/host*; echo "glob=$1"
echo "grep=$(grep -c . /etc/hostname)"
env | LC_ALL=C sort | sed -n '/^PATH=/p;/^SHELLOPTS=/p;/^BASHOPTS=/p;/^BASH_FUNC/p;/^GLOBIGNORE=/p'
echo "vars=$(env | sed 's/=.*//' | LC_ALL=C sort | tr '\n' ' ')"
`

// runAsLogin runs arg the way sshd runs a command: bash -c arg, with the
// startup file rc read first.
func runAsLogin(t *testing.T, rc, arg string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "rc")
	if err := os.WriteFile(f, []byte(rc), 0o644); err != nil {
		t.Fatal(err)
	}
	c := exec.Command("bash", "-c", arg)
	c.Env = []string{"BASH_ENV=" + f, "PATH=/usr/bin:/bin"}
	out, _ := c.CombinedOutput()
	return string(out)
}

// A hostile startup file changes nothing the script sees through Remote.
// The same probe sent as-is, as the transport did before, sees the state.
//
// @spec transport-clean-environment
// @ac AC-02
func TestHostileLoginState(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Fatal("bash is required")
	}
	if _, err := os.Stat("/etc/hostname"); err != nil {
		t.Skip("needs /etc/hostname")
	}
	clean := runAsLogin(t, "", Remote(probe, false, false))
	t.Run("transport-clean-environment/AC-02/hostile rc, wrapped", func(t *testing.T) {
		if got := runAsLogin(t, hostileRC, Remote(probe, false, false)); got != clean {
			t.Errorf("hostile rc reached the script:\n%s\nclean:\n%s", got, clean)
		}
	})
	t.Run("transport-clean-environment/AC-02/clean probe sees defaults", func(t *testing.T) {
		for _, want := range []string{"glob=/etc/host", "grep=1", "PATH=" + Path} {
			if !strings.Contains(clean, want) {
				t.Errorf("clean probe lacks %q:\n%s", want, clean)
			}
		}
		for _, bad := range []string{"SHELLOPTS=", "BASHOPTS=", "BASH_FUNC", "GLOBIGNORE=", "FUNC-grep"} {
			if strings.Contains(clean, bad) {
				t.Errorf("clean probe has %q:\n%s", bad, clean)
			}
		}
	})
	t.Run("transport-clean-environment/AC-02/the old form leaks", func(t *testing.T) {
		if got := runAsLogin(t, hostileRC, probe); got == clean {
			t.Errorf("the probe sent as-is should see the hostile state; got the clean result")
		}
	})
}

// testSupport are the non-_test.go files allowed to call the test seams:
// the seams themselves and test-only helper packages.
var testSupport = map[string]bool{
	"internal/targetenv/targetenv.go":        true,
	"internal/pkgstate/pkgstatetest/stub.go": true,
}

// UseTestPath and UseTestEnv are test seams. Only _test.go files and the
// listed test-support files may call them.
//
// @spec transport-clean-environment
// @ac AC-05
func TestUseTestPathOnlyInTests(t *testing.T) {
	root := repoRoot(t)
	var bad []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "vendor" || strings.HasPrefix(d.Name(), ".")) && p != root {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if (strings.Contains(string(b), "UseTestPath(") || strings.Contains(string(b), "UseTestEnv(")) && !testSupport[filepath.ToSlash(rel)] {
			bad = append(bad, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(bad)
	t.Run("transport-clean-environment/AC-05/UseTestPath callers", func(t *testing.T) {
		if len(bad) > 0 {
			t.Errorf("non-test files call UseTestPath: %v", bad)
		}
	})
}

func repoRoot(t *testing.T) string {
	t.Helper()
	d, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(d, "go.mod")); err != nil {
		t.Fatalf("repo root not at %s", d)
	}
	return d
}

// @spec transport-clean-environment
// @ac AC-01
func TestUnwrap(t *testing.T) {
	for _, script := range []string{"true", "a 'b' c", "x='\\''", "printf '%s\\n' \"$HOME\""} {
		for _, f := range [][2]bool{{false, false}, {true, false}, {true, true}} {
			t.Run("transport-clean-environment/AC-01/unwrap "+script, func(t *testing.T) {
				if got, ok := Unwrap(Remote(script, f[0], f[1])); !ok || got != script {
					t.Errorf("Unwrap(Remote(%q)) = %q, %v", script, got, ok)
				}
			})
		}
	}
	t.Run("transport-clean-environment/AC-01/unwrap with a test variable", func(t *testing.T) {
		UseTestEnv(t, "K=a b\nc")
		if got, ok := Unwrap(Remote("echo 'x'", false, false)); !ok || got != "echo 'x'" {
			t.Errorf("got %q %v", got, ok)
		}
	})
	t.Run("transport-clean-environment/AC-01/not a remote form", func(t *testing.T) {
		if _, ok := Unwrap("echo x"); ok {
			t.Error("a bare command unwrapped")
		}
	})
}
