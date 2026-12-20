// Internal tests for the sudo wrapping logic (lower-case, package-
// private) added for sudo-with-password support (`sudo -S`). The
// central invariant — the sudo password is NEVER interpolated into the
// command string (it rides stdin only) — is locked by TestSudoWrap.
package ssh

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/targetenv"
)

// cleanHead starts every command the transport sends; see
// transport-clean-environment C-02.
const cleanEnv = "/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin:/snap/bin "

const cleanHead = "exec " + cleanEnv

// @spec cli-sudo-password-flag
// @ac AC-01
// @ac AC-02
// @ac AC-03
func TestSudoWrap(t *testing.T) {
	const cmd = "cat /etc/shadow"
	const pw = "s3cr3t-sudo-pw"

	t.Run("cli-sudo-password-flag/AC-01", func(t *testing.T) {
		// sudo off → the command in a clean sh, no stdin.
		wrapped, stdin := sudoWrap(cmd, false, "")
		if wrapped != cleanHead+"/bin/sh -c "+shellQuote("umask 022; "+cmd) {
			t.Errorf("sudo off should run the command in a clean sh; got %q", wrapped)
		}
		if stdin != "" {
			t.Errorf("sudo off should have no stdin payload; got %q", stdin)
		}
		// A password with sudo off must still not appear (Connect
		// rejects that combination, but sudoWrap must be safe too).
		wrapped, stdin = sudoWrap(cmd, false, pw)
		if strings.Contains(wrapped, pw) || stdin != "" {
			t.Errorf("sudo off must ignore the password entirely; wrapped=%q stdin=%q", wrapped, stdin)
		}
	})

	t.Run("cli-sudo-password-flag/AC-02", func(t *testing.T) {
		// sudo on, no password → `sudo -n`, started from a clean environment.
		wrapped, stdin := sudoWrap(cmd, true, "")
		if wrapped != cleanHead+"sudo -n "+cleanEnv+"/bin/sh -c "+shellQuote("umask 022; "+cmd) {
			t.Errorf("NOPASSWD path drifted; got %q", wrapped)
		}
		if stdin != "" {
			t.Errorf("NOPASSWD path must not feed stdin; got %q", stdin)
		}
	})

	t.Run("cli-sudo-password-flag/AC-03", func(t *testing.T) {
		// sudo on, with password → `sudo -S -p ''`, password on stdin.
		wrapped, stdin := sudoWrap(cmd, true, pw)
		if wrapped != cleanHead+"sudo -S -p '' "+cleanEnv+"/bin/sh -c "+shellQuote("umask 022; "+cmd) {
			t.Errorf("password path wrap drifted; got %q", wrapped)
		}
		// THE INVARIANT: the password must never appear in the command
		// string (argv / /proc / recorded evidence) — only on stdin.
		if strings.Contains(wrapped, pw) {
			t.Fatalf("SECURITY: sudo password leaked into the command string %q", wrapped)
		}
		if stdin != pw+"\n" {
			t.Errorf("stdin payload should be the password + newline; got %q", stdin)
		}
	})
}

// @spec cli-sudo-password-flag
// @ac AC-06
func TestSudoPasswordRejected(t *testing.T) {
	t.Run("cli-sudo-password-flag/AC-06", func(t *testing.T) {})
	yes := []string{
		"sudo: 1 incorrect password attempt",
		"Sorry, try again.",
		"sudo: 3 incorrect password attempts",
		"sudo: no password was provided",
	}
	for _, s := range yes {
		if !sudoPasswordRejected(s) {
			t.Errorf("expected sudoPasswordRejected(true) for %q", s)
		}
	}
	no := []string{
		"",
		"true",
		"sudo: user owadmin is not allowed to execute '/bin/true' as root",
		"bash: command not found",
	}
	for _, s := range no {
		if sudoPasswordRejected(s) {
			t.Errorf("expected sudoPasswordRejected(false) for %q", s)
		}
	}
}

// @spec cli-sudo-password-flag
// @ac AC-05
func TestConnect_SudoPasswordRequiresSudo(t *testing.T) {
	t.Log("// @spec cli-sudo-password-flag\n// @ac AC-05")
	// The guard fires before any connection attempt, so this is a
	// pure unit check with no network.
	_, err := Connect(context.Background(), Config{
		Host:         "unreachable.invalid",
		SudoPassword: "pw",
		Sudo:         false,
	})
	if err == nil {
		t.Fatal("expected error when SudoPassword is set without Sudo")
	}
	if !strings.Contains(err.Error(), "SudoPassword set without Sudo") {
		t.Errorf("error should explain the Sudo dependency; got %v", err)
	}
}

// The factory must forward the value to Connect's preflight guard, even
// when the caller forgot to enable sudo. No executable is available here.
//
// @spec cli-sudo-password-flag
// @ac AC-04
func TestFactoryForwardsSudoPassword(t *testing.T) {
	t.Log("// @spec cli-sudo-password-flag\n// @ac AC-04")
	t.Setenv("PATH", t.TempDir())
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	_, err := (Factory{}).Connect(t.Context(), api.HostConfig{Hostname: "unused.invalid", SudoPassword: "test-only"})
	if err == nil || !strings.Contains(err.Error(), "SudoPassword set without Sudo") {
		t.Fatalf("factory did not reach the sudo configuration guard: %v", err)
	}
}

// remoteScript returns the script a wrapped remote command runs: the
// sudo-off form of sudoWrap with its quoting undone. A test that fakes the
// ssh client reads the script through it.
func remoteScript(t *testing.T, arg string) string {
	t.Helper()
	if !strings.HasPrefix(arg, cleanHead+"/bin/sh -c ") {
		t.Fatalf("remote command is not in the clean form: %q", arg)
	}
	script, ok := targetenv.Unwrap(arg)
	if !ok {
		t.Fatalf("remote script is not in the clean form: %q", arg)
	}
	return script
}

// SudoArgument, which the file_permissions budget tests measure commands
// with, is the longest form the transport sends.
//
// @spec transport-clean-environment
// @ac AC-04
func TestSudoArgumentIsTheLongestForm(t *testing.T) {
	for _, c := range []string{"true", "a'b", strings.Repeat("'x", 500)} {
		t.Run("transport-clean-environment/AC-04/"+c[:min(len(c), 6)], func(t *testing.T) {
			off, _ := sudoWrap(c, false, "")
			n, _ := sudoWrap(c, true, "")
			pw, _ := sudoWrap(c, true, "p")
			got := len(SudoArgument(c))
			if got != targetenv.ArgumentLength(c) || got < len(off) || got < len(n) || got < len(pw) {
				t.Errorf("SudoArgument length %d; ArgumentLength %d; forms %d %d %d", got, targetenv.ArgumentLength(c), len(off), len(n), len(pw))
			}
		})
	}
}

// @spec agent-bootstrap
// @ac AC-15
func TestLoginCommandDoesNotElevate(t *testing.T) {
	fakeSSH(t, `for arg do :; done
printf '%s\n' "$arg"
if read -r line; then echo unexpected-stdin; fi
exit 0`)
	for _, pw := range []string{"", testPW} {
		tr := &Transport{cfg: Config{Host: "unused.invalid", User: "login", Sudo: true, SudoPassword: pw}, socketPath: "test-socket"}
		res, err := tr.RunAsLogin(t.Context(), "true")
		if err != nil || res.Stdout != targetenv.Remote("true", false, false) {
			t.Fatalf("login command %+v %v", res, err)
		}
		res, err = tr.Run(t.Context(), "true")
		if err != nil || !strings.HasPrefix(res.Stdout, targetenv.Remote("true", true, pw != "")) {
			t.Fatalf("elevated command %+v %v", res, err)
		}
	}
}
