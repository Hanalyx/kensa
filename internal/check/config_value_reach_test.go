package check

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// TestConfigValueLinkOutOfReach covers a drop-in link whose target the scan
// can't reach. test -e is false for it, as for a dangling link, but the
// program reads it as root. A scan that isn't root gives ERROR, never a skip
// that would judge only the other sources.
//
// @spec check-config-value-precedence
// @ac AC-09
func TestConfigValueLinkOutOfReach(t *testing.T) {
	t.Run("check-config-value-precedence/AC-09/a link into an unsearchable directory", func(t *testing.T) {
		root := t.TempDir()
		writeFixture(t, root, map[string]string{
			"pwquality.conf":         "minlen = 14",
			"private/weak.conf":      "minlen = 8",
			"pwquality.conf.d/.keep": "",
		})
		if err := os.Symlink(filepath.Join(root, "private", "weak.conf"), filepath.Join(root, "pwquality.conf.d", "90.conf")); err != nil {
			t.Fatal(err)
		}
		private := filepath.Join(root, "private")
		if err := os.Chmod(private, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(private, 0o755) })
		// As root the link is followed (minlen 8 is read first, and the base
		// 14 read last wins); as another user the target is out of reach.
		want := rootOr("pass", "error")
		got, detail := outcome(t, &shellTransport{}, pwqParams(root, libpwqualityOrder))
		if got != want {
			t.Errorf("got %s, want %s; detail=%q", got, want, detail)
		}
	})
}

// TestConfigValueBaseNonregular covers base_nonregular. With skip, a
// directory or a dangling link in place of the base file is skipped and the
// drop-ins still apply, as libpwquality does; a FIFO there still gives
// ERROR. Without it (error, the default) any non-regular base gives ERROR.
//
// @spec check-config-value-precedence
// @ac AC-27
func TestConfigValueBaseNonregular(t *testing.T) {
	for _, tc := range []struct {
		name string
		base string
		skip bool
		want string
	}{
		{"skip: directory base, compliant drop-in", fxDir, true, "pass"},
		{"skip: dangling base, compliant drop-in", fxDangling, true, rootOr("pass", "error")},
		{"skip: FIFO base", fxFIFO, true, "error"},
		{"skip: socket base", fxSocket, true, "error"},
		{"default: directory base", fxDir, false, "error"},
		{"default: dangling base", fxDangling, false, "error"},
	} {
		t.Run("check-config-value-precedence/AC-27/"+tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, map[string]string{"pwquality.conf": tc.base, "pwquality.conf.d/50.conf": "minlen = 14"})
			extra := api.Params{"read_order": "dropins_first", "match": "last"}
			if tc.skip {
				extra["base_nonregular"] = "skip"
			}
			if got, detail := outcome(t, &shellTransport{}, pwqParams(root, extra)); got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
}

// TestConfigValueOtherWhitespace covers a vertical tab or form feed between a
// key and its value. libpwquality and pam_faillock (isspace) and chronyd take
// the line; auditd rejects it and stops parsing, dnf ignores it, and neither
// shadow nor PAM reads it from login.defs. Measured on EL8-10 and Ubuntu
// 22.04-26.04.
//
// @spec check-config-value-precedence
// @ac AC-26
func TestConfigValueOtherWhitespace(t *testing.T) {
	pwq := api.Params{"key": "minlen", "expected": "14", "comparator": ">=", "key_case": "insensitive", "delimiter_alternative": "whitespace", "inline_comment": "#"}
	faillock := api.Params{"key": "deny", "expected": "3", "comparator": "<=", "key_case": "sensitive", "delimiter_alternative": "whitespace", "inline_comment": "#", "match": "last"}
	auditd := api.Params{"key": "freq", "expected": "50", "key_case": "insensitive", "delimiter_alternative": "none", "match": "last"}
	dnf := api.Params{"key": "gpgcheck", "expected": "1", "section": "main", "key_case": "sensitive", "delimiter_alternative": "none", "match": "last"}
	chrony := api.Params{"key": "port", "expected": "0", "delimiter": " ", "key_case": "insensitive", "match": "last"}
	logindefs := api.Params{"key": "UMASK", "expected": "077", "key_case": "insensitive", "delimiter": "=", "delimiter_alternative": "whitespace", "inline_comment": "#", "match": "all", "canonical_delimiter": " "}
	for _, tc := range []struct {
		name, content string
		chk           api.Params
		want          string
	}{
		{"pwquality vertical tab", "minlen\v15", pwq, "pass"},
		{"pwquality form feed", "minlen\f15", pwq, "pass"},
		{"pwquality vertical tab around =", "minlen\v=\v15", pwq, "pass"},
		{"faillock vertical tab", "deny\v3", faillock, "pass"},
		{"faillock form feed around =", "deny\f=\f3", faillock, "pass"},
		{"auditd vertical tab around =", "freq\v=\v50", auditd, "fail"},
		{"dnf vertical tab around =", "[main]\ngpgcheck\v=\v1", dnf, "fail"},
		{"chrony vertical tab", "port\v0", chrony, "pass"},
		{"chrony form feed", "port\f0", chrony, "pass"},
		{"login.defs vertical tab only", "UMASK\v077", logindefs, "fail"},
	} {
		t.Run("check-config-value-precedence/AC-26/"+tc.name, func(t *testing.T) {
			p := oneFile(t, tc.content, tc.chk)
			if got, detail := outcome(t, &shellTransport{}, p); got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
}

// TestConfigValueDanglingAsRoot covers the root branch of the dangling-link
// rule with an id(1) on PATH that reports uid 0. A link is skipped only when
// its target is provably absent: not a link itself, under a nearest existing
// ancestor directory the shell can search. Anything else is a denied read.
//
// @spec check-config-value-precedence
// @ac AC-09
func TestConfigValueDanglingAsRoot(t *testing.T) {
	fake := t.TempDir()
	if err := os.WriteFile(filepath.Join(fake, "id"), []byte("#!/bin/sh\necho 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fake+":"+os.Getenv("PATH"))
	for _, tc := range []struct {
		name   string
		target func(root string) string // the link's target
		setup  func(t *testing.T, root string)
		want   string
	}{
		{"absent target in a searchable directory", func(root string) string { return filepath.Join(root, "nope.conf") }, nil, "pass"},
		{"absent target under a missing directory", func(root string) string { return filepath.Join(root, "missing", "deeper", "x.conf") }, nil, "pass"},
		{"relative absent target", func(string) string { return "../nope.conf" }, nil, "pass"},
		{"target is itself a dangling link", func(root string) string { return filepath.Join(root, "hop") }, func(t *testing.T, root string) {
			if err := os.Symlink(filepath.Join(root, "nowhere"), filepath.Join(root, "hop")); err != nil {
				t.Fatal(err)
			}
		}, "error"},
		{"target under an unsearchable directory", func(root string) string { return filepath.Join(root, "private", "weak.conf") }, func(t *testing.T, root string) {
			p := filepath.Join(root, "private")
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(p, "weak.conf"), []byte("minlen = 8\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(p, 0o755) })
		}, rootOr("fail", "error")},
	} {
		t.Run("check-config-value-precedence/AC-09/as root: "+tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, map[string]string{"pwquality.conf": "", "pwquality.conf.d/50.conf": "minlen = 14"})
			if tc.setup != nil {
				tc.setup(t, root)
			}
			if err := os.Symlink(tc.target(root), filepath.Join(root, "pwquality.conf.d", "90.conf")); err != nil {
				t.Fatal(err)
			}
			if got, detail := outcome(t, &shellTransport{}, pwqParams(root, libpwqualityOrder)); got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
}

// globOptionTransport runs the reader the way a login shell with glob
// options from its startup file would.
type globOptionTransport struct {
	shellTransport
	argv []string
}

func (g *globOptionTransport) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	c := exec.CommandContext(ctx, g.argv[0], append(g.argv[1:], cmd)...)
	out, err := c.Output()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return nil, err
		}
		code = ee.ExitCode()
	}
	return &api.CommandResult{ExitCode: code, Stdout: string(out)}, nil
}

// TestConfigValueLoginShellGlobOptions runs the reader under bash with
// failglob, and under sh with globbing turned off. Neither may skip a
// drop-in that the program reads.
//
// @spec check-config-value-precedence
// @ac AC-28
func TestConfigValueLoginShellGlobOptions(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Fatal("bash is required for this test")
	}
	baseFirst := api.Params{"read_order": "base_first", "match": "last"}
	for _, sh := range []struct {
		name string
		argv []string
	}{
		{"bash with failglob", []string{"bash", "-O", "failglob", "-c"}},
		{"sh with globbing off", []string{"/bin/sh", "-fc"}},
	} {
		for _, tc := range []struct {
			name   string
			files  map[string]string
			params api.Params
			want   string
		}{
			{"a weak drop-in after a compliant base", map[string]string{"pwquality.conf": "minlen = 14", "pwquality.conf.d/50.conf": "minlen = 8"}, baseFirst, "fail"},
			{"a weak hidden drop-in only", map[string]string{"pwquality.conf": "", "pwquality.conf.d/.b.conf": "minlen = 8"}, libpwqualityOrder, "fail"},
			{"a compliant drop-in only", map[string]string{"pwquality.conf": "", "pwquality.conf.d/50.conf": "minlen = 14"}, libpwqualityOrder, "pass"},
		} {
			t.Run("check-config-value-precedence/AC-28/"+sh.name+": "+tc.name, func(t *testing.T) {
				root := t.TempDir()
				writeFixture(t, root, tc.files)
				got, detail := outcome(t, &globOptionTransport{argv: sh.argv}, pwqParams(root, tc.params))
				if got != tc.want || (tc.want == "fail" && !strings.Contains(detail, `got "8"`)) {
					t.Errorf("got %s, want %s with the drop-in's value; detail=%q", got, tc.want, detail)
				}
			})
		}
	}
}

// TestConfigValueLoginShellIgnoreAndCase runs the reader under bash with
// GLOBIGNORE naming the drop-ins, and with nocasematch, nocaseglob, dotglob
// and nullglob on. The first would hide a weak drop-in; the second would
// read "a.DEFS", which libeconf does not read.
//
// @spec check-config-value-precedence
// @ac AC-28
func TestConfigValueLoginShellIgnoreAndCase(t *testing.T) {
	defs := api.Params{
		"key": "UMASK", "expected": "077", "key_case": "insensitive",
		"delimiter": "=", "delimiter_alternative": "whitespace", "inline_comment": "#",
		"match": "all", "canonical_delimiter": " ", "dropin_suffix": ".defs", "read_order": "base_first",
	}
	for _, tc := range []struct {
		name, setup, dropin, want string
	}{
		{"GLOBIGNORE naming the drop-ins", `GLOBIGNORE="$K/login.defs.d/*.defs"`, "50.defs", "fail"},
		{"case-blind matching", `shopt -s nocasematch nocaseglob dotglob nullglob`, "50.DEFS", "pass"},
	} {
		t.Run("check-config-value-precedence/AC-28/bash with "+tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, map[string]string{"login.defs": "UMASK 077", "login.defs.d/" + tc.dropin: "UMASK 022"})
			sh := &globOptionTransport{argv: []string{"env", "K=" + root, "bash", "-c", tc.setup + `; eval "$0"`}}
			p := withParams(defs, api.Params{"path": filepath.Join(root, "login.defs"), "dropin_dir": filepath.Join(root, "login.defs.d")})
			if got, detail := outcome(t, sh, p); got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
}
