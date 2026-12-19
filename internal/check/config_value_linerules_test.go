package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// auditdCheck is the shape of every corpus auditd.conf check.
var auditdCheck = api.Params{
	"key": "disk_full_action", "expected": "HALT", "match": "last",
	"key_case": "insensitive", "delimiter_alternative": "none", "line_rules": "auditd",
}

// TestConfigValueAuditdLines covers line_rules auditd. auditd skips a final
// line with no newline, and audit 3 skips a line of 159 bytes or more, which
// audit 4 reads (measured on audit 3.1.2, 3.1.5 and 4.2.1).
//
// @spec check-config-value-precedence
// @ac AC-29
func TestConfigValueAuditdLines(t *testing.T) {
	halt := func(n int) string { // a HALT line of n bytes
		return "disk_full_action = HALT" + strings.Repeat(" ", n-len("disk_full_action = HALT"))
	}
	for _, tc := range []struct {
		name, content, want, detail string
	}{
		{"last line ends with a newline", "disk_full_action = IGNORE\ndisk_full_action = HALT\n", "pass", ""},
		{"last line has no newline", "disk_full_action = IGNORE\ndisk_full_action = HALT", "fail", `got "IGNORE"`},
		{"only line has no newline", "disk_full_action = HALT", "fail", "not found"},
		{"no newline on a later line of another key", "disk_full_action = HALT\nflush = INCREMENTAL", "pass", ""},
		{"a line of 158 bytes", "disk_full_action = IGNORE\n" + halt(158) + "\n", "pass", ""},
		{"a line of 159 bytes", "disk_full_action = IGNORE\n" + halt(159) + "\n", "fail", "159 bytes"},
		{"a long earlier line", halt(200) + "\ndisk_full_action = HALT\n", "fail", "200 bytes"},
	} {
		t.Run("check-config-value-precedence/AC-29/"+tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "auditd.conf")
			if err := os.WriteFile(p, []byte(tc.content), 0o644); err != nil {
				t.Fatal(err)
			}
			got, detail := outcome(t, &shellTransport{}, withParams(auditdCheck, api.Params{"path": p}))
			if got != tc.want || !strings.Contains(detail, tc.detail) {
				t.Errorf("got %s (%q), want %s with %q", got, detail, tc.want, tc.detail)
			}
		})
	}
	t.Run("check-config-value-precedence/AC-29/without line_rules the unterminated line wins", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "auditd.conf")
		if err := os.WriteFile(p, []byte("disk_full_action = IGNORE\ndisk_full_action = HALT"), 0o644); err != nil {
			t.Fatal(err)
		}
		plain := withParams(auditdCheck, api.Params{"path": p})
		delete(plain, "line_rules")
		if got, detail := outcome(t, &shellTransport{}, plain); got != "pass" {
			t.Errorf("got %s (%q); the control should take the last line", got, detail)
		}
	})
}

// TestConfigValueDnfIndentedLine covers line_rules ini. libdnf appends an
// indented line to the line before it, which makes that value invalid, or
// refuses the file after a blank line or a header (measured on dnf 4.7, 4.14
// and 4.20). Any indented line inside the section gives ERROR.
//
// @spec check-config-value-precedence
// @ac AC-30
func TestConfigValueDnfIndentedLine(t *testing.T) {
	chk := api.Params{
		"key": "gpgcheck", "expected": "1", "section": "main", "match": "last",
		"key_case": "sensitive", "delimiter_alternative": "none", "line_rules": "ini",
	}
	for _, tc := range []struct{ name, content, want string }{
		{"plain", "[main]\ngpgcheck=1\nbest=False", "pass"},
		{"indented duplicate", "[main]\ngpgcheck=0\n  gpgcheck=1", "error"},
		{"tab-indented key after another key", "[main]\nbest=True\n\tgpgcheck=1", "error"},
		{"indented first line", "[main]\n  gpgcheck=1", "error"},
		{"indented comment after the key", "[main]\ngpgcheck=1\n  # note", "error"},
		{"indented word after a blank line", "[main]\ngpgcheck=1\n\n  junk", "error"},
		{"indented line in another section", "[main]\ngpgcheck=1\n[repo]\nname=x\n  more", "pass"},
	} {
		t.Run("check-config-value-precedence/AC-30/"+tc.name, func(t *testing.T) {
			got, detail := outcome(t, &shellTransport{}, oneFile(t, tc.content, chk))
			if got != tc.want {
				t.Errorf("got %s (%q), want %s", got, detail, tc.want)
			}
		})
	}
}

// TestConfigValueDefsDanglingLink covers the libeconf family: a dangling
// ".defs" drop-in makes EL10 shadow read no login.defs file at all, so it is
// a failed read even as root. libpwquality skips a dangling ".conf" link, so
// that rule is unchanged.
//
// @spec check-config-value-precedence
// @ac AC-31
func TestConfigValueDefsDanglingLink(t *testing.T) {
	fake := t.TempDir()
	if err := os.WriteFile(filepath.Join(fake, "id"), []byte("#!/bin/sh\necho 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fake+":"+os.Getenv("PATH"))
	defs := api.Params{
		"key": "UMASK", "expected": "077", "key_case": "insensitive",
		"delimiter": "=", "delimiter_alternative": "whitespace", "inline_comment": "#",
		"match": "all", "canonical_delimiter": " ", "dropin_suffix": ".defs", "read_order": "base_first",
	}
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"dangling .defs link", map[string]string{"login.defs": "UMASK 077", "login.defs.d/a.defs": fxDangling}, "error"},
		{"directory named .defs", map[string]string{"login.defs": "UMASK 077", "login.defs.d/a.defs": fxDir}, "pass"},
	} {
		t.Run("check-config-value-precedence/AC-31/as root: "+tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, tc.files)
			p := withParams(defs, api.Params{"path": filepath.Join(root, "login.defs"), "dropin_dir": filepath.Join(root, "login.defs.d")})
			if got, detail := outcome(t, &shellTransport{}, p); got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
	t.Run("check-config-value-precedence/AC-31/as root: dangling .conf link is still skipped", func(t *testing.T) {
		root := t.TempDir()
		writeFixture(t, root, map[string]string{"pwquality.conf": "", "pwquality.conf.d/50.conf": "minlen = 14", "pwquality.conf.d/90.conf": fxDangling})
		if got, detail := outcome(t, &shellTransport{}, pwqParams(root, libpwqualityOrder)); got != "pass" {
			t.Errorf("got %s, want pass; detail=%q", got, detail)
		}
	})
}
