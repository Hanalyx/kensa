package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// fxDevNull is fixture content for a symbolic link to /dev/null.
const fxDevNull = "\x00devnull"

// systemdTree points the reader at temporary roots named etc, run, usrlocal
// and usrlib under one directory, makes systemctl report version (empty for
// none) and the reading shell's uid 0, and writes files under the roots.
func systemdTree(t *testing.T, version string, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	saved, savedCmd := systemdRoots, systemdVersionCommand
	t.Cleanup(func() { systemdRoots, systemdVersionCommand = saved, savedCmd })
	systemdRoots = []string{filepath.Join(root, "etc"), filepath.Join(root, "run"), filepath.Join(root, "usrlocal"), filepath.Join(root, "usrlib")}
	systemdVersionCommand = "true"
	if version != "" {
		systemdVersionCommand = "echo 'systemd " + version + " (" + version + "-1)'"
	}
	fake := t.TempDir()
	if err := os.WriteFile(filepath.Join(fake, "id"), []byte("#!/bin/sh\necho 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fake+":"+os.Getenv("PATH"))
	plain := map[string]string{}
	for rel, content := range files {
		if content != fxDevNull {
			plain[rel] = content
			continue
		}
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/dev/null", p); err != nil {
			t.Fatal(err)
		}
	}
	writeFixture(t, root, plain)
	return root
}

func journaldCheck(extra api.Params) api.Params {
	return withParams(api.Params{
		"path": systemdRoots[0] + "/journald.conf", "reader": "systemd",
		"key": "Storage", "expected": "persistent", "section": "Journal",
		"match": "last", "delimiter_alternative": "none",
	}, extra)
}

// TestConfigValueSystemdReader covers reader systemd's files, order, masking
// and line reading, as measured on systemd 239 to 259 (C-13).
//
// @spec check-config-value-precedence
// @ac AC-33
func TestConfigValueSystemdReader(t *testing.T) {
	const (
		jV = "[Journal]\nStorage=volatile"
		jP = "[Journal]\nStorage=persistent"
	)
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"main file", map[string]string{"etc/journald.conf": jP}, "pass"},
		{"usr/lib drop-in after the main file", map[string]string{"usrlib/journald.conf.d/50.conf": jP}, "pass"},
		{"drop-ins sorted by name across roots", map[string]string{"etc/journald.conf.d/50.conf": jV, "usrlib/journald.conf.d/60.conf": jP}, "pass"},
		{"etc masks the same name", map[string]string{"etc/journald.conf.d/60.conf": jV, "usrlib/journald.conf.d/60.conf": jP}, "fail"},
		{"run masks the same name", map[string]string{"run/journald.conf.d/60.conf": jV, "usrlib/journald.conf.d/60.conf": jP}, "fail"},
		{"usr/local/lib drop-in", map[string]string{"usrlocal/journald.conf.d/70.conf": jP}, "pass"},
		{"link to /dev/null masks", map[string]string{"etc/journald.conf.d/60.conf": fxDevNull, "usrlib/journald.conf.d/60.conf": jP}, "fail"},
		{"directory masks", map[string]string{"etc/journald.conf.d/60.conf": fxDir, "usrlib/journald.conf.d/60.conf": jP}, "fail"},
		{"dangling link masks", map[string]string{"etc/journald.conf.d/60.conf": fxDangling, "usrlib/journald.conf.d/60.conf": jP}, "fail"},
		{"hidden name and other suffix skipped", map[string]string{"etc/journald.conf.d/.60.conf": jP, "etc/journald.conf.d/60.conf.bak": jP}, "fail"},
		{"drop-in without a header", map[string]string{"etc/journald.conf.d/60.conf": "Storage=persistent"}, "fail"},
		{"another section", map[string]string{"etc/journald.conf": "[Other]\nStorage=persistent"}, "fail"},
		{"key in another case", map[string]string{"etc/journald.conf": "[Journal]\nstorage=persistent"}, "fail"},
		{"header with blanks inside", map[string]string{"etc/journald.conf": "[ Journal ]\nStorage=persistent"}, "fail"},
		{"blanks around = and after the value", map[string]string{"etc/journald.conf": "[Journal]\nStorage = persistent  "}, "pass"},
		{"value in another case", map[string]string{"etc/journald.conf": "[Journal]\nStorage=PERSISTENT"}, "fail"},
		{"inline comment", map[string]string{"etc/journald.conf": "[Journal]\nStorage=persistent # x"}, "fail"},
		{"continued line", map[string]string{"etc/journald.conf": "[Journal]\nFoo=a \\\nStorage=persistent"}, "error"},
		{"header without ]", map[string]string{"etc/journald.conf": "[Journal\nStorage=persistent"}, "error"},
		{"last line wins", map[string]string{"etc/journald.conf": "[Journal]\nStorage=persistent\nStorage=volatile"}, "fail"},
	} {
		t.Run("check-config-value-precedence/AC-33/"+tc.name, func(t *testing.T) {
			files := map[string]string{"etc/journald.conf": jV}
			for k, v := range tc.files {
				files[k] = v
			}
			systemdTree(t, "257", files)
			got, detail := outcome(t, &shellTransport{}, journaldCheck(api.Params{"value_case": "sensitive"}))
			if got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
}

// TestConfigValueSystemdMainFile covers the main file systemd reads when
// /etc/systemd holds none (C-13).
//
// @spec check-config-value-precedence
// @ac AC-34
func TestConfigValueSystemdMainFile(t *testing.T) {
	const (
		jV = "[Journal]\nStorage=volatile"
		jP = "[Journal]\nStorage=persistent"
	)
	for _, tc := range []struct {
		name, version string
		files         map[string]string
		want, detail  string
	}{
		{"usr/lib main on 257", "257", map[string]string{"usrlib/journald.conf": jP}, "pass", ""},
		{"usr/lib main on 255", "255", map[string]string{"usrlib/journald.conf": jP}, "fail", "not found"},
		{"usr/lib main on 256", "256", map[string]string{"usrlib/journald.conf": jP}, "error", "not been measured"},
		{"usr/lib main, no version", "", map[string]string{"usrlib/journald.conf": jP}, "error", "not known"},
		{"run before usr/lib on 259", "259", map[string]string{"run/journald.conf": jV, "usrlib/journald.conf": jP}, "fail", "volatile"},
		{"etc main shadows usr/lib", "257", map[string]string{"etc/journald.conf": jV, "usrlib/journald.conf": jP}, "fail", "volatile"},
		{"etc main needs no version", "", map[string]string{"etc/journald.conf": jP, "usrlib/journald.conf": jV}, "pass", ""},
		{"no main file", "", nil, "fail", "not found"},
	} {
		t.Run("check-config-value-precedence/AC-34/"+tc.name, func(t *testing.T) {
			systemdTree(t, tc.version, tc.files)
			got, detail := outcome(t, &shellTransport{}, journaldCheck(nil))
			if got != tc.want || !strings.Contains(detail, tc.detail) {
				t.Errorf("got %s (%q), want %s with %q", got, detail, tc.want, tc.detail)
			}
		})
	}
}

// TestConfigValueValueCaseExecAndNonEmpty covers value_case, auditd's exec
// option and an empty expected value with "!=" (C-14, C-15, C-16).
//
// @spec check-config-value-precedence
// @ac AC-35
func TestConfigValueValueCaseExecAndNonEmpty(t *testing.T) {
	auditd := api.Params{
		"key": "a", "expected": "email|exec", "comparator": "in", "match": "last",
		"key_case": "insensitive", "delimiter_alternative": "none", "line_rules": "auditd",
	}
	url := api.Params{"key": "URL", "expected": "", "comparator": "!="}
	for _, tc := range []struct {
		name    string
		check   api.Params
		content string
		want    string
	}{
		{"case-insensitive by default", api.Params{"key": "m", "expected": "SHA512"}, "m = sha512", "pass"},
		{"value_case sensitive", api.Params{"key": "m", "expected": "SHA512", "value_case": "sensitive"}, "m = sha512", "fail"},
		{"in, exact case", api.Params{"key": "m", "expected": "SHA512|YESCRYPT", "comparator": "in", "value_case": "sensitive"}, "m = YESCRYPT", "pass"},
		{"auditd exec with a program", auditd, "a = exec /usr/local/bin/x", "pass"},
		{"auditd exec with two words after it", auditd, "a = exec /x y", "fail"},
		{"auditd value with a suffix", auditd, "a = emailx", "fail"},
		{"non-empty URL", url, "URL=https://logs.example:19532", "pass"},
		{"empty URL", url, "URL=", "fail"},
		{"no URL", url, "Other=1", "fail"},
	} {
		t.Run("check-config-value-precedence/AC-35/"+tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "x.conf")
			if err := os.WriteFile(p, []byte(tc.content+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			got, detail := outcome(t, &shellTransport{}, withParams(tc.check, api.Params{"path": p}))
			if got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
}

// TestConfigValueValueMin covers value_min: a value below it, or not a whole
// number, fails whatever the comparator says (C-19).
//
// @spec check-config-value-precedence
// @ac AC-37
func TestConfigValueValueMin(t *testing.T) {
	chk := api.Params{"key": "PASS_MAX_DAYS", "expected": "60", "comparator": "<=", "delimiter": " ", "value_min": "0"}
	for _, tc := range []struct{ value, want string }{
		{"-1", "fail"}, {"0", "pass"}, {"60", "pass"}, {"61", "fail"}, {"x", "fail"},
	} {
		t.Run("check-config-value-precedence/AC-37/PASS_MAX_DAYS "+tc.value, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "login.defs")
			if err := os.WriteFile(p, []byte("PASS_MAX_DAYS "+tc.value+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if got, detail := outcome(t, &shellTransport{}, withParams(chk, api.Params{"path": p})); got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
}
