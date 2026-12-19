package check

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// TestConfigValueSourceNames covers C-04's name guard: a drop-in name with a
// control character gives ERROR and nothing is read, even when it is built to
// forge a content or marker line. Other unusual names are read as usual.
//
// @spec check-config-value-precedence
// @ac AC-17
func TestConfigValueSourceNames(t *testing.T) {
	order := api.Params{"read_order": "dropins_first", "match": "last"}
	for _, tc := range []struct {
		name  string
		files map[string]string
		links map[string]string // link name -> target, relative to the .d dir
		base  string
		want  string
	}{
		// The base has no minlen; an empty drop-in whose name prints a forged
		// "1:minlen = 15" content line would pass without the guard.
		{name: "newline forges a content line", files: map[string]string{"a\n1:minlen = 15\n!O x.conf": ""}, want: "error"},
		{name: "newline forges an end marker", files: map[string]string{"a\n!Z\nb.conf": "minlen = 15"}, want: "error"},
		{name: "tab", files: map[string]string{"tab\there.conf": "minlen = 15"}, want: "error"},
		{name: "carriage return", files: map[string]string{"cr\rhere.conf": "minlen = 15"}, want: "error"},
		{name: "delete byte", files: map[string]string{"del\x7fhere.conf": "minlen = 15"}, want: "error"},
		{name: "spaces", files: map[string]string{"with space.conf": "minlen = 15"}, want: "pass"},
		{name: "glob characters", files: map[string]string{"*?[x].conf": "minlen = 15"}, want: "pass"},
		{name: "leading dash", files: map[string]string{"-n.conf": "minlen = 15"}, want: "pass"},
		{name: "symlink to a file", files: map[string]string{"../target": "minlen = 15"}, links: map[string]string{"link.conf": "../target"}, want: "pass"},
		{name: "symlink to a directory", files: map[string]string{"../tdir/x": ""}, links: map[string]string{"dir.conf": "../tdir"}, base: "minlen = 8", want: "fail"},
	} {
		t.Run("check-config-value-precedence/AC-17/"+tc.name, func(t *testing.T) {
			root := t.TempDir()
			d := filepath.Join(root, "pwquality.conf.d")
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "pwquality.conf"), []byte(tc.base+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			for name, content := range tc.files {
				p := filepath.Join(d, name)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(content+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			for name, target := range tc.links {
				if err := os.Symlink(target, filepath.Join(d, name)); err != nil {
					t.Fatal(err)
				}
			}
			if got, detail := outcome(t, &shellTransport{}, pwqParams(root, order)); got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
}

// TestConfigValueDelimiterClosedSet covers C-04's closed delimiter: any other
// value is an invalid definition, an ERROR before any command runs.
//
// @spec check-config-value-precedence
// @ac AC-18
func TestConfigValueDelimiterClosedSet(t *testing.T) {
	for _, d := range []string{"]|.*", "a", "=="} {
		t.Run("check-config-value-precedence/AC-18/delimiter "+d, func(t *testing.T) {
			p := api.Params{"path": "/etc/x.conf", "key": "k", "expected": "1", "delimiter": d}
			if len(ConfigValueParamProblems(p)) == 0 {
				t.Errorf("ConfigValueParamProblems accepted delimiter %q", d)
			}
			tr := &cannedTransport{res: api.CommandResult{Stdout: "!Z\n"}}
			if got, detail := outcome(t, tr, p); got != "error" {
				t.Errorf("got %s, want error; detail=%q", got, detail)
			}
			if len(tr.cmds) != 0 {
				t.Errorf("an invalid delimiter ran %d command(s)", len(tr.cmds))
			}
		})
	}
	for _, d := range []string{"=", " ", ":"} {
		t.Run("check-config-value-precedence/AC-18/accepted "+d, func(t *testing.T) {
			p := api.Params{"path": "/etc/x.conf", "key": "k", "expected": "1", "delimiter": d}
			if probs := ConfigValueParamProblems(p); len(probs) != 0 {
				t.Errorf("delimiter %q rejected: %v", d, probs)
			}
		})
	}
}
