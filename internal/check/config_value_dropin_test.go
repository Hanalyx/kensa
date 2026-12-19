package check

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// pwqParams is a pwquality-style check rooted in a fixture directory: base
// file root/pwquality.conf, drop-ins in root/pwquality.conf.d.
func pwqParams(root string, extra api.Params) api.Params {
	return withParams(api.Params{
		"path":       filepath.Join(root, "pwquality.conf"),
		"dropin_dir": filepath.Join(root, "pwquality.conf.d"),
		"key":        "minlen", "expected": "14", "comparator": ">=",
	}, extra)
}

var libpwqualityOrder = api.Params{"read_order": "dropins_first", "match": "last"}

// TestConfigValueDropinsFirst pins libpwquality's precedence: drop-ins first in
// byte order of their names, pwquality.conf last, the last value winning. The
// test this replaces pinned the inverse order (base file, then drop-ins),
// under which a drop-in passed that pwquality.conf overrode.
//
// @spec check-config-value-precedence
// @ac AC-02
func TestConfigValueDropinsFirst(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"base overrides a compliant drop-in", map[string]string{"pwquality.conf": "minlen = 8", "pwquality.conf.d/50.conf": "minlen = 14"}, "fail"},
		{"compliant base overrides a drop-in", map[string]string{"pwquality.conf": "minlen = 14", "pwquality.conf.d/50.conf": "minlen = 8"}, "pass"},
		{"later drop-in wins (non-compliant)", map[string]string{"pwquality.conf": "", "pwquality.conf.d/10.conf": "minlen = 14", "pwquality.conf.d/90.conf": "minlen = 8"}, "fail"},
		{"later drop-in wins (compliant)", map[string]string{"pwquality.conf": "", "pwquality.conf.d/10.conf": "minlen = 8", "pwquality.conf.d/90.conf": "minlen = 14"}, "pass"},
		{"byte order puts A.conf before a.conf", map[string]string{"pwquality.conf": "", "pwquality.conf.d/A.conf": "minlen = 14", "pwquality.conf.d/a.conf": "minlen = 8"}, "fail"},
	}
	for _, tc := range cases {
		t.Run("check-config-value-precedence/AC-02/"+tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, tc.files)
			got, detail := outcome(t, &shellTransport{}, pwqParams(root, libpwqualityOrder))
			if got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
}

// TestConfigValueBaseFirst covers read_order base_first: a drop-in overrides
// the base file.
//
// @spec check-config-value-precedence
// @ac AC-03
func TestConfigValueBaseFirst(t *testing.T) {
	order := api.Params{"read_order": "base_first", "match": "last"}
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"drop-in overrides a compliant base", map[string]string{"pwquality.conf": "minlen = 14", "pwquality.conf.d/50.conf": "minlen = 8"}, "fail"},
		{"compliant drop-in overrides the base", map[string]string{"pwquality.conf": "minlen = 8", "pwquality.conf.d/50.conf": "minlen = 14"}, "pass"},
	}
	for _, tc := range cases {
		t.Run("check-config-value-precedence/AC-03/"+tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, tc.files)
			got, detail := outcome(t, &shellTransport{}, pwqParams(root, order))
			if got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
}

// TestConfigValueDropinEntries covers which drop-in directory entries are
// read: names ending in ".conf", hidden names included, regular files only.
// A subdirectory or a dangling link is skipped, as libpwquality skips it; a
// FIFO, a socket, or a link to one gives ERROR, since libpwquality would
// open it (and blocks on a FIFO) while the check can't read it.
//
// @spec check-config-value-precedence
// @ac AC-09
func TestConfigValueDropinEntries(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"a .rpmsave file is not read", map[string]string{"pwquality.conf.d/cis.conf.rpmsave": "minlen = 14"}, "fail"},
		{"a hidden .conf file is read, in byte order", map[string]string{"pwquality.conf.d/-a.conf": "minlen = 14", "pwquality.conf.d/.b.conf": "minlen = 8"}, "fail"},
		{"a name with .conf twice is not read", map[string]string{"pwquality.conf.d/10.conf": "minlen = 14", "pwquality.conf.d/x.conf.conf": "minlen = 8"}, "pass"},
		{"a subdirectory is skipped", map[string]string{"pwquality.conf.d/50.conf": "minlen = 14", "pwquality.conf.d/60.conf": fxDir}, "pass"},
		// As root a dangling link is skipped; as another user it may point
		// where only the scan can't reach, so it is a denied read.
		{"a dangling link", map[string]string{"pwquality.conf.d/50.conf": "minlen = 14", "pwquality.conf.d/70.conf": fxDangling}, rootOr("pass", "error")},
		{"a FIFO gives ERROR", map[string]string{"pwquality.conf.d/50.conf": "minlen = 14", "pwquality.conf.d/90-f.conf": fxFIFO}, "error"},
		{"a socket gives ERROR", map[string]string{"pwquality.conf.d/50.conf": "minlen = 14", "pwquality.conf.d/90-s.conf": fxSocket}, "error"},
		{"a link to a FIFO gives ERROR", map[string]string{"pwquality.conf.d/50.conf": "minlen = 14", "pwquality.conf.d/90-l.conf": fxToFIFO}, "error"},
	}
	for _, tc := range cases {
		t.Run("check-config-value-precedence/AC-09/"+tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, tc.files)
			got, detail := outcome(t, &shellTransport{}, pwqParams(root, libpwqualityOrder))
			if got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
}

// TestConfigValueAbsentSources covers C-03's absent case: an absent file or
// directory is an answer, not a failed read.
//
// @spec check-config-value-precedence
// @ac AC-12
func TestConfigValueAbsentSources(t *testing.T) {
	t.Run("check-config-value-precedence/AC-12/nothing anywhere fails", func(t *testing.T) {
		root := t.TempDir()
		if got, detail := outcome(t, &shellTransport{}, pwqParams(root, libpwqualityOrder)); got != "fail" {
			t.Errorf("got %s, want fail; detail=%q", got, detail)
		}
	})
	t.Run("check-config-value-precedence/AC-12/absent base beside a compliant drop-in passes", func(t *testing.T) {
		root := t.TempDir()
		writeFixture(t, root, map[string]string{"pwquality.conf.d/50.conf": "minlen = 14"})
		if got, detail := outcome(t, &shellTransport{}, pwqParams(root, libpwqualityOrder)); got != "pass" {
			t.Errorf("got %s, want pass; detail=%q", got, detail)
		}
	})
	t.Run("check-config-value-precedence/AC-12/absent single file fails", func(t *testing.T) {
		root := t.TempDir()
		p := api.Params{"path": filepath.Join(root, "missing", "x.conf"), "key": "minlen", "expected": "14"}
		if got, detail := outcome(t, &shellTransport{}, p); got != "fail" {
			t.Errorf("got %s, want fail; detail=%q", got, detail)
		}
	})
}

// TestConfigValueDeniedSourcesReal makes each source unreadable for real. It
// needs a non-root scan identity, since root reads every file, so it skips
// as root and carries no acceptance annotation; TestConfigValueDeniedOutput
// covers the same outcome under every identity.
func TestConfigValueDeniedSourcesReal(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file; needs a non-root identity")
	}
	cases := []struct {
		name   string
		files  map[string]string
		chmod  string
		params func(root string) api.Params
	}{
		{"unreadable base beside a compliant drop-in", map[string]string{"pwquality.conf": "minlen = 14", "pwquality.conf.d/50.conf": "minlen = 14"}, "pwquality.conf", nil},
		{"unreadable drop-in beside a compliant base", map[string]string{"pwquality.conf": "minlen = 14", "pwquality.conf.d/50.conf": "minlen = 8"}, "pwquality.conf.d/50.conf", nil},
		{"unsearchable drop-in directory", map[string]string{"pwquality.conf": "minlen = 14", "pwquality.conf.d/50.conf": "minlen = 8"}, "pwquality.conf.d", nil},
		{"single file under an unsearchable directory", map[string]string{"locked/x.conf": "minlen = 14"}, "locked", func(root string) api.Params {
			return api.Params{"path": filepath.Join(root, "locked", "x.conf"), "key": "minlen", "expected": "14"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, tc.files)
			locked := filepath.Join(root, tc.chmod)
			if err := os.Chmod(locked, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
			params := pwqParams(root, libpwqualityOrder)
			if tc.params != nil {
				params = tc.params(root)
			}
			// A foreign-language shell must not matter: no error text is read.
			t.Setenv("LANG", "de_DE.UTF-8")
			t.Setenv("LC_ALL", "de_DE.UTF-8")
			got, detail := outcome(t, &shellTransport{}, params)
			if got != "error" || !strings.Contains(detail, "read denied") {
				t.Errorf("got %s, want error (read denied); detail=%q", got, detail)
			}
		})
	}
}

// TestConfigValueDeniedOutput feeds the reader's denied marker for each kind
// of source and checks the outcome is ERROR even when another source holds a
// compliant value.
//
// @spec check-config-value-precedence
// @ac AC-10
func TestConfigValueDeniedOutput(t *testing.T) {
	cases := map[string]string{
		"denied base":        "!O /d\n!F /d/50.conf\n1:minlen = 14\n!D /b\n!Z\n",
		"denied drop-in":     "!O /d\n!D /d/50.conf\n!B /b\n1:minlen = 14\n!Z\n",
		"denied directory":   "!D /d\n!B /b\n1:minlen = 14\n!Z\n",
		"denied parent path": "!D /b\n!Z\n",
	}
	params := api.Params{"path": "/b", "dropin_dir": "/d", "key": "minlen", "expected": "14", "comparator": ">=", "read_order": "dropins_first", "match": "last"}
	for name, out := range cases {
		t.Run("check-config-value-precedence/AC-10/"+name, func(t *testing.T) {
			tr := &cannedTransport{res: api.CommandResult{Stdout: out}}
			if got, detail := outcome(t, tr, params); got != "error" {
				t.Errorf("got %s, want error; detail=%q", got, detail)
			}
		})
	}
}

// cannedTransport answers every command with one result.
type cannedTransport struct {
	res  api.CommandResult
	cmds []string
}

func (c *cannedTransport) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	c.cmds = append(c.cmds, cmd)
	r := c.res
	return &r, nil
}
func (c *cannedTransport) Put(context.Context, string, string, os.FileMode) error { return nil }
func (c *cannedTransport) Get(context.Context, string, string) error              { return nil }
func (c *cannedTransport) ControlChannelSensitive() bool                          { return false }
func (c *cannedTransport) Close() error                                           { return nil }

// rootOr is the outcome a case wants when the test runs as root, or else.
func rootOr(root, other string) string {
	if os.Getuid() == 0 {
		return root
	}
	return other
}
