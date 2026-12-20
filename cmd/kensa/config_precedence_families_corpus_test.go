package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// programPrecedence is how one program reads one configuration file. A bare
// key (expected "") has no separator, so delimiter_alternative is skipped
// for it.
type programPrecedence struct {
	ac     string
	path   string
	params map[string]string
	min    int
}

var programPrecedences = []programPrecedence{
	{
		// auditd-config.c: strcasecmp keyword lookup, the later line
		// overwrites, "=" required, "#" only at the start of a line; get_line
		// skips an unterminated final line and, in audit 3, a long line.
		ac:   "AC-19",
		path: "/etc/audit/auditd.conf",
		params: map[string]string{
			"match":                 "last",
			"key_case":              "insensitive",
			"delimiter_alternative": "none",
			"line_rules":            "auditd",
		},
		min: 16,
	},
	{
		// faillock_config.c: "#" anywhere, "=" or whitespace, strcmp keys,
		// the later line overwrites.
		ac:   "AC-20",
		path: "/etc/security/faillock.conf",
		params: map[string]string{
			"match":                 "last",
			"key_case":              "sensitive",
			"inline_comment":        "#",
			"delimiter_alternative": "whitespace",
		},
		min: 7,
	},
	{
		// libdnf: [main] only, last value, case-sensitive keys, "=" only,
		// and an indented line continues the line before it.
		ac:   "AC-21",
		path: "/etc/dnf/dnf.conf",
		params: map[string]string{
			"section":               "main",
			"match":                 "last",
			"key_case":              "sensitive",
			"delimiter_alternative": "none",
			"line_rules":            "ini",
		},
		min: 5,
	},
	{
		// chrony conf.c: strcasecmp directives, the later line overwrites.
		ac:   "AC-22",
		path: "/etc/chrony.conf",
		params: map[string]string{
			"match":    "last",
			"key_case": "insensitive",
		},
		min: 1,
	},
}

// TestConfigPrecedenceFamilies checks every corpus config_value check on
// auditd.conf, faillock.conf, dnf.conf and chrony.conf declares that
// program's precedence.
//
// @spec check-config-value-precedence
// @ac AC-19
// @ac AC-20
// @ac AC-21
// @ac AC-22
func TestConfigPrecedenceFamilies(t *testing.T) {
	rules := loadCorpusRules(t)
	for _, fam := range programPrecedences {
		t.Run("check-config-value-precedence/"+fam.ac+"/"+filepath.Base(fam.path), func(t *testing.T) {
			found := 0
			for _, r := range rules {
				for i := range r.Implementations {
					walkChecks(r.Implementations[i].Check, func(c api.Check) {
						if c.Method != "config_value" || c.Params["path"] != fam.path {
							return
						}
						found++
						for k, want := range fam.params {
							if k == "delimiter_alternative" && c.Params["expected"] == "" {
								continue
							}
							if got, _ := c.Params[k].(string); got != want {
								t.Errorf("%s: config_value on %s has %s=%q, want %q", r.ID, fam.path, k, got, want)
							}
						}
					})
				}
			}
			if found < fam.min {
				t.Errorf("found %d config_value checks on %s, want at least %d", found, fam.path, fam.min)
			}
		})
	}
}

// TestChronyIncludeGuard runs each chrony.conf rule's command check against
// real files. It must fail only when the file has an include or confdir
// directive, in any case. A file it can't read is left to the config_value
// check, which reports ERROR; a FAIL here would turn that ERROR into FAIL.
//
// @spec check-config-value-precedence
// @ac AC-22
func TestChronyIncludeGuard(t *testing.T) {
	t.Run("check-config-value-precedence/AC-22/include-guard", func(t *testing.T) {
		guards := 0
		for _, r := range loadCorpusRules(t) {
			for i := range r.Implementations {
				reads := false
				var runs []string
				walkChecks(r.Implementations[i].Check, func(c api.Check) {
					switch c.Method {
					case "config_value":
						if c.Params["path"] == "/etc/chrony.conf" {
							reads = true
						}
					case "command":
						if run, _ := c.Params["run"].(string); strings.Contains(run, "/etc/chrony.conf") {
							runs = append(runs, run)
						}
					}
				})
				if !reads {
					continue
				}
				if len(runs) != 1 {
					t.Errorf("%s: want exactly one command check guarding /etc/chrony.conf, found %d", r.ID, len(runs))
					continue
				}
				guards++
				cases := []struct {
					name    string
					content *string
					pass    bool
				}{
					{"plain", strp("port 0\n"), true},
					{"include", strp("port 0\ninclude /etc/x.conf\n"), false},
					{"confdir", strp("confdir /etc/chrony/conf.d\nport 0\n"), false},
					{"upper-case", strp("port 0\n  INCLUDE /etc/x.conf\n"), false},
					{"comment", strp("port 0\n# include /etc/x.conf\n"), true},
					{"prefix-word", strp("port 0\nincludefile x\n"), true},
					// A file it can't read is the config_value check's ERROR to report.
					{"absent", nil, true},
				}
				for _, tc := range cases {
					dir := t.TempDir()
					f := filepath.Join(dir, "chrony.conf")
					if tc.content != nil {
						if err := os.WriteFile(f, []byte(*tc.content), 0o600); err != nil {
							t.Fatal(err)
						}
					}
					script := strings.ReplaceAll(runs[0], "/etc/chrony.conf", f)
					err := exec.Command("/bin/sh", "-c", script).Run()
					if got := err == nil; got != tc.pass {
						t.Errorf("%s: guard on %s: pass=%v, want %v (err %v)", r.ID, tc.name, got, tc.pass, err)
					}
				}
			}
		}
		if guards < 1 {
			t.Errorf("found %d chrony.conf guards, want at least 1", guards)
		}
	})
}

func strp(s string) *string { return &s }

// loginDefsCheck is the one check every login.defs rule has (C-11): every
// line any reader might take must comply, and the base file must hold a
// compliant line in the form every reader takes.
var loginDefsCheck = map[string]string{
	"dropin_dir":            "/etc/login.defs.d",
	"dropin_suffix":         ".defs",
	"read_order":            "base_first",
	"match":                 "all",
	"key_case":              "insensitive",
	"delimiter":             "=",
	"delimiter_alternative": "whitespace",
	"inline_comment":        "#",
	"canonical_delimiter":   " ",
}

// TestLoginDefsRulesCheckEveryReader checks every rule that reads
// /etc/login.defs with config_value has exactly the one check of C-11, as
// its whole check, not inside a composite.
//
// @spec check-config-value-precedence
// @ac AC-25
func TestLoginDefsRulesCheckEveryReader(t *testing.T) {
	t.Run("check-config-value-precedence/AC-25/login.defs", func(t *testing.T) {
		rulesFound := 0
		for _, r := range loadCorpusRules(t) {
			for i := range r.Implementations {
				top := r.Implementations[i].Check
				var found []api.Check
				walkChecks(top, func(c api.Check) {
					if c.Method == "config_value" && c.Params["path"] == "/etc/login.defs" {
						found = append(found, c)
					}
				})
				if len(found) == 0 {
					continue
				}
				rulesFound++
				if len(found) != 1 || len(top.Checks) != 0 || top.Method != "config_value" {
					t.Errorf("%s: want one login.defs config_value check as the whole check, got %d (composite=%v)", r.ID, len(found), len(top.Checks) != 0)
					continue
				}
				if !paramsMatch(found[0], loginDefsCheck) {
					t.Errorf("%s: login.defs check params %v, want %v", r.ID, found[0].Params, loginDefsCheck)
				}
			}
		}
		if rulesFound < 10 {
			t.Errorf("found %d rules reading login.defs, want at least 10", rulesFound)
		}
	})
}

// paramsMatch reports whether c holds every param in want with that value.
func paramsMatch(c api.Check, want map[string]string) bool {
	for k, v := range want {
		if got, _ := c.Params[k].(string); got != v {
			return false
		}
	}
	return true
}
