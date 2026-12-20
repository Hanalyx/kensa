package check

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// oneFile writes content to root/x.conf and returns the check params for it.
func oneFile(t *testing.T, content string, extra api.Params) api.Params {
	t.Helper()
	root := t.TempDir()
	writeFixture(t, root, map[string]string{"x.conf": content})
	return withParams(api.Params{"path": filepath.Join(root, "x.conf")}, extra)
}

// TestConfigValueInvalidDefinition covers C-01: each invalid combination is
// an ERROR at scan time, before any command runs. The rule validator rejects
// the same definitions (TestValidateConfigValuePrecedence in internal/rule).
//
// @spec check-config-value-precedence
// @ac AC-01
func TestConfigValueInvalidDefinition(t *testing.T) {
	base := api.Params{"path": "/etc/x.conf", "key": "k", "expected": "1"}
	cases := map[string]api.Params{
		"dropin_dir alone":                    {"dropin_dir": "/etc/x.conf.d"},
		"dropin_dir without match":            {"dropin_dir": "/etc/x.conf.d", "read_order": "dropins_first"},
		"dropin_dir without read_order":       {"dropin_dir": "/etc/x.conf.d", "match": "last"},
		"read_order without dropin_dir":       {"read_order": "base_first"},
		"scan_pattern with dropin_dir":        {"dropin_dir": "/etc/x.conf.d", "read_order": "dropins_first", "match": "last", "scan_pattern": "conf"},
		"match outside its set":               {"match": "final"},
		"key_case outside its set":            {"key_case": "upper"},
		"inline_comment outside its set":      {"inline_comment": ";"},
		"delimiter_alternative outside set":   {"delimiter_alternative": "tab"},
		"section holding ]":                   {"section": "ma]in"},
		"key holding a newline":               {"key": "minlen\nretry"},
		"key holding a tab":                   {"key": "min\tlen"},
		"base_nonregular outside its set":     {"base_nonregular": "ignore"},
		"line_rules outside its set":          {"line_rules": "sshd"},
		"line_rules auditd with match first":  {"line_rules": "auditd"},
		"line_rules ini without section":      {"line_rules": "ini", "match": "last"},
		"relative path":                       {"path": "etc/x.conf"},
		"dropin_suffix without dropin_dir":    {"dropin_suffix": ".defs"},
		"dropin_suffix outside its set":       {"dropin_dir": "/etc/x.d", "read_order": "base_first", "match": "all", "canonical_delimiter": " ", "dropin_suffix": ".txt"},
		"match all without canonical":         {"match": "all"},
		"canonical_delimiter outside set":     {"match": "all", "canonical_delimiter": ":"},
		"canonical_delimiter without all":     {"match": "last", "canonical_delimiter": " "},
		"match all with empty expected":       {"match": "all", "canonical_delimiter": " ", "expected": ""},
		"reader outside its set":              {"reader": "journald"},
		"value_case outside its set":          {"value_case": "upper"},
		"comparator in with an empty value":   {"comparator": "in", "expected": "a||b"},
		"reader systemd outside /etc/systemd": {"reader": "systemd", "section": "Journal", "match": "last", "delimiter_alternative": "none"},
		"reader systemd without section":      {"path": "/etc/systemd/x.conf", "reader": "systemd", "match": "last", "delimiter_alternative": "none"},
		"reader systemd without match last":   {"path": "/etc/systemd/x.conf", "reader": "systemd", "section": "Journal", "delimiter_alternative": "none"},
		"reader systemd without none":         {"path": "/etc/systemd/x.conf", "reader": "systemd", "section": "Journal", "match": "last"},
		"reader systemd with key_case":        {"path": "/etc/systemd/x.conf", "reader": "systemd", "section": "Journal", "match": "last", "delimiter_alternative": "none", "key_case": "insensitive"},
		"reader systemd with dropin_dir":      {"path": "/etc/systemd/x.conf", "reader": "systemd", "section": "Journal", "match": "last", "delimiter_alternative": "none", "dropin_dir": "/etc/x.d", "read_order": "base_first"},
		"value_min not a whole number":        {"value_min": "one"},
	}
	for name, extra := range cases {
		t.Run("check-config-value-precedence/AC-01/"+name, func(t *testing.T) {
			p := withParams(base, extra)
			if name != "relative path" && len(ConfigValueParamProblems(p)) == 0 {
				t.Errorf("ConfigValueParamProblems found nothing for %v", extra)
			}
			tr := &cannedTransport{res: api.CommandResult{Stdout: "!Z\n"}}
			if got, detail := outcome(t, tr, p); got != "error" {
				t.Errorf("got %s, want error; detail=%q", got, detail)
			}
			if len(tr.cmds) != 0 {
				t.Errorf("an invalid definition ran %d command(s)", len(tr.cmds))
			}
		})
	}
}

// TestConfigValueMatchFirstLast covers match: first takes the first of
// duplicate lines, last the last.
//
// @spec check-config-value-precedence
// @ac AC-04
func TestConfigValueMatchFirstLast(t *testing.T) {
	content := "space_left_action = email\nspace_left_action = ignore"
	for _, tc := range []struct{ match, want string }{{"first", "pass"}, {"last", "fail"}} {
		t.Run("check-config-value-precedence/AC-04/match "+tc.match, func(t *testing.T) {
			p := oneFile(t, content, api.Params{"key": "space_left_action", "expected": "email", "match": tc.match})
			if got, detail := outcome(t, &shellTransport{}, p); got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
}

// TestConfigValueKeyCase covers key_case.
//
// @spec check-config-value-precedence
// @ac AC-05
func TestConfigValueKeyCase(t *testing.T) {
	content := "minlen = 14\nMINLEN = 8"
	for _, tc := range []struct{ keyCase, want string }{{"insensitive", "fail"}, {"sensitive", "pass"}} {
		t.Run("check-config-value-precedence/AC-05/key_case "+tc.keyCase, func(t *testing.T) {
			p := oneFile(t, content, api.Params{"key": "minlen", "expected": "14", "match": "last", "key_case": tc.keyCase})
			if got, detail := outcome(t, &shellTransport{}, p); got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
	t.Run("check-config-value-precedence/AC-05/insensitive strips the key for a whitespace delimiter", func(t *testing.T) {
		p := oneFile(t, "PASS_MAX_DAYS 60", api.Params{"key": "pass_max_days", "expected": "60", "delimiter": " ", "key_case": "insensitive"})
		if got, detail := outcome(t, &shellTransport{}, p); got != "pass" {
			t.Errorf("got %s, want pass; detail=%q", got, detail)
		}
	})
}

// TestConfigValueSection covers section: only key lines inside the declared
// section count.
//
// @spec check-config-value-precedence
// @ac AC-06
func TestConfigValueSection(t *testing.T) {
	cases := []struct{ name, content, want string }{
		{"main compliant, repo not", "[main]\ngpgcheck=1\n[repo]\ngpgcheck=0", "pass"},
		{"main not compliant, repo compliant", "[main]\ngpgcheck=0\n[repo]\ngpgcheck=1", "fail"},
		{"key before any section", "gpgcheck=1\n[main]\nbest=True", "fail"},
	}
	for _, tc := range cases {
		t.Run("check-config-value-precedence/AC-06/"+tc.name, func(t *testing.T) {
			p := oneFile(t, tc.content, api.Params{"key": "gpgcheck", "expected": "1", "match": "last", "section": "main"})
			if got, detail := outcome(t, &shellTransport{}, p); got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
	t.Run("check-config-value-precedence/AC-06/a section ends at the end of its file", func(t *testing.T) {
		root := t.TempDir()
		writeFixture(t, root, map[string]string{"b.conf": "[main]\ngpgcheck=1", "b.conf.d/50.conf": "gpgcheck=0"})
		p := api.Params{"path": filepath.Join(root, "b.conf"), "dropin_dir": filepath.Join(root, "b.conf.d"),
			"read_order": "base_first", "match": "last", "key": "gpgcheck", "expected": "1", "section": "main"}
		if got, detail := outcome(t, &shellTransport{}, p); got != "pass" {
			t.Errorf("got %s, want pass; detail=%q", got, detail)
		}
	})
}

// TestConfigValueInlineComment covers inline_comment "#".
//
// @spec check-config-value-precedence
// @ac AC-07
func TestConfigValueInlineComment(t *testing.T) {
	cases := []struct{ content, want string }{
		{"minlen = 14 # site policy", "pass"},
		{"minlen = 8 # was 14", "fail"},
	}
	for _, tc := range cases {
		t.Run("check-config-value-precedence/AC-07/"+tc.content, func(t *testing.T) {
			p := oneFile(t, tc.content, api.Params{"key": "minlen", "expected": "14", "comparator": ">=", "inline_comment": "#"})
			if got, detail := outcome(t, &shellTransport{}, p); got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
}

// TestConfigValueDelimiterAlternative covers delimiter_alternative.
//
// @spec check-config-value-precedence
// @ac AC-08
func TestConfigValueDelimiterAlternative(t *testing.T) {
	cases := []struct {
		name    string
		alt     string
		content string
		match   string
		want    string
	}{
		{"whitespace accepts key value", "whitespace", "minlen 14", "", "pass"},
		{"whitespace accepts key=value", "whitespace", "minlen=14", "", "pass"},
		{"whitespace refuses key: value", "whitespace", "minlen: 14", "", "fail"},
		{"none refuses key: value", "none", "minlen: 14", "", "fail"},
		{"the default accepts key: value", "", "minlen: 14", "", "pass"},
		{"whitespace sees a later key value line", "whitespace", "minlen = 14\nminlen 8", "last", "fail"},
		{"whitespace does not take a longer key", "whitespace", "minlenx 14", "", "fail"},
	}
	for _, tc := range cases {
		t.Run("check-config-value-precedence/AC-08/"+tc.name, func(t *testing.T) {
			extra := api.Params{"key": "minlen", "expected": "14", "comparator": ">="}
			if tc.alt != "" {
				extra["delimiter_alternative"] = tc.alt
			}
			if tc.match != "" {
				extra["match"] = tc.match
			}
			if got, detail := outcome(t, &shellTransport{}, oneFile(t, tc.content, extra)); got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
}

// TestConfigValueFailedRead covers C-03's failed reads.
//
// @spec check-config-value-precedence
// @ac AC-11
func TestConfigValueFailedRead(t *testing.T) {
	params := api.Params{"path": "/b", "key": "minlen", "expected": "14"}
	canned := map[string]api.CommandResult{
		"grep exit above 1":         {Stdout: "!B /b\n!E /b\n!Z\n"},
		"non-zero reader exit":      {ExitCode: 1, Stdout: "!B /b\n1:minlen = 14\n!Z\n"},
		"output with no end marker": {Stdout: "!B /b\n1:minlen = 14\n"},
		"an unknown line":           {Stdout: "!B /b\nminlen = 14\n!Z\n"},
		"content before any file":   {Stdout: "1:minlen = 14\n!Z\n"},
		"output after the marker":   {Stdout: "!B /b\n1:minlen = 14\n!Z\n!B /c\n"},
	}
	for name, res := range canned {
		t.Run("check-config-value-precedence/AC-11/"+name, func(t *testing.T) {
			if got, detail := outcome(t, &cannedTransport{res: res}, params); got != "error" {
				t.Errorf("got %s, want error; detail=%q", got, detail)
			}
		})
	}
	t.Run("check-config-value-precedence/AC-11/base file is a directory", func(t *testing.T) {
		root := t.TempDir()
		writeFixture(t, root, map[string]string{"x.conf": fxDir})
		p := api.Params{"path": filepath.Join(root, "x.conf"), "key": "minlen", "expected": "14"}
		if got, detail := outcome(t, &shellTransport{}, p); got != "error" {
			t.Errorf("got %s, want error; detail=%q", got, detail)
		}
	})
}

// TestConfigValueReaderQuoting covers C-04: every value reaches the shell
// quoted, the command runs under LC_ALL=C, and the key matches literally.
//
// @spec check-config-value-precedence
// @ac AC-13
func TestConfigValueReaderQuoting(t *testing.T) {
	t.Run("check-config-value-precedence/AC-13/metacharacters run nothing", func(t *testing.T) {
		root := t.TempDir()
		marker := filepath.Join(root, "pwned")
		for _, p := range []api.Params{
			{"path": filepath.Join(root, "x.conf"), "key": "$(touch " + marker + ")", "expected": "1"},
			{"path": filepath.Join(root, "x'; touch "+marker+"; '.conf"), "key": "k", "expected": "1"},
			{"path": filepath.Join(root, "x.conf"), "key": "k", "expected": "1", "section": "s'$(touch " + marker + ")"},
			{"path": filepath.Join(root, "x.conf"), "dropin_dir": filepath.Join(root, "d`touch "+marker+"`"),
				"read_order": "dropins_first", "match": "last", "key": "k", "expected": "1"},
		} {
			tr := &shellTransport{}
			outcome(t, tr, p)
			if len(tr.cmds) != 1 || !strings.HasPrefix(tr.cmds[0], "LC_ALL=C; export LC_ALL\n") {
				t.Errorf("reader command must start with LC_ALL=C; got %q", tr.cmds)
			}
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatal("a shell metacharacter in a parameter ran a command")
		}
	})
	t.Run("check-config-value-precedence/AC-13/regular expression characters match literally", func(t *testing.T) {
		if got, _ := outcome(t, &shellTransport{}, oneFile(t, "abc 1", api.Params{"key": "a.c", "expected": "1", "delimiter": " "})); got != "fail" {
			t.Errorf(`key "a.c" matched line "abc 1"`)
		}
		if got, d := outcome(t, &shellTransport{}, oneFile(t, "* hard core 0", api.Params{"key": "* hard core", "expected": "0", "delimiter": " "})); got != "pass" {
			t.Errorf(`key "* hard core" did not match itself: %s %q`, got, d)
		}
	})
}

// TestConfigValueUndeclaredReading covers C-05: a rule that declares none of
// the new parameters selects the same line as before.
//
// @spec check-config-value-precedence
// @ac AC-14
func TestConfigValueUndeclaredReading(t *testing.T) {
	cases := []struct {
		name    string
		content string
		extra   api.Params
		want    string
	}{
		{"first match wins", "PermitRootLogin no\nPermitRootLogin yes", api.Params{"delimiter": " "}, "pass"},
		{"keys are case-sensitive", "permitrootlogin no", nil, "fail"},
		{"a colon is accepted", "PermitRootLogin: no", nil, "pass"},
		{"a commented line does not count", "# PermitRootLogin no", nil, "fail"},
	}
	for _, tc := range cases {
		t.Run("check-config-value-precedence/AC-14/"+tc.name, func(t *testing.T) {
			p := oneFile(t, tc.content, withParams(api.Params{"key": "PermitRootLogin", "expected": "no"}, tc.extra))
			if got, detail := outcome(t, &shellTransport{}, p); got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
}

// TestConfigValueBareKey covers a bare-key check through the same reader.
//
// @spec check-config-value-precedence
// @ac AC-15
func TestConfigValueBareKey(t *testing.T) {
	order := api.Params{"key": "enforce_for_root", "expected": "", "inline_comment": "#", "read_order": "dropins_first", "match": "last"}
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"present with a trailing comment", map[string]string{"pwquality.conf.d/50.conf": "enforce_for_root # CIS"}, "pass"},
		{"only in a file the program does not read", map[string]string{"pwquality.conf.d/50.conf.rpmsave": "enforce_for_root"}, "fail"},
	}
	for _, tc := range cases {
		t.Run("check-config-value-precedence/AC-15/"+tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, tc.files)
			if got, detail := outcome(t, &shellTransport{}, pwqParams(root, order)); got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
	t.Run("check-config-value-precedence/AC-15/a denied source is an error", func(t *testing.T) {
		params := withParams(api.Params{"path": "/b", "dropin_dir": "/d"}, order)
		tr := &cannedTransport{res: api.CommandResult{Stdout: "!O /d\n!F /d/50.conf\n1:enforce_for_root\n!D /b\n!Z\n"}}
		if got, detail := outcome(t, tr, params); got != "error" {
			t.Errorf("got %s, want error; detail=%q", got, detail)
		}
	})
}

// TestConfigValueMatchAll covers C-12: match all decides by the first rule
// that applies, in order. Each case names the rule that must decide it, and
// the detail proves that rule decided: a case that fell through to a later
// rule would give a different outcome or a different reason.
//
// @spec check-config-value-precedence
// @ac AC-23
func TestConfigValueMatchAll(t *testing.T) {
	const unreadable = "\x00unreadable"
	chk := api.Params{
		"key": "UMASK", "expected": "077", "key_case": "insensitive",
		"delimiter": "=", "delimiter_alternative": "whitespace", "inline_comment": "#",
		"match": "all", "canonical_delimiter": " ", "dropin_suffix": ".defs", "read_order": "base_first",
	}
	// want is the outcome and a detail fragment only that rule produces.
	byRule := map[int]struct{ want, detail string }{
		1: {"error", "check config_value: read "},
		2: {"fail", "on every line"},
		3: {"fail", "one-word line"},
		4: {"fail", "that shadow reads"},
		5: {"fail", "no canonical line"},
		6: {"pass", "holds a canonical line"},
	}
	const absent = "\x00absent"
	cases := []struct {
		name    string
		rule    int
		base    string
		dropins map[string]string
	}{
		{"unreadable drop-in beside a compliant base", 1, "UMASK 077", map[string]string{"50.defs": unreadable}},
		{"unreadable drop-in beside a non-compliant base", 1, "UMASK 022", map[string]string{"50.defs": unreadable}},
		{"dangling drop-in link beside a compliant base", 1, "UMASK 077", map[string]string{"50.defs": fxDangling}},
		{"later canonical line non-compliant", 2, "UMASK 077\nUMASK 022", nil},
		{"earlier canonical line non-compliant", 2, "UMASK 022\nUMASK 077", nil},
		{"lower-case line non-compliant", 2, "UMASK 077\numask 022", nil},
		{"equals line non-compliant", 2, "UMASK 077\nUMASK=022", nil},
		{"commented-value line non-compliant", 2, "UMASK 077\nUMASK 022 # x", nil},
		{"drop-in line non-compliant", 2, "UMASK 077", map[string]string{"50.defs": "UMASK 022"}},
		{"a word after the key line", 3, "UMASK 077\nJUNKKEY", nil},
		{"the bare key after the key line", 3, "UMASK 077\nUMASK", nil},
		{"a word in a drop-in", 3, "UMASK 077", map[string]string{"50.defs": "UMASK 077\nJUNKKEY"}},
		{"only line uses equals", 3, "UMASK=077", nil},
		{"later line has an inline comment", 4, "UMASK 077\nUMASK 077 # STIG", nil},
		{"later line has an equals sign", 4, "UMASK 077\nUMASK = 077", nil},
		{"only line has an inline comment", 4, "UMASK 077 # x", nil},
		{"only line lower-case", 5, "umask 077", nil},
		{"compliant line only in a drop-in", 5, "", map[string]string{"50.defs": "UMASK 077"}},
		{"key only in a comment", 5, "# UMASK 077", nil},
		{"base file absent", 5, absent, nil},
		{"one canonical line", 6, "UMASK 077", nil},
		{"canonical line with surrounding blanks and a tab", 6, "  UMASK\t077  ", nil},
		{"canonical line among compliant loose lines", 6, "umask 077\nUMASK 077", map[string]string{"50.defs": "UMASK = 077 # x"}},
	}
	seen := map[int]bool{}
	for _, tc := range cases {
		seen[tc.rule] = true
		t.Run(fmt.Sprintf("check-config-value-precedence/AC-23/rule %d/%s", tc.rule, tc.name), func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{}
			if tc.base != absent {
				files["login.defs"] = tc.base
			}
			var locked []string
			for name, content := range tc.dropins {
				rel := filepath.Join("login.defs.d", name)
				if content == unreadable {
					// Root reads a mode 0000 file, so as root the drop-in is
					// a FIFO instead: a failed read, which rule 1 also covers.
					if os.Geteuid() == 0 {
						content = fxFIFO
					} else {
						content = "UMASK 077"
						locked = append(locked, filepath.Join(root, rel))
					}
				}
				files[rel] = content
			}
			if len(tc.dropins) == 0 {
				files["login.defs.d"] = fxDir
			}
			writeFixture(t, root, files)
			for _, p := range locked {
				if err := os.Chmod(p, 0); err != nil {
					t.Fatal(err)
				}
			}
			p := withParams(chk, api.Params{"path": filepath.Join(root, "login.defs"), "dropin_dir": filepath.Join(root, "login.defs.d")})
			want := byRule[tc.rule]
			got, detail := outcome(t, &shellTransport{}, p)
			if got != want.want || !strings.Contains(detail, want.detail) {
				t.Errorf("got %s (%q), want %s with %q", got, detail, want.want, want.detail)
			}
		})
	}
	for r := range byRule {
		if !seen[r] {
			t.Errorf("rule %d has no case", r)
		}
	}
}

// TestConfigValueDropinSuffix covers dropin_suffix: ".defs" reads *.defs,
// hidden names included, and skips *.conf; the default skips *.defs.
//
// @spec check-config-value-precedence
// @ac AC-24
func TestConfigValueDropinSuffix(t *testing.T) {
	for _, tc := range []struct {
		name, suffix, dropin, want string
	}{
		{"defs reads 50.defs", ".defs", "50.defs", "fail"},
		{"defs reads hidden .x.defs", ".defs", ".x.defs", "fail"},
		{"defs skips 50.conf", ".defs", "50.conf", "pass"},
		{"default skips 50.defs", "", "50.defs", "pass"},
	} {
		t.Run("check-config-value-precedence/AC-24/"+tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, map[string]string{"login.defs": "UMASK 027", "login.defs.d/" + tc.dropin: "UMASK 000"})
			p := api.Params{
				"path": filepath.Join(root, "login.defs"), "dropin_dir": filepath.Join(root, "login.defs.d"),
				"key": "UMASK", "expected": "027", "delimiter": " ", "read_order": "base_first", "match": "all", "canonical_delimiter": " ",
			}
			if tc.suffix != "" {
				p["dropin_suffix"] = tc.suffix
			}
			if got, detail := outcome(t, &shellTransport{}, p); got != tc.want {
				t.Errorf("got %s, want %s; detail=%q", got, tc.want, detail)
			}
		})
	}
}
