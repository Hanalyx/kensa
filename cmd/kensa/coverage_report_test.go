// Tests for the C-045 `kensa coverage --framework` flow.
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/internal/coverage"
)

// makeCoverageCorpus writes a 3-rule directory:
//   - rule-a maps cis_rhel9 5.1.12 + nist_800_53 AC-1
//   - rule-b maps cis_rhel9 5.1.12 (same control as rule-a)
//   - rule-c maps nist_800_53 AC-2
//
// Uses the same minimal-rule shape as cmd/kensa/rule_flag_test.go's
// writeMinimalRule helper; that's the schema the parser actually
// accepts (rule_flag_test.go's lock would catch drift).
func makeCoverageCorpus(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	header := func(id string) string {
		return "id: " + id + `
title: Test rule
description: minimal rule
rationale: minimal rule
severity: low
category: system
tags: [test]

platforms:
  - family: rhel
    min_version: 8

implementations:
  - default: true
    check:
      method: command
      run: "true"
      expected_exit: 0

references:
`
	}
	rules := map[string]string{
		"rule-a.yml": header("rule-a") + `  cis:
    rhel9:
      section: "5.1.12"
  nist_800_53:
    - AC-1
`,
		"rule-b.yml": header("rule-b") + `  cis:
    rhel9:
      section: "5.1.12"
`,
		"rule-c.yml": header("rule-c") + `  nist_800_53:
    - AC-2
`,
	}
	for name, body := range rules {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

// @spec cli-framework-coverage
// @ac AC-01
// @ac AC-10
func TestRunCoverageReport_Basic(t *testing.T) {
	dir := makeCoverageCorpus(t)
	code, stdout, stderr := runCLIAll(t, "coverage", "--framework", "cis_rhel9", "--rules-dir", dir)
	t.Run("cli-framework-coverage/AC-01", func(t *testing.T) {
		if code != 0 || stderr != "" || !strings.Contains(stdout, "kensa coverage --framework cis_rhel9") || !strings.Contains(stdout, "5.1.12") {
			t.Fatalf("expected cis_rhel9 report with control 5.1.12, exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})
	t.Run("cli-framework-coverage/AC-10", func(t *testing.T) {
		for _, want := range []string{"rules referencing cis_rhel9: 2", "controls with rules:       1", "numerator only"} {
			if !strings.Contains(stdout, want) {
				t.Errorf("report missing %q: %s", want, stdout)
			}
		}
		code, help, stderr := runCLIAll(t, "coverage", "--help")
		if code != 0 || stderr != "" || !strings.Contains(strings.ToLower(help), "numerator only") {
			t.Fatalf("expected numerator-only disclaimer in help, exit %d, stdout %q, stderr %q", code, help, stderr)
		}
	})
}

// TestRunCoverageReport_UnknownFramework locks AC-02. The error
// message MUST list available frameworks so the operator can
// recover without a separate `kensa list frameworks` call.
// @spec cli-framework-coverage
// @ac AC-02
func TestRunCoverageReport_UnknownFramework(t *testing.T) {
	t.Log("// @spec cli-framework-coverage\n// @ac AC-02")
	dir := makeCoverageCorpus(t)
	exit, stdout, stderr := runCov(t, "coverage", "--framework", "bogus_v999", "--rules-dir", dir)
	if stdout != "" {
		t.Errorf("unexpected report %q", stdout)
	}
	if !strings.Contains(stderr, "cis_rhel9") || !strings.Contains(stderr, "nist_800_53") {
		t.Errorf("error message should list available frameworks; got:\n%s", stderr)
	}
	if !strings.Contains(stderr, "bogus_v999") {
		t.Errorf("error message should echo the bad framework; got:\n%s", stderr)
	}

	if exit != 2 {
		t.Errorf("unknown framework should exit 2; got %d", exit)
	}
}

// TestRunCoverageReport_BadFormat locks the format validation
// (caught zero coverage today; --format yaml silently fell back
// to text per peer review).
// @spec cli-framework-coverage
// @ac AC-13
func TestRunCoverageReport_BadFormat(t *testing.T) {
	t.Log("// @spec cli-framework-coverage\n// @ac AC-13")
	dir := makeCoverageCorpus(t)
	for _, format := range []string{"yaml", "JSON", ""} {
		code, out, stderr := runCov(t, "coverage", "--framework", "cis_rhel9", "--rules-dir", dir, "--format", format)
		if code != 2 || out != "" || !strings.Contains(stderr, "--format") || !strings.Contains(stderr, "'text' or 'json'") {
			t.Errorf("format %q: exit=%d stdout=%q stderr=%q", format, code, out, stderr)
		}
	}
}

// @spec cli-framework-coverage
// @ac AC-14
func TestRunCoverageReport_FullFlag(t *testing.T) {
	t.Log("// @spec cli-framework-coverage\n// @ac AC-14")
	dir := makeCoverageCorpus(t)
	rule, err := os.ReadFile(filepath.Join(dir, "rule-b.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"rule-c", "rule-d"} {
		if err := os.WriteFile(filepath.Join(dir, id+".yml"), []byte(strings.Replace(string(rule), "rule-b", id, 1)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"coverage", "--framework", "cis_rhel9", "--rules-dir", dir}
	code, out, stderr := runCov(t, args...)
	if code != 0 || stderr != "" || !strings.Contains(out, "rule-a, rule-b, rule-c, +1 more") || strings.Contains(out, "rule-d") {
		t.Fatalf("default: exit=%d stdout=%q stderr=%q", code, out, stderr)
	}
	code, out, stderr = runCov(t, append(args, "--full")...)
	if code != 0 || stderr != "" || !strings.Contains(out, "rule-a, rule-b, rule-c, rule-d") || strings.Contains(out, "+1 more") || strings.Contains(out, "truncated") {
		t.Fatalf("--full: exit=%d stdout=%q stderr=%q", code, out, stderr)
	}
}

// @spec cli-framework-coverage
// @ac AC-03
func TestRunCoverageReport_MissingRulesDir(t *testing.T) {
	t.Log("// @spec cli-framework-coverage\n// @ac AC-03")
	code, out, stderr := runCov(t, "coverage", "--framework", "cis_rhel9")
	if code != 2 || out != "" || !strings.Contains(stderr, "--rules-dir") || !strings.Contains(stderr, "required") {
		t.Fatalf("corpus report: exit=%d stdout=%q stderr=%q", code, out, stderr)
	}
	code, out, stderr = runCov(t, "coverage", "--framework", "nist_800_171", "--format", "json")
	var got struct{ Framework, Revision string }
	if code != 0 || stderr != "" || json.Unmarshal([]byte(out), &got) != nil || got.Framework != "nist_800_171" || got.Revision != "r2" {
		t.Fatalf("embedded report: exit=%d stderr=%q result=%+v", code, stderr, got)
	}
}

// @spec cli-framework-coverage
// @ac AC-06
func TestRunCoverageReport_NoTransitionWarning(t *testing.T) {
	t.Log("// @spec cli-framework-coverage\n// @ac AC-06")
	unsetCoverageWarning(t, "KENSA_NO_REPURPOSE_WARNINGS")
	dir := makeCoverageCorpus(t)
	for _, format := range []string{"text", "json"} {
		code, out, stderr := runCov(t, "coverage", "--framework", "cis_rhel9", "--rules-dir", dir, "--format", format)
		if code != 0 || stderr != "" || !strings.Contains(out, "cis_rhel9") || !strings.Contains(out, "5.1.12") {
			t.Fatalf("format %s: exit=%d stdout=%q stderr=%q", format, code, out, stderr)
		}
	}
}

// TestRunCoverageReport_MissingFramework checks the handler itself rejects a
// missing --framework at parse time.
//
// It carries no acceptance-criterion mapping on purpose: AC-01 is about public
// dispatch, and TestCoverage_MissingFrameworkFailsThroughDispatch proves that
// through runCLI. This is a unit regression on the handler underneath.
func TestRunCoverageReport_MissingFramework(t *testing.T) {
	err := runCoverageReport([]string{"--rules-dir", t.TempDir()})
	if err == nil {
		t.Fatal("missing --framework should error")
	}
	if !IsUsageError(err) {
		t.Errorf("expected UsageError; got %v", err)
	}
}

// @spec cli-framework-coverage
// @ac AC-08
func TestRunCoverageReport_JSONShape(t *testing.T) {
	t.Log("// @spec cli-framework-coverage\n// @ac AC-08")
	dir := makeCoverageCorpus(t)
	code, stdout, stderr := runCov(t, "coverage", "--framework", "nist_800_53", "--rules-dir", dir, "--format", "json")
	if code != 0 || stderr != "" {
		t.Fatalf("exit=%d stderr=%q", code, stderr)
	}
	var got coverage.CoverageReport
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("json unmarshal: %v\nstdout was:\n%s", err, stdout)
	}
	if got.Framework != "nist_800_53" {
		t.Errorf("Framework: got %q", got.Framework)
	}
	if got.RulesScanned != 3 || got.RulesMatching != 2 || len(got.Controls) != 2 || got.Controls[0].ControlID != "AC-1" || got.Controls[1].ControlID != "AC-2" {
		t.Errorf("unexpected report %+v", got)
	}
	if got.ControlsMapped != 2 {
		t.Errorf("ControlsMapped: got %d want 2", got.ControlsMapped)
	}
	// Snake_case JSON shape: walk the raw bytes for evidence the
	// fields aren't PascalCase (would break JSON consumers).
	for _, expected := range []string{"\"framework\":", "\"rules_scanned\":", "\"controls_mapped\":", "\"control_id\":", "\"rules_matching\":", "\"rule_count\":", "\"rules\":"} {
		if !strings.Contains(stdout, expected) {
			t.Errorf("expected JSON field %q in:\n%s", expected, stdout)
		}
	}
}

// @spec cli-framework-coverage
// @ac AC-07
func TestRunMechanisms_FrameworkRejected(t *testing.T) {
	t.Log("// @spec cli-framework-coverage\n// @ac AC-07")
	code, out, stderr := runCov(t, "mechanisms", "--framework", "cis_rhel9")
	if code != 2 || out != "" || !strings.Contains(stderr, "--framework") || !strings.Contains(stderr, "kensa coverage") {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, out, stderr)
	}
}

// TestHasFrameworkFlag locks the permissive pre-parse. Coverage dispatch no
// longer uses it; `mechanisms` does, to reject --framework in agreement with
// what the coverage flagset would have accepted. It uses pflag itself so
// merged-short-bool forms (-qfX = -q + -f=X) are classified the same way by
// both, which a hand-rolled scanner got wrong.
func TestHasFrameworkFlag(t *testing.T) {
	cases := map[string][]string{
		// Should detect:
		"long form alone":           {"--framework", "cis_rhel9"},
		"long form with =":          {"--framework=cis_rhel9"},
		"short form alone":          {"-f", "cis_rhel9"},
		"short form with =":         {"-f=cis_rhel9"},
		"short form concat":         {"-fcis_rhel9"},
		"with other flags":          {"--rules-dir", "/x", "--framework", "cis_rhel9"},
		"after positional":          {"foo", "--framework", "cis_rhel9"},
		"merged short -qfcis_rhel9": {"-qfcis_rhel9"},
		// Should NOT detect:
		"empty":                nil,
		"unrelated long flag":  {"--rules-dir", "/x"},
		"-q quiet":             {"-q"},
		"--help":               {"--help"},
		"--foo (not -f short)": {"--foo"},
		"after end-of-options": {"--", "--framework", "cis_rhel9"},
	}
	wantTrue := map[string]bool{
		"long form alone": true, "long form with =": true,
		"short form alone": true, "short form with =": true, "short form concat": true,
		"with other flags": true, "after positional": true,
		"merged short -qfcis_rhel9": true,
	}
	for name, args := range cases {
		got := hasFrameworkFlag(args)
		want := wantTrue[name]
		if got != want {
			t.Errorf("hasFrameworkFlag(%v) [%s] = %v, want %v", args, name, got, want)
		}
	}
}

// TestRunCoverage_HelpIsOneSurfaceOnStdout locks AC-12: every help invocation
// reaches the same coverage help, on stdout, with nothing on stderr.
//
// This replaces two tests of the expired transition, which required a v0.2
// repurpose warning on stderr and an "AVAILABLE TODAY" pointer in an alias
// help body. Both described a surface that no longer exists.
// @spec cli-framework-coverage
// @ac AC-12
func TestRunCoverage_HelpIsOneSurfaceOnStdout(t *testing.T) {
	t.Log("// @spec cli-framework-coverage\n// @ac AC-12")
	assertCoverageHelp(t)
}

func assertCoverageHelp(t *testing.T) {
	t.Helper()
	// captureRunCLI drops the exit code; AC-02 requires exit 0 on all three,
	// so this uses the variant that returns it.
	longCode, long, longErr := runCLIAll(t, "coverage", "--help")
	shortCode, short, shortErr := runCLIAll(t, "coverage", "-h")
	withFwCode, withFw, withFwErr := runCLIAll(t, "coverage", "--framework", "cis_rhel9", "--help")

	for name, code := range map[string]int{"--help": longCode, "-h": shortCode, "--framework --help": withFwCode} {
		if code != 0 {
			t.Errorf("%s exit = %d, want 0", name, code)
		}
	}
	if long != short || long != withFw {
		t.Errorf("coverage help differs across invocations:\n--- --help ---\n%s\n--- -h ---\n%s\n--- --framework --help ---\n%s",
			long, short, withFw)
	}
	for name, e := range map[string]string{"--help": longErr, "-h": shortErr, "--framework --help": withFwErr} {
		if e != "" {
			t.Errorf("%s wrote to stderr: %s", name, e)
		}
	}
	for _, want := range []string{
		"Usage: kensa coverage", "--framework", "--rules-dir", "--format",
		"--full", "--quiet", "--from-scan", "nist_800_171", "objective catalog",
	} {
		if !strings.Contains(long, want) {
			t.Errorf("coverage help missing %q; got:\n%s", want, long)
		}
	}
	for _, banned := range []string{
		"Registered mechanisms", "alias for", "AVAILABLE TODAY", "change meaning", "v0.2",
	} {
		if strings.Contains(long, banned) {
			t.Errorf("coverage help still carries %q; got:\n%s", banned, long)
		}
	}
	// AC-02's expected output names the exact seven-flag set, so this test
	// must enforce it. Leaving that to the AC-07 test meant an extra flag
	// passed here while only the completion criterion caught it.
	assertApprovedCoverageFlags(t, "coverage --help", long)
}

// @spec cli-framework-coverage
// @ac AC-11
// @spec cli-coverage-command-finalization
// @ac AC-02
func TestRunCoverageReport_HelpExitsZero(t *testing.T) {
	t.Run("cli-coverage-command-finalization/AC-02", assertCoverageHelp)
	t.Run("cli-framework-coverage/AC-11", func(t *testing.T) {
		unsetCoverageWarning(t, "KENSA_NO_REPURPOSE_WARNINGS")
		for _, flag := range []string{"--help", "-h"} {
			code, out, stderr := runCov(t, "coverage", "--framework", "cis_rhel9", flag)
			if code != 0 || stderr != "" || !strings.Contains(out, "Usage: kensa coverage") || !strings.Contains(out, "--framework") || !strings.Contains(out, "--rules-dir") {
				t.Errorf("%s: exit=%d stdout=%q stderr=%q", flag, code, out, stderr)
			}
		}
	})
}
