// Tests for `kensa mechanisms`.
//
// `coverage` was an alias for this command while the two were being
// separated. It is not one now: it reports framework coverage, and its tests
// live in coverage_report_test.go and coverage_finalization_test.go.
package main

import (
	"os"
	"strings"
	"testing"
)

// @spec cli-coverage-mechanisms-rename
// @ac AC-01
func TestRunMechanisms_Basic(t *testing.T) {
	t.Run("cli-coverage-mechanisms-rename/AC-01", func(t *testing.T) {
		code, stdout, stderr := runCLIAll(t, "mechanisms")
		if code != 0 || !strings.Contains(stdout, "Registered mechanisms") || !strings.Contains(stdout, "file_permissions") {
			t.Fatalf("mechanisms exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})
}

// @spec cli-coverage-mechanisms-rename
// @ac AC-04
func TestRunMechanisms_NoWarning(t *testing.T) {
	t.Run("cli-coverage-mechanisms-rename/AC-04", func(t *testing.T) {
		unsetCoverageWarning(t, "KENSA_NO_REPURPOSE_WARNINGS")
		unsetCoverageWarning(t, "KENSA_NO_DEPRECATION_WARNINGS")
		code, _, stderr := runCLIAll(t, "mechanisms")
		if code != 0 || stderr != "" {
			t.Fatalf("mechanisms exit=%d stderr=%q, want 0 and no warnings", code, stderr)
		}
	})
}

// @spec cli-coverage-mechanisms-rename
// @ac AC-07
func TestRunMechanisms_HelpExitsZero(t *testing.T) {
	t.Run("cli-coverage-mechanisms-rename/AC-07", func(t *testing.T) {
		for _, command := range []string{"mechanisms", "coverage"} {
			for _, flag := range []string{"--help", "-h"} {
				code, stdout, stderr := runCLIAll(t, command, flag)
				if code != 0 || !strings.Contains(stdout, "Usage: kensa "+command+" ") || stderr != "" {
					t.Errorf("%s %s exit=%d stdout=%q stderr=%q", command, flag, code, stdout, stderr)
				}
			}
		}
	})
}

// Use a genuinely absent variable as the baseline. LookupEnv can distinguish
// an unset control from one set to the empty string.
func unsetCoverageWarning(t *testing.T, name string) {
	t.Helper()
	t.Setenv(name, "")
	if err := os.Unsetenv(name); err != nil {
		t.Fatal(err)
	}
}

// @spec cli-coverage-mechanisms-rename
// @ac AC-02
// @ac AC-03
// @ac AC-05
func TestCoverageRetiredAlias(t *testing.T) {
	unsetCoverageWarning(t, "KENSA_NO_DEPRECATION_WARNINGS")
	unsetCoverageWarning(t, "KENSA_NO_REPURPOSE_WARNINGS")
	missing := func(t *testing.T, args ...string) string {
		t.Helper()
		code, out, stderr := runCov(t, append([]string{"coverage"}, args...)...)
		if code != 2 || out != "" || !strings.Contains(stderr, "--framework") || !strings.Contains(stderr, "required") {
			t.Fatalf("coverage %v exit=%d stdout=%q stderr=%q", args, code, out, stderr)
		}
		return stderr
	}
	t.Run("cli-coverage-mechanisms-rename/AC-02", func(t *testing.T) {
		missing(t)
		missing(t, "--format", "json")
		missing(t, "--quiet")
	})
	t.Run("cli-coverage-mechanisms-rename/AC-03", func(t *testing.T) {
		stderr := strings.ToLower(missing(t))
		for _, word := range []string{"v0.2", "mechanisms", "repurpose", "change meaning", "deprecated"} {
			if strings.Contains(stderr, word) {
				t.Errorf("obsolete diagnostic %q in %s", word, stderr)
			}
		}
	})
	t.Run("cli-coverage-mechanisms-rename/AC-05", func(t *testing.T) {
		want := missing(t)
		for _, value := range []string{"1", "true"} {
			t.Setenv("KENSA_NO_REPURPOSE_WARNINGS", value)
			if got := missing(t); got != want {
				t.Fatalf("warning control %q changed stderr from %q to %q", value, want, got)
			}
		}
	})
}

// @spec cli-coverage-mechanisms-rename
// @ac AC-06
func TestMechanismsAndCoverageHelpRows(t *testing.T) {
	t.Log("// @spec cli-coverage-mechanisms-rename\n// @ac AC-06")
	code, stdout, stderr := runCov(t, "--help")
	if code != 0 || stderr != "" {
		t.Fatalf("top help exit=%d stderr=%q", code, stderr)
	}
	for name, want := range map[string]string{
		"coverage":   "Report framework control coverage (requires --framework)",
		"mechanisms": "List registered handler mechanisms",
	} {
		var rows []string
		for _, line := range strings.Split(stdout, "\n") {
			fields := strings.Fields(line)
			if len(fields) > 0 && fields[0] == name {
				rows = append(rows, strings.Join(fields[1:], " "))
			}
		}
		if len(rows) != 1 || rows[0] != want {
			t.Errorf("help rows for %s: %q, want %q once", name, rows, want)
		}
	}
}
