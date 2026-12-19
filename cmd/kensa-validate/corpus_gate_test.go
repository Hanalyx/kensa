package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The shipped corpus must pass the validator. The engine refuses at preflight
// every remediation of a transactional:true rule with a non-capturable step,
// and no other test catches that before a rule ships: the corpus load test
// does not run the validator.
//
// @spec system-rule-corpus-validation
// @ac AC-01
func TestShippedCorpusPassesTheValidator(t *testing.T) {
	t.Run("system-rule-corpus-validation/AC-01", func(t *testing.T) {
		if code := runCLI([]string{"--rules-dir", filepath.Join("..", "..", "rules")}); code != 0 {
			t.Fatalf("kensa-validate --rules-dir rules exited %d; run it and fix every error", code)
		}
	})
}

// The gate catches the case that motivated it: a manual step in a rule that
// does not declare transactional:false. The same shipped rule passes with the
// line and fails without it, so the line is the only cause.
//
// @spec system-rule-corpus-validation
// @ac AC-02
func TestValidatorRejectsAManualStepInATransactionalRule(t *testing.T) {
	t.Run("system-rule-corpus-validation/AC-02", func(t *testing.T) {
		src, err := os.ReadFile(filepath.Join("..", "..", "rules", "filesystem", "separate-filesystem-home.yml"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(src), "\ntransactional: false\n") || !strings.Contains(string(src), "mechanism: manual") {
			t.Fatal("fixture rule no longer has a manual step and transactional: false; pick another")
		}
		for _, tc := range []struct {
			name string
			body string
			want int
		}{
			{"as shipped", string(src), 0},
			{"transactional line removed", strings.Replace(string(src), "\ntransactional: false\n", "\n", 1), 1},
			{"transactional set true", strings.Replace(string(src), "\ntransactional: false\n", "\ntransactional: true\n", 1), 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				dir := filepath.Join(root, "filesystem")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "separate-filesystem-home.yml"), []byte(tc.body), 0o644); err != nil {
					t.Fatal(err)
				}
				if got := runCLI([]string{"--rules-dir", root}); got != tc.want {
					t.Fatalf("exit %d, want %d", got, tc.want)
				}
			})
		}
	})
}

// CI runs the gate in a job the main branch ruleset requires, and the make
// target validates the whole rules/ tree.
//
// @spec system-rule-corpus-validation
// @ac AC-03
func TestCIRunsTheCorpusValidator(t *testing.T) {
	t.Run("system-rule-corpus-validation/AC-03", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "ci.yml"))
		if err != nil {
			t.Fatal(err)
		}
		var wf struct {
			Jobs map[string]struct {
				Name  string `yaml:"name"`
				If    string `yaml:"if"`
				Steps []struct {
					Run string `yaml:"run"`
				} `yaml:"steps"`
			} `yaml:"jobs"`
		}
		if err := yaml.Unmarshal(raw, &wf); err != nil {
			t.Fatal(err)
		}
		job, ok := wf.Jobs["cli-smoke"]
		if !ok || job.Name != "CLI Smoke Tests" {
			t.Fatalf("job cli-smoke (CLI Smoke Tests, a required check) not found")
		}
		if job.If != "github.event_name != 'schedule'" {
			t.Fatalf("cli-smoke runs if %q; the gate must run on every pull request and push", job.If)
		}
		found := false
		for _, s := range job.Steps {
			if strings.TrimSpace(s.Run) == "make rules-validate" {
				found = true
			}
		}
		if !found {
			t.Fatal("CLI Smoke Tests has no step that runs `make rules-validate`")
		}
		mk, err := os.ReadFile(filepath.Join("..", "..", "Makefile"))
		if err != nil {
			t.Fatal(err)
		}
		text := string(mk)
		i := strings.Index(text, "\nrules-validate:")
		if i < 0 {
			t.Fatal("Makefile has no rules-validate target")
		}
		recipe := text[i+1:]
		if j := strings.Index(recipe, "\n\n"); j >= 0 {
			recipe = recipe[:j]
		}
		if !strings.Contains(recipe, "\tgo run ./cmd/kensa-validate --rules-dir rules\n") && !strings.HasSuffix(recipe, "\tgo run ./cmd/kensa-validate --rules-dir rules") {
			t.Fatalf("rules-validate does not run kensa-validate over rules/:\n%s", recipe)
		}
	})
}

// The rule authoring guide describes the gate CI runs.
//
// @spec system-rule-corpus-validation
// @ac AC-04
func TestGuideDescribesTheCorpusGate(t *testing.T) {
	t.Run("system-rule-corpus-validation/AC-04", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "guide", "06-rule-authoring.md"))
		if err != nil {
			t.Fatal(err)
		}
		guide := strings.Join(strings.Fields(string(raw)), " ")
		for _, want := range []string{"make rules-validate", "CLI Smoke Tests", "fails on any error", "warnings do not fail it"} {
			if !strings.Contains(guide, want) {
				t.Errorf("guide does not say %q", want)
			}
		}
		if strings.Contains(guide, "CI does not run this binary") {
			t.Error("guide still says CI does not run the validator")
		}
	})
}
