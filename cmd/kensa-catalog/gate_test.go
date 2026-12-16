package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/internal/catalog"
)

// @spec catalog-coverage-crosswalk
// @ac AC-07
func TestCatalogBaselineRegression(t *testing.T) {
	// runCheck exits on regression. Run the real command in a child so
	// the parent can verify its exit and diagnostic.
	if len(os.Args) > 3 && os.Args[2] == "--" && os.Args[3] == "--catalog-test-command" {
		os.Exit(run(os.Args[4:], os.Stdout, os.Stderr))
	}
	t.Run("catalog-coverage-crosswalk/AC-07", func(t *testing.T) {
		dir := t.TempDir()
		file := func(name, data string) string {
			t.Helper()
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			return path
		}
		db := filepath.Join(dir, "catalog.db")
		store, err := catalog.Open(t.Context(), db)
		if err != nil {
			t.Fatal(err)
		}
		facts := file("facts.json", `{"framework":"cis","os":"rhel9","version":"vT","recommendations":[{"section":"1.1","level":"L1","automatable":true},{"section":"1.2","level":"L2","automatable":true}]}`)
		if _, err = store.IngestCIS(t.Context(), facts); err != nil {
			t.Fatal(err)
		}
		corpus := file("corpus.json", `{"rules":[{"id":"covered","cis":{"rhel9":"1.1"}},{"id":"stale","cis":{"rhel9":"9.9"}}]}`)
		if _, err = store.IngestCoverageFromCorpus(t.Context(), corpus); err != nil {
			t.Fatal(err)
		}
		if err = store.Close(); err != nil {
			t.Fatal(err)
		}
		command := func(want int, args ...string) string {
			t.Helper()
			argv := append([]string{"-test.run=^TestCatalogBaselineRegression$", "--", "--catalog-test-command", "-db", db}, args...)
			cmd := exec.CommandContext(t.Context(), os.Args[0], argv...)
			out, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want {
				t.Fatalf("%v: want exit %d, got %v: %s", args, want, err, out)
			}
			return string(out)
		}
		current := command(0, "baseline")
		var base struct {
			Cells []baselineCell `json:"cells"`
		}
		if err = json.Unmarshal([]byte(current), &base); err != nil {
			t.Fatal(err)
		}
		if len(base.Cells) != 1 || base.Cells[0] != (baselineCell{Framework: "cis", OS: "rhel9", Total: 2, Covered: 1, Drifted: 1}) {
			t.Fatalf("unexpected baseline %s", current)
		}
		if out := command(0, "check", file("baseline.json", current)); !strings.Contains(out, "catalog drift gate: OK") {
			t.Fatal(out)
		}
		original := base.Cells[0]
		for _, reason := range []string{"coverage REGRESSED 2 -> 1", "drift INCREASED 0 -> 1"} {
			base.Cells[0] = original
			if strings.HasPrefix(reason, "coverage") {
				base.Cells[0].Covered++
			} else {
				base.Cells[0].Drifted--
			}
			changed, err := json.Marshal(base)
			if err != nil {
				t.Fatal(err)
			}
			if out := command(1, "check", file("changed.json", string(changed))); !strings.Contains(out, "cis rhel9: "+reason) {
				t.Errorf("want %q, got %s", reason, out)
			}
		}
	})
}
