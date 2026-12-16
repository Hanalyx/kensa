package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Hanalyx/kensa/internal/coverage"
)

// Read the source references independently of both the CLI loader and
// ComputeReport. A section may be a single reference or one of several.
func checkCoverageCorpus(t *testing.T, dir string, report coverage.CoverageReport) {
	t.Helper()
	expected := make(map[string]map[string]bool)
	ids := make(map[string]bool)
	matching := 0
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".yml") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var doc struct {
			ID         string
			References struct{ CIS struct{ RHEL9 yaml.Node } }
		}
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if doc.ID == "" || ids[doc.ID] {
			t.Fatalf("%s: missing or duplicate ID %q", path, doc.ID)
		}
		ids[doc.ID] = true
		node := doc.References.CIS.RHEL9
		if node.Kind == 0 {
			return nil
		}
		refs := []*yaml.Node{&node}
		if node.Kind == yaml.SequenceNode {
			refs = node.Content
		}
		if len(refs) > 0 {
			matching++
		}
		for _, ref := range refs {
			var r struct{ Section string }
			if err := ref.Decode(&r); err != nil || r.Section == "" {
				t.Fatalf("%s: invalid CIS RHEL 9 section: %v", path, err)
			}
			if expected[r.Section] == nil {
				expected[r.Section] = map[string]bool{}
			}
			expected[r.Section][doc.ID] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(expected) == 0 || report.RulesScanned != len(ids) || report.RulesMatching != matching || report.ControlsMapped != len(expected) || len(report.Controls) != len(expected) {
		t.Fatalf("scanned/matching/controls/rows = %d/%d/%d/%d, expected %d/%d/%d/%d", report.RulesScanned, report.RulesMatching, report.ControlsMapped, len(report.Controls), len(ids), matching, len(expected), len(expected))
	}
	for i, section := range slices.Sorted(maps.Keys(expected)) {
		row := report.Controls[i]
		want := slices.Sorted(maps.Keys(expected[section]))
		if row.ControlID != section || row.RuleCount != len(want) || !slices.Equal(row.Rules, want) {
			t.Errorf("row %d: got %+v, want %s with %v", i, row, section, want)
		}
	}
	t.Logf("CIS RHEL 9: %d rules scanned, %d matching, %d controls", len(ids), matching, len(expected))
}

// @spec cli-framework-coverage
// @ac AC-09
// @spec cli-coverage-mechanisms-rename
// @ac AC-08
func TestCoverageCorpusCLI(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "kensa")
	build := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-o", binary, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	dir := filepath.Join("..", "..", "rules")
	home := t.TempDir()
	run := func(t *testing.T, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Env = []string{"HOME=" + home, "KENSA_CONFIG_DIR=" + home}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil || stderr.Len() != 0 {
			t.Fatalf("%v: %v stderr=%s", args, err, stderr.String())
		}
		return out
	}
	report := func(t *testing.T) coverage.CoverageReport {
		t.Helper()
		out := run(t, "coverage", "--framework", "cis_rhel9", "--rules-dir", dir, "--format", "json")
		var doc coverage.CoverageReport
		if err := json.Unmarshal(out, &doc); err != nil || doc.Framework != "cis_rhel9" || doc.ControlsMapped < 1 || bytes.Contains(out, []byte("Registered mechanisms")) {
			t.Fatalf("expected a non-empty CIS RHEL 9 report: %v", err)
		}
		return doc
	}
	t.Run("cli-framework-coverage/AC-09", func(t *testing.T) { checkCoverageCorpus(t, dir, report(t)) })
	t.Run("cli-coverage-mechanisms-rename/AC-08", func(t *testing.T) {
		listing := string(run(t, "mechanisms"))
		if !strings.Contains(listing, "Registered mechanisms") || !strings.Contains(listing, "file_permissions") {
			t.Fatalf("unexpected mechanisms output: %s", listing)
		}
		report(t)
	})
}
