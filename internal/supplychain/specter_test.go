package supplychain

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Specter honors manifest strictness even when invoked with --strict.
func checkSpecterSettings(manifest string) error {
	var config struct {
		Settings struct {
			Strictness string
			SpecsDir   string `yaml:"specs_dir"`
			Coverage   map[string]int
		}
	}
	if err := yaml.Unmarshal([]byte(manifest), &config); err != nil {
		return err
	}
	if got := config.Settings.Strictness; got != "threshold" {
		return fmt.Errorf("settings.strictness = %q, want threshold", got)
	}
	for _, tier := range []string{"tier1", "tier2", "tier3"} {
		if got := config.Settings.Coverage[tier]; got != 100 {
			return fmt.Errorf("settings.coverage.%s = %d, want 100", tier, got)
		}
	}
	if config.Settings.SpecsDir != "specs" {
		return fmt.Errorf("unexpected specs_dir %q, expected specs", config.Settings.SpecsDir)
	}
	return nil
}

func TestSpecterRejectsAnnotationOnly(t *testing.T) {
	const manifest = `settings:
  specs_dir: specs
  strictness: threshold
  coverage: {tier1: 100, tier2: 100, tier3: 100}
`
	if err := checkSpecterSettings(manifest); err != nil {
		t.Fatal(err)
	}
	if err := checkSpecterSettings(strings.Replace(manifest, "threshold", "annotation", 1)); err == nil {
		t.Fatal("annotation-only coverage would allow missing test outcomes")
	}
}

// TestSpecterCoverageThresholds checks both the defaults and the per-spec
// overrides. Specter honors an explicit override even when all tiers are 100.
func TestSpecterCoverageThresholds(t *testing.T) {
	if err := checkSpecterSettings(readRepoFile(t, "specter.yaml")); err != nil {
		t.Fatalf("specter.yaml: %v", err)
	}
	root := repoRoot(t)
	count := 0
	err := filepath.WalkDir(filepath.Join(root, "specs"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || (!strings.HasSuffix(path, ".spec.yaml") && !strings.HasSuffix(path, ".spec.yml")) {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		var doc struct {
			Spec struct {
				Threshold *int `yaml:"coverage_threshold"`
			}
		}
		if err := yaml.Unmarshal([]byte(readRepoFile(t, rel)), &doc); err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		if n := doc.Spec.Threshold; n != nil && *n != 100 {
			t.Errorf("%s: spec.coverage_threshold = %d, want 100 or no override", rel, *n)
		}
		count++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("no Specter specs found")
	}
}
