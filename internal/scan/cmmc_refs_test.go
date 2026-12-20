package scan_test

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/mappings"
	"github.com/Hanalyx/kensa/internal/rule"
	"github.com/Hanalyx/kensa/internal/scan"
)

// @spec rule-cmmc-l2-derived-refs
// @ac AC-01
func TestScanReviewedCMMCPractice(t *testing.T) {
	t.Run("rule-cmmc-l2-derived-refs/AC-01", func(t *testing.T) {
		r, err := rule.ParseFile(filepath.Join("..", "..", "rules", "services", "chrony-enabled.yml"))
		if err != nil {
			t.Fatal(err)
		}
		const objective, practice = "3.3.7[a]", "AU.L2-3.3.7"
		for family, want := range map[string]string{"nist_800_171": objective, "cmmc_l2": practice} {
			refs, ok := r.References[family].([]any)
			if !ok || len(refs) != 1 || refs[0] != want {
				t.Fatalf("%s references = %v, want [%s]", family, r.References[family], want)
			}
		}
		if got := mappings.CMMCLevel2Practices([]string{objective}); !slices.Equal(got, []string{practice}) {
			t.Fatalf("derived practices = %v", got)
		}
		tp := &fakeTransport{results: map[string]api.CommandResult{
			"cat /etc/os-release 2>/dev/null":                         osReleaseResult("rhel", "9.4"),
			"LC_ALL=C; export LC_ALL; systemctl is-enabled 'chronyd'": {Stdout: "enabled"},
			"LC_ALL=C; export LC_ALL; systemctl is-active 'chronyd'":  {Stdout: "active"},
		}}
		result, err := scan.New(nil).Scan(t.Context(), tp, []*api.Rule{r})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Outcomes) != 1 || result.Outcomes[0].RuleID != r.ID || result.Outcomes[0].Status != api.CompliancePass {
			t.Fatalf("unexpected scan outcomes: %+v", result.Outcomes)
		}
		var got []string
		for _, ref := range result.Outcomes[0].FrameworkRefs {
			if ref.FrameworkID == "cmmc_l2" {
				got = append(got, ref.ControlID)
			}
		}
		if !slices.Equal(got, []string{practice}) {
			t.Errorf("scan practices = %v, want [%s]", got, practice)
		}
	})
}
