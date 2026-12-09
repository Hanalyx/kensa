package api_test

import (
	"encoding/json"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// The declared reasons are exactly these, and a reason Kensa does not
// declare survives a round trip as itself, equal to no declared reason.
//
// @spec scan-compliance-outcome
// @ac AC-16
func TestSkipReasonIsAnOpenStringSet(t *testing.T) {
	t.Run("scan-compliance-outcome/AC-16", func(t *testing.T) {
		declared := map[api.SkipReason]string{
			api.SkipUnspecified:               "",
			api.SkipPlatformNotApplicable:     "platform_not_applicable",
			api.SkipImplementationUnavailable: "implementation_unavailable",
			api.SkipConfigurationRequired:     "configuration_required",
			api.SkipEvidenceUnavailable:       "evidence_unavailable",
			api.SkipAmbiguousEvidence:         "ambiguous_evidence",
		}
		if len(declared) != 6 {
			t.Fatalf("two reasons share a value: %v", declared)
		}
		for reason, want := range declared {
			if string(reason) != want {
				t.Errorf("reason %q, want %q", reason, want)
			}
		}

		in := api.RuleOutcome{RuleID: "r", Status: api.ComplianceSkipped, SkipReason: api.SkipReason("a_future_reason")}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		var out api.RuleOutcome
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		if out.SkipReason != "a_future_reason" {
			t.Errorf("round trip gave %q", out.SkipReason)
		}
		if _, ok := declared[out.SkipReason]; ok {
			t.Errorf("an undeclared reason equals a declared one: %q", out.SkipReason)
		}
	})
}
