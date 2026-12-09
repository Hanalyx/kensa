package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/Hanalyx/kensa/api"
)

// skipReasonOutcomes is one outcome of each status, with a stray reason on a
// failing outcome that the writers must not emit: a reason is defined only on
// a skip.
func skipReasonOutcomes() []api.RuleOutcome {
	return []api.RuleOutcome{
		{RuleID: "r-pass", Status: api.CompliancePass, Severity: "low"},
		{RuleID: "r-fail", Status: api.ComplianceFail, Severity: "low", SkipReason: api.SkipConfigurationRequired},
		{RuleID: "r-skip", Status: api.ComplianceSkipped, Severity: "low", Detail: "no applicable implementation for this host",
			SkipReason: api.SkipImplementationUnavailable},
		{RuleID: "r-skip-unspecified", Status: api.ComplianceSkipped, Severity: "low", Detail: "mixed"},
		{RuleID: "r-err", Status: api.ComplianceError, Severity: "low", Detail: "transport error"},
	}
}

// The jsonl line and the native evidence document carry skip_reason on a
// skipped rule, and on no other.
//
// @spec scan-compliance-outcome
// @ac AC-17
func TestWritersCarrySkipReasonOnlyOnASkip(t *testing.T) {
	t.Run("scan-compliance-outcome/AC-17", func(t *testing.T) {
		result := &api.ScanResult{HostID: "host-1", Outcomes: skipReasonOutcomes()}

		var buf bytes.Buffer
		if err := (jsonlScanWriter{}).WriteScanResult(&buf, "host-1", nil, result); err != nil {
			t.Fatal(err)
		}
		var line struct {
			Rules []map[string]any `json:"rules"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &line); err != nil {
			t.Fatal(err)
		}
		want := map[string]any{"r-skip": "implementation_unavailable"}
		for _, r := range line.Rules {
			id := r["rule_id"].(string)
			got, present := r["skip_reason"]
			if w, ok := want[id]; ok {
				if got != w {
					t.Errorf("jsonl %s: skip_reason %v, want %v", id, got, w)
				}
			} else if present {
				t.Errorf("jsonl %s: skip_reason %v present on a rule that has none", id, got)
			}
		}

		in := NativeEvidenceInput{SessionID: "s", Command: "check", Hostname: "h", Result: result}
		buf.Reset()
		if err := WriteNativeEvidence(&buf, in); err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		if err := loadNativeSchema(t).Validate(doc); err != nil {
			t.Errorf("not schema-valid: %v", err)
		}
		var native struct {
			Results []map[string]any `json:"results"`
		}
		if err := json.Unmarshal(buf.Bytes(), &native); err != nil {
			t.Fatal(err)
		}
		if len(native.Results) != len(result.Outcomes) {
			t.Fatalf("results: %d", len(native.Results))
		}
		for _, r := range native.Results {
			id := r["rule_id"].(string)
			got, present := r["skip_reason"]
			if w, ok := want[id]; ok {
				if got != w {
					t.Errorf("native %s: skip_reason %v, want %v", id, got, w)
				}
			} else if present {
				t.Errorf("native %s: skip_reason %v present on a result that has none", id, got)
			}
		}
		if !strings.Contains(buf.String(), `"skip_reason": "implementation_unavailable"`) &&
			!strings.Contains(buf.String(), `"skip_reason":"implementation_unavailable"`) {
			t.Errorf("native document does not carry the reason:\n%s", buf.String())
		}
	})
}
