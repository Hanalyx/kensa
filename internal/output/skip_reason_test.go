package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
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

// -o json carries SkipReason only on a skipped outcome. Every other outcome,
// and every key around it, encodes exactly as before the field existed.
//
// @spec scan-compliance-outcome
// @ac AC-17
func TestJSONScanWriterCarriesSkipReasonOnlyOnASkip(t *testing.T) {
	t.Run("scan-compliance-outcome/AC-17", func(t *testing.T) {
		outcomes := skipReasonOutcomes()
		result := &api.ScanResult{
			HostID:       "host-1",
			Transactions: []api.TransactionResult{{Status: api.StatusCommitted}},
			Outcomes:     outcomes,
			Capabilities: api.CapabilitySet{"selinux": true},
			Platform:     api.DetectedPlatform{Family: "rhel", Version: "9.6"},
		}
		var got bytes.Buffer
		if err := (jsonScanWriter{}).WriteScanResult(&got, "host-1", nil, result); err != nil {
			t.Fatal(err)
		}

		// The encoding before SkipReason existed, with the reason added back
		// only where a skip has one.
		type before struct {
			RuleID        string
			Status        api.ComplianceStatus
			Severity      string
			Detail        string
			FrameworkRefs []api.FrameworkRef
			Evidence      []api.CheckEvidence
			Err           error
			SkipReason    api.SkipReason `json:",omitempty"`
		}
		type beforeResult struct {
			HostID       string
			Transactions []api.TransactionResult
			Outcomes     []before
			Capabilities api.CapabilitySet
			Platform     api.DetectedPlatform
		}
		want := beforeResult{HostID: result.HostID, Transactions: result.Transactions,
			Capabilities: result.Capabilities, Platform: result.Platform}
		for _, o := range outcomes {
			b := before{o.RuleID, o.Status, o.Severity, o.Detail, o.FrameworkRefs, o.Evidence, o.Err, ""}
			if o.Status == api.ComplianceSkipped {
				b.SkipReason = o.SkipReason
			}
			want.Outcomes = append(want.Outcomes, b)
		}
		var exp bytes.Buffer
		enc := json.NewEncoder(&exp)
		enc.SetIndent("", "  ")
		if err := enc.Encode(want); err != nil {
			t.Fatal(err)
		}
		// The stray reason on the failing outcome is left out of the
		// expectation; the writer must leave it out too.
		if got.String() != exp.String() {
			t.Errorf("-o json changed:\n got %s\nwant %s", got.String(), exp.String())
		}
		if strings.Count(got.String(), `"SkipReason"`) != 1 {
			t.Errorf("SkipReason should appear once, on the skip that has one:\n%s", got.String())
		}
	})
}

// The -o json mirror lists api.ScanResult's fields in order, so a field added
// to the api type cannot silently drop out of -o json.
//
// @spec scan-compliance-outcome
// @ac AC-17
func TestJSONScanWriterMirrorMatchesScanResult(t *testing.T) {
	t.Run("scan-compliance-outcome/AC-17", func(t *testing.T) {
		api0, mirror := reflect.TypeOf(api.ScanResult{}), reflect.TypeOf(scanResultJSON{})
		if api0.NumField() != mirror.NumField() {
			t.Fatalf("api.ScanResult has %d fields, the -o json mirror %d", api0.NumField(), mirror.NumField())
		}
		for i := 0; i < api0.NumField(); i++ {
			a, m := api0.Field(i), mirror.Field(i)
			if a.Name != m.Name || a.Tag != m.Tag {
				t.Errorf("field %d: api %s %q, mirror %s %q", i, a.Name, a.Tag, m.Name, m.Tag)
			}
			if a.Name != "Outcomes" && a.Type != m.Type {
				t.Errorf("field %s: api type %s, mirror %s", a.Name, a.Type, m.Type)
			}
		}
		// A skipped outcome with a reason and every other field set encodes
		// byte for byte as encoding/json encodes the api type. A field added
		// to api.RuleOutcome after SkipReason would move SkipReason in the
		// mirror's encoding and fail here.
		full := api.RuleOutcome{
			RuleID: "r", Status: api.ComplianceSkipped, Severity: "high", Detail: "d",
			FrameworkRefs: []api.FrameworkRef{{FrameworkID: "nist_800_53_r5", ControlID: "AC-6"}},
			Evidence:      []api.CheckEvidence{{Method: "command", Command: "true"}},
			Err:           errors.New("e"),
			SkipReason:    api.SkipEvidenceUnavailable,
		}
		want, err := json.Marshal(full)
		if err != nil {
			t.Fatal(err)
		}
		got, err := json.Marshal(outcomeJSON(full))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("the mirror encodes a skipped outcome differently:\n got %s\nwant %s", got, want)
		}
	})
}
