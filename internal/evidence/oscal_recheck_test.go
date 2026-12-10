package evidence

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/Hanalyx/kensa/api"
)

// A committed remediation is "satisfied" only when its signed post-apply
// re-check ran and passed. A commit that re-check did not verify is
// "not-satisfied" with reason "other" and a remark, and every document is
// still valid OSCAL 1.0.6.
//
// @spec remediation-outcome
// @ac AC-08
func TestExportOSCAL_SatisfiedNeedsAVerifiedRecheck(t *testing.T) {
	t.Run("remediation-outcome/AC-08", func(t *testing.T) {
		schema := loadOSCALSchema(t)
		recheck := func(passed bool, detail string) []api.ValidatorResult {
			return []api.ValidatorResult{{Name: RecheckValidatorName, Passed: passed, Detail: detail}}
		}
		cases := []struct {
			name       string
			decision   api.TransactionStatus
			validators []api.ValidatorResult
			state      string
			reason     string
		}{
			{"verified commit", api.StatusCommitted, recheck(true, RecheckVerifiedDetail), "satisfied", ""},
			{"re-check could not read the host", api.StatusCommitted,
				recheck(true, "unverified: post-apply re-check could not read host state (ERROR != FAIL, change left applied): boom"), "not-satisfied", "other"},
			{"re-check could not show the result", api.StatusCommitted,
				recheck(true, "unverified: post-apply re-check read the host but cannot show the result (change left applied): x"), "not-satisfied", "other"},
			{"no re-check ran", api.StatusCommitted, nil, "not-satisfied", "other"},
			{"another validator only", api.StatusCommitted,
				[]api.ValidatorResult{{Name: "control-channel", Passed: true, Detail: RecheckVerifiedDetail}}, "not-satisfied", "other"},
			{"rolled back after a verified-looking record", api.StatusRolledBack, recheck(true, RecheckVerifiedDetail), "not-satisfied", ""},
			{"errored", api.StatusErrored, recheck(true, RecheckVerifiedDetail), "not-satisfied", ""},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := makeTestEnvelope(tc.decision, []api.FrameworkRef{{FrameworkID: "cis_rhel9", ControlID: "3.3.1"}})
				env.ValidatorResults = tc.validators
				b, err := ExportOSCAL(env)
				if err != nil {
					t.Fatal(err)
				}
				var doc OSCALAssessmentResults
				if err := json.Unmarshal(b, &doc); err != nil {
					t.Fatal(err)
				}
				st := doc.AssessmentResults.Results[0].Findings[0].Target.Status
				if st.State != tc.state || st.Reason != tc.reason {
					t.Errorf("status %+v, want state %q reason %q", st, tc.state, tc.reason)
				}
				if (st.Remarks != "") != (tc.reason == "other") {
					t.Errorf("remarks %q", st.Remarks)
				}
				inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
				if err != nil {
					t.Fatal(err)
				}
				if err := schema.Validate(inst); err != nil {
					t.Errorf("not valid OSCAL 1.0.6 AR: %v", err)
				}
			})
		}
	})
}

// Written beside the rule's outcome from its run, a record the run no longer
// passes is not satisfied, with a remark naming the outcome, and the
// document is still valid OSCAL 1.0.6. A pass, or no outcome, leaves the
// envelope's status, and a record the envelope already shows not satisfied
// keeps its own reason.
//
// @spec remediation-outcome
// @ac AC-11
func TestWriteOSCALForOutcome_RevisedPassIsNotSatisfied(t *testing.T) {
	t.Run("remediation-outcome/AC-11", func(t *testing.T) {
		schema := loadOSCALSchema(t)
		verified := []api.ValidatorResult{{Name: RecheckValidatorName, Passed: true, Detail: RecheckVerifiedDetail}}
		const detail = "passed when its own rule was done, but a later rule in this run may have changed the host: x"
		cases := []struct {
			name       string
			validators []api.ValidatorResult
			outcome    *api.RuleOutcome
			state      string
			reason     string
			remark     string
		}{
			{"no outcome", verified, nil, "satisfied", "", ""},
			{"pass", verified, &api.RuleOutcome{Status: api.CompliancePass}, "satisfied", "", ""},
			{"revised to fail", verified, &api.RuleOutcome{Status: api.ComplianceFail, Detail: detail}, "not-satisfied", "fail", "this run reports the rule fail: " + detail},
			{"revised to error", verified, &api.RuleOutcome{Status: api.ComplianceError, Detail: detail}, "not-satisfied", "other", "this run reports the rule error: " + detail},
			{"unverified commit keeps its own reason", nil, &api.RuleOutcome{Status: api.ComplianceError, Detail: "y"}, "not-satisfied", "other", "did not verify it after the apply"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := makeTestEnvelope(api.StatusCommitted, []api.FrameworkRef{{FrameworkID: "cis_rhel9", ControlID: "3.3.1"}})
				env.ValidatorResults = tc.validators
				var buf bytes.Buffer
				if err := WriteOSCALForOutcome(&buf, env, tc.outcome); err != nil {
					t.Fatal(err)
				}
				var doc OSCALAssessmentResults
				if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
					t.Fatal(err)
				}
				st := doc.AssessmentResults.Results[0].Findings[0].Target.Status
				if st.State != tc.state || st.Reason != tc.reason || !bytes.Contains([]byte(st.Remarks), []byte(tc.remark)) || (tc.remark == "") != (st.Remarks == "") {
					t.Errorf("status %+v, want state %q reason %q remark containing %q", st, tc.state, tc.reason, tc.remark)
				}
				inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
				if err != nil {
					t.Fatal(err)
				}
				if err := schema.Validate(inst); err != nil {
					t.Errorf("not valid OSCAL 1.0.6 AR: %v", err)
				}
			})
		}
	})
}
