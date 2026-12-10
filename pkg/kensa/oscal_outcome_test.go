package kensa

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// oscalStatus is a finding's target status in an OSCAL document.
type oscalStatus struct{ State, Reason, Remarks string }

// oscalFindingStatus returns the status of the one finding in doc.
func oscalFindingStatus(t *testing.T, doc []byte) oscalStatus {
	t.Helper()
	var ar struct {
		AssessmentResults struct {
			Results []struct {
				Findings []struct {
					Target struct{ Status oscalStatus }
				}
			}
		} `json:"assessment-results"`
	}
	if err := json.Unmarshal(doc, &ar); err != nil {
		t.Fatal(err)
	}
	var out []oscalStatus
	for _, r := range ar.AssessmentResults.Results {
		for _, f := range r.Findings {
			out = append(out, f.Target.Status)
		}
	}
	if len(out) != 1 {
		t.Fatalf("%d findings, want 1", len(out))
	}
	return out[0]
}

// A library caller exports a live result with the rule's outcome. On one
// host, the first rule sets ip_forward to 0 and the second sets it to 1, so
// the first rule's pass is revised to fail after the second. Its signed
// envelope alone exports satisfied; with its outcome it exports
// not-satisfied, reason fail, naming the revision. The second rule exports
// satisfied either way.
//
// @spec remediation-outcome
// @ac AC-11
func TestExportOSCALForOutcome_FollowsARevisedPass(t *testing.T) {
	t.Run("remediation-outcome/AC-11", func(t *testing.T) {
		host := newTargetHost(t, targetHostA)
		svc := newTargetService(t, newTargetFleet(t, host))
		second := &api.Rule{ID: "kn-forward-on", Severity: "medium", Transactional: true, Implementations: []api.Implementation{{
			Default: true,
			Check:   api.Check{Method: "sysctl_value", Params: api.Params{"key": targetForwardKey, "expected": "1"}},
			Remediation: api.Remediation{Mechanism: "sysctl_set", Params: api.Params{
				"key": targetForwardKey, "value": "1", "persist_file": targetAlternatePath,
			}},
		}}}
		res, err := svc.Remediate(context.Background(), targetHostConfig(targetHostA, nil), []*api.Rule{targetForwardRule("kn-forward-off"), second})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Transactions) != 2 || len(res.Outcomes) != 2 {
			t.Fatalf("%d transactions and %d outcomes, want 2 and 2", len(res.Transactions), len(res.Outcomes))
		}
		if res.Outcomes[0].Status != api.ComplianceFail || !res.Transactions[0].Verified {
			t.Fatalf("fixture: the first rule is %s, Verified=%v; want a revised verified commit", res.Outcomes[0].Status, res.Transactions[0].Verified)
		}

		stored, err := ExportOSCAL(res.Transactions[0].Envelope)
		if err != nil {
			t.Fatal(err)
		}
		if s := oscalFindingStatus(t, stored); s.State != "satisfied" {
			t.Fatalf("fixture: the first rule's envelope alone exports %+v; want satisfied", s)
		}
		live, err := ExportOSCALForOutcome(res.Transactions[0].Envelope, &res.Outcomes[0])
		if err != nil {
			t.Fatal(err)
		}
		if s := oscalFindingStatus(t, live); s.State != "not-satisfied" || s.Reason != "fail" || !strings.Contains(s.Remarks, "a later rule in this run may have changed the host") {
			t.Errorf("the revised first rule exports %+v; want not-satisfied, reason fail, naming the revision", s)
		}
		kept, err := ExportOSCALForOutcome(res.Transactions[1].Envelope, &res.Outcomes[1])
		if err != nil {
			t.Fatal(err)
		}
		if s := oscalFindingStatus(t, kept); s.State != "satisfied" {
			t.Errorf("the second rule exports %+v; want satisfied", s)
		}
		nilOutcome, err := ExportOSCALForOutcome(res.Transactions[0].Envelope, nil)
		if err != nil {
			t.Fatal(err)
		}
		if s := oscalFindingStatus(t, nilOutcome); s != oscalFindingStatus(t, stored) {
			t.Errorf("a nil outcome exports %+v, not the envelope's own status", s)
		}
		if _, err := ExportOSCALForOutcome(nil, &res.Outcomes[0]); err == nil {
			t.Error("a nil envelope exported")
		}
	})
}
