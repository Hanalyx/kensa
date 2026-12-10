package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// The tally counts each rule once, by its verdict, so the buckets add up to
// the number of rules. A commit the check did not verify is an error and
// says so on its row; a row with no outcome is an error, not a guess.
//
// @spec remediation-outcome
// @ac AC-06
func TestTextRemediationTallyCountsEachRuleOnceByVerdict(t *testing.T) {
	t.Run("remediation-outcome/AC-06", func(t *testing.T) {
		already := api.TransactionResult{Status: api.StatusCommitted, AlreadyCompliant: true,
			Steps: []api.StepResult{{Mechanism: "check", Success: true}}}
		rows := []struct {
			id      string
			txr     api.TransactionResult
			verdict api.ComplianceStatus
			row     string
		}{
			{"r-applied", api.TransactionResult{Status: api.StatusCommitted, Verified: true}, api.CompliancePass, "applied"},
			{"r-already", already, api.CompliancePass, "already-compliant"},
			{"r-staged", api.TransactionResult{Status: api.StatusStaged}, api.ComplianceFail, "staged (reboot required)"},
			{"r-rolledback", api.TransactionResult{Status: api.StatusRolledBack, HostUnchanged: true}, api.ComplianceFail, "rolled_back"},
			{"r-unchanged", api.TransactionResult{Status: api.StatusErrored, HostUnchanged: true, Error: errors.New("capture")}, api.ComplianceFail, "errored: capture"},
			{"r-unverified", api.TransactionResult{Status: api.StatusCommitted}, api.ComplianceError, "applied (unverified)"},
			{"r-rbfailed", api.TransactionResult{Status: api.StatusRollbackFailed}, api.ComplianceError, "rollback_failed"},
			{"r-partial", api.TransactionResult{Status: api.StatusPartiallyApplied}, api.ComplianceError, "partially_applied"},
			{"r-skipped", api.TransactionResult{Status: api.StatusErrored, HostUnchanged: true, Error: errors.New("platform")}, api.ComplianceSkipped, "errored: platform"},
		}
		rules := make([]*api.Rule, 0, len(rows)+1)
		result := &api.RemediationResult{}
		for _, r := range rows {
			rules = append(rules, &api.Rule{ID: r.id})
			result.Transactions = append(result.Transactions, r.txr)
			result.Outcomes = append(result.Outcomes, api.RuleOutcome{RuleID: r.id, Status: r.verdict})
		}
		// One more transaction with no outcome.
		rules = append(rules, &api.Rule{ID: "r-noverdict"})
		result.Transactions = append(result.Transactions, api.TransactionResult{Status: api.StatusCommitted, Verified: true})

		var buf bytes.Buffer
		if err := (textRemediationWriter{}).WriteRemediationResult(&buf, "h", rules, result); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		const tally = "1 applied, 1 already-compliant, 1 staged (reboot required), 1 rolled_back, 1 not applied, 4 errors, 1 skipped"
		if !strings.Contains(out, tally) {
			t.Fatalf("tally:\n%s\nwant %q", out, tally)
		}
		for _, r := range rows {
			if !strings.Contains(out, r.id) || !rowHas(out, r.id, r.row) {
				t.Errorf("row %s does not read %q:\n%s", r.id, r.row, out)
			}
		}
		if !rowHas(out, "r-noverdict", "applied (no verdict)") {
			t.Errorf("a row with no outcome is not marked:\n%s", out)
		}
	})
}

// rowHas reports whether the line for ruleID shows status.
func rowHas(out, ruleID, status string) bool {
	for _, line := range strings.Split(out, "\n") {
		f := strings.TrimSpace(line)
		if strings.HasPrefix(f, ruleID+" ") {
			return strings.TrimSpace(strings.TrimPrefix(f, ruleID)) == status
		}
	}
	return false
}

// -o json carries the remediation outcomes, with SkipReason only on a skip,
// and Verified on every transaction. The writer's mirror must keep up with
// api.RemediationResult.
//
// @spec remediation-outcome
// @ac AC-07
func TestJSONRemediationWriterCarriesOutcomes(t *testing.T) {
	t.Run("remediation-outcome/AC-07", func(t *testing.T) {
		result := &api.RemediationResult{
			HostID: "h",
			Transactions: []api.TransactionResult{
				{Status: api.StatusCommitted, Verified: true},
				{Status: api.StatusErrored, HostUnchanged: true},
			},
			Outcomes: []api.RuleOutcome{
				{RuleID: "r-pass", Status: api.CompliancePass, SkipReason: api.SkipPlatformNotApplicable},
				{RuleID: "r-skip", Status: api.ComplianceSkipped, SkipReason: api.SkipPlatformNotApplicable},
			},
		}
		var buf bytes.Buffer
		if err := (jsonRemediationWriter{}).WriteRemediationResult(&buf, "h", nil, result); err != nil {
			t.Fatal(err)
		}
		var got struct {
			HostID       string
			Transactions []map[string]json.RawMessage
			Outcomes     []map[string]json.RawMessage
		}
		if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
			t.Fatalf("%v:\n%s", err, buf.String())
		}
		if len(got.Outcomes) != 2 || len(got.Transactions) != 2 {
			t.Fatalf("decoded %d outcomes and %d transactions:\n%s", len(got.Outcomes), len(got.Transactions), buf.String())
		}
		if _, ok := got.Outcomes[0]["SkipReason"]; ok {
			t.Errorf("a pass carries SkipReason:\n%s", buf.String())
		}
		if string(got.Outcomes[1]["SkipReason"]) != `"platform_not_applicable"` {
			t.Errorf("the skip lost its reason:\n%s", buf.String())
		}
		if string(got.Transactions[0]["Verified"]) != "true" || string(got.Transactions[1]["Verified"]) != "false" {
			t.Errorf("Verified not carried on transactions:\n%s", buf.String())
		}

		buf.Reset()
		if err := (jsonRemediationWriter{}).WriteRemediationResult(&buf, "h", nil, nil); err != nil || buf.String() != "null\n" {
			t.Errorf("nil result encodes as %q, %v", buf.String(), err)
		}

		a, m := reflect.TypeOf(api.RemediationResult{}), reflect.TypeOf(remediationResultJSON{})
		if a.NumField() != m.NumField() {
			t.Fatalf("api.RemediationResult has %d fields, the -o json mirror %d", a.NumField(), m.NumField())
		}
		for i := 0; i < a.NumField(); i++ {
			af, mf := a.Field(i), m.Field(i)
			if af.Name != mf.Name || af.Tag != mf.Tag {
				t.Errorf("field %d: api %s %q, mirror %s %q", i, af.Name, af.Tag, mf.Name, mf.Tag)
			}
			if af.Name != "Outcomes" && af.Type != mf.Type {
				t.Errorf("field %s: api type %s, mirror %s", af.Name, af.Type, mf.Type)
			}
		}
	})
}
