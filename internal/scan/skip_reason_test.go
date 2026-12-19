package scan_test

import (
	"context"
	"testing"

	"github.com/Hanalyx/kensa/internal/check"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/detect"
	"github.com/Hanalyx/kensa/internal/scan"
)

// oneCheckRule is a rule whose only implementation runs check c.
func oneCheckRule(id string, c api.Check) *api.Rule {
	return &api.Rule{
		ID: id, Severity: "medium", Transactional: true,
		Implementations: []api.Implementation{{Default: true, Check: c,
			Remediation: api.Remediation{Mechanism: "manual"}}},
	}
}

var (
	// emptySetCheck declares no authorized members, so it needs operator
	// configuration.
	emptySetCheck = api.Check{Method: "set_compare",
		Params: api.Params{"observed_command": "list-members", "authorized": ""}}
	// thresholdCheck exits its not_assessable_exit because no threshold is
	// declared.
	thresholdCheck = api.Check{Method: "command",
		Params: api.Params{"cmd": "threshold-check", "not_assessable_exit": 3}}
	// advisoryCheck exits the same not_assessable_exit because the host
	// cannot be read, as the stock flaw-remediation-window rule does when
	// dnf cannot read the advisory metadata.
	advisoryCheck = api.Check{Method: "command",
		Params: api.Params{"cmd": "advisory-check", "not_assessable_exit": 3}}
	// otherSetCheck is a second check that needs a declared set.
	otherSetCheck = api.Check{Method: "set_compare",
		Params: api.Params{"observed_command": "list-other-members", "authorized": ""}}
	// auditCheck reads the loaded audit ruleset.
	auditCheck = api.Check{Method: "audit_rule_exists",
		Params: api.Params{"rule": "-w /etc/passwd -p wa -k identity"}}
	// failingCheck errors: the command cannot be run.
	failingCheck = api.Check{Method: "no_such_method", Params: api.Params{}}
)

// skipTransport answers the commands the checks above run. auditctl answers
// with listing when it is non-empty, and fails as it does on a host without
// the audit-rules package otherwise.
func skipTransport(listing string) *fakeTransport {
	audit := api.CommandResult{ExitCode: 127, Stderr: "auditctl: command not found"}
	if listing != "" {
		audit = api.CommandResult{Stdout: listing}
	}
	return &fakeTransport{results: map[string]api.CommandResult{
		detect.OSReleaseCommand: osReleaseResult("rhel", "8.10"),
		"threshold-check":       {Stdout: "no window is declared", ExitCode: 3},
		"advisory-check": {Stdout: "could not read security advisory metadata, so the age of any uncorrected\n" +
			"flaw is unknown. Check repository access on this host.", ExitCode: 3},
		"auditctl -l": audit,
		check.SysctlReadCommand("net.ipv4.ip_forward"): {Stdout: "0"},
	}}
}

// The two skips the scan decides itself carry their reason; a verdict and an
// error carry none, and nothing else about any outcome moves.
//
// @spec scan-compliance-outcome
// @ac AC-12
func TestScan_SkipReasonOfTheScanSkips(t *testing.T) {
	t.Run("scan-compliance-outcome/AC-12", func(t *testing.T) {
		res, err := scan.New(nil).Scan(context.Background(), skipTransport(""), []*api.Rule{
			rhelMinRule("rule-platform", 9),
			notApplicableRule("rule-noimpl"),
			sysctlRule("rule-pass", "low", "net.ipv4.ip_forward", "0"),
			sysctlRule("rule-fail", "low", "net.ipv4.ip_forward", "1"),
			oneCheckRule("rule-error", failingCheck),
		})
		if err != nil {
			t.Fatal(err)
		}
		want := []struct {
			status api.ComplianceStatus
			reason api.SkipReason
			detail string
			txn    api.TransactionStatus
		}{
			{api.ComplianceSkipped, api.SkipPlatformNotApplicable, "", api.StatusErrored},
			{api.ComplianceSkipped, api.SkipImplementationUnavailable, "no applicable implementation for this host", api.StatusErrored},
			{api.CompliancePass, api.SkipUnspecified, "", api.StatusCommitted},
			{api.ComplianceFail, api.SkipUnspecified, "", api.StatusRolledBack},
			{api.ComplianceError, api.SkipUnspecified, "", api.StatusErrored},
		}
		for i, w := range want {
			o := res.Outcomes[i]
			if o.Status != w.status || o.SkipReason != w.reason {
				t.Errorf("%s: got %s/%q, want %s/%q", o.RuleID, o.Status, o.SkipReason, w.status, w.reason)
			}
			if w.detail != "" && o.Detail != w.detail {
				t.Errorf("%s: detail %q, want %q", o.RuleID, o.Detail, w.detail)
			}
			if (o.Err != nil) != (w.status == api.ComplianceError) {
				t.Errorf("%s: Err %v with status %s", o.RuleID, o.Err, o.Status)
			}
			if got := res.Transactions[i].Status; got != w.txn {
				t.Errorf("%s: transaction %s, want %s", o.RuleID, got, w.txn)
			}
		}
		// The transaction record names the rule before the same text.
		if d := res.Outcomes[0].Detail; d == "" || "rule-platform: "+d != res.Transactions[0].Error.Error() {
			t.Errorf("platform skip detail %q does not match its transaction error %q", d, res.Transactions[0].Error)
		}
	})
}

// Each not-assessable check carries the reason its producer gives, and its
// Detail is the check's error text, byte for byte. An audit check whose
// ruleset cannot be read is not one of them: it is an error when auditctl is
// installed and a fail when it is not (check-outcome-contract C-01, C-03),
// and either carries an empty SkipReason.
//
// @spec scan-compliance-outcome
// @ac AC-13
func TestScan_SkipReasonOfNotAssessableChecks(t *testing.T) {
	t.Run("scan-compliance-outcome/AC-13", func(t *testing.T) {
		cases := []struct {
			name    string
			rule    *api.Rule
			listing string
			reason  api.SkipReason
			detail  string
		}{
			{"no declared members", oneCheckRule("r-set", emptySetCheck), "", api.SkipConfigurationRequired,
				"check: not assessable on this host: no authorized members are declared, so there is nothing to compare against. " +
					"Declare them as a list variable, for example in <config-dir>/defaults.yml, or pass --var NAME=a,b"},
			// One exit code covers more than one cause in a script, so a
			// command check's not_assessable_exit gives no reason, whether
			// the cause was a missing value or an unreadable host.
			{"not_assessable_exit, no value declared", oneCheckRule("r-threshold", thresholdCheck), "", api.SkipUnspecified,
				"check: not assessable on this host: no window is declared"},
			{"not_assessable_exit, host unreadable", oneCheckRule("r-advisory", advisoryCheck), "", api.SkipUnspecified,
				"check: not assessable on this host: could not read security advisory metadata, so the age of any uncorrected\n" +
					"flaw is unknown. Check repository access on this host."},
			{"ambiguous", oneCheckRule("r-ambiguous", auditCheck), "-w /etc/passwd -p wa -k identity", api.SkipAmbiguousEvidence, ""},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res, err := scan.New(nil).Scan(context.Background(), skipTransport(tc.listing), []*api.Rule{tc.rule})
				if err != nil {
					t.Fatal(err)
				}
				o := res.Outcomes[0]
				if o.Status != api.ComplianceSkipped || o.SkipReason != tc.reason || o.Err != nil {
					t.Fatalf("got %s/%q err=%v (detail %q), want skipped/%q", o.Status, o.SkipReason, o.Err, o.Detail, tc.reason)
				}
				if tc.detail != "" && o.Detail != tc.detail {
					t.Errorf("detail changed:\n got %q\nwant %q", o.Detail, tc.detail)
				}
				if tc.rule.ID+": "+o.Detail != res.Transactions[0].Error.Error() {
					t.Errorf("detail %q is not the check error %q", o.Detail, res.Transactions[0].Error)
				}
			})
		}
		for _, tc := range []struct {
			name      string
			installed int // the auditctl probe's exit status
			status    api.ComplianceStatus
		}{
			{"auditctl installed, listing fails", 0, api.ComplianceError},
			{"auditctl not installed", 1, api.ComplianceFail},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tp := skipTransport("")
				tp.results[auditctlPresent] = api.CommandResult{ExitCode: tc.installed}
				res, err := scan.New(nil).Scan(context.Background(), tp, []*api.Rule{oneCheckRule("r-audit", auditCheck)})
				if err != nil {
					t.Fatal(err)
				}
				if o := res.Outcomes[0]; o.Status != tc.status || o.SkipReason != api.SkipUnspecified || (o.Err != nil) != (tc.status == api.ComplianceError) {
					t.Errorf("got %s/%q err=%v (detail %q), want %s with no reason", o.Status, o.SkipReason, o.Err, o.Detail, tc.status)
				}
			})
		}
	})
}

// auditctlPresent is the probe audit_rule_exists sends when auditctl -l fails.
const auditctlPresent = "command -v auditctl >/dev/null 2>&1 || [ -e /sbin/auditctl ] || [ -e /usr/sbin/auditctl ]"

// A multi check speaks for its children only when they agree.
//
// @spec scan-compliance-outcome
// @ac AC-14
func TestScan_SkipReasonOfMultiChecks(t *testing.T) {
	t.Run("scan-compliance-outcome/AC-14", func(t *testing.T) {
		multi := func(children ...api.Check) api.Check {
			return api.Check{Method: "multi", Checks: children}
		}
		cases := []struct {
			name   string
			check  api.Check
			status api.ComplianceStatus
			reason api.SkipReason
		}{
			{"agreeing children", multi(emptySetCheck, otherSetCheck), api.ComplianceSkipped, api.SkipConfigurationRequired},
			{"agreeing, nested", multi(emptySetCheck, multi(otherSetCheck, emptySetCheck)), api.ComplianceSkipped, api.SkipConfigurationRequired},
			// The audit child is ambiguous: skipTransport gets a listing below.
			{"disagreeing children", multi(emptySetCheck, auditCheck), api.ComplianceSkipped, api.SkipUnspecified},
			{"disagreeing, nested", multi(emptySetCheck, multi(otherSetCheck, auditCheck)), api.ComplianceSkipped, api.SkipUnspecified},
			{"a reason beside an unspecified one", multi(emptySetCheck, thresholdCheck), api.ComplianceSkipped, api.SkipUnspecified},
			{"not assessable beside an error", multi(emptySetCheck, failingCheck), api.ComplianceError, api.SkipUnspecified},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res, err := scan.New(nil).Scan(context.Background(), skipTransport("-w /etc/passwd -p wa -k identity"), []*api.Rule{oneCheckRule("r-multi", tc.check)})
				if err != nil {
					t.Fatal(err)
				}
				if o := res.Outcomes[0]; o.Status != tc.status || o.SkipReason != tc.reason {
					t.Errorf("got %s/%q (detail %q), want %s/%q", o.Status, o.SkipReason, o.Detail, tc.status, tc.reason)
				}
			})
		}
	})
}
