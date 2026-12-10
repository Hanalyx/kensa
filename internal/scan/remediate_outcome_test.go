package scan_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/scan"
)

// remediableRule is a sysctl rule with a remediation, so remediate runs the
// engine when its check fails.
func remediableRule(id string) *api.Rule {
	r := minimalRule(id)
	r.Severity = "high"
	r.References = map[string]interface{}{"nist_800_53": []interface{}{"SC-7"}}
	return r
}

// failingPreCheck answers the rule's check with a value that fails it.
func failingPreCheck() *fakeTransport {
	return &fakeTransport{results: map[string]api.CommandResult{
		"sysctl -n 'net.ipv4.ip_forward'": {Stdout: "1"},
	}}
}

// erroringPreCheckTransport cannot run the rule's check at all.
type erroringPreCheckTransport struct{ fakeTransport }

func (t *erroringPreCheckTransport) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if cmd == "sysctl -n 'net.ipv4.ip_forward'" {
		return nil, errors.New("induced transport failure on the check")
	}
	return t.fakeTransport.Run(ctx, cmd)
}

// recheckEnvelope is a signed-record shape with the post-apply re-check
// entry the engine writes.
func recheckEnvelope(detail string) *api.EvidenceEnvelope {
	return &api.EvidenceEnvelope{ValidatorResults: []api.ValidatorResult{{Name: "post-apply-recheck", Passed: true, Detail: detail}}}
}

// Every transaction status maps to the verdict its evidence supports. A
// pass needs a verified commit; a fail needs a failing check before the
// transaction and a host it left unchanged or only staged; anything else
// is an error, which is non-nil exactly then.
//
// @spec remediation-outcome
// @ac AC-02
func TestRemediate_OutcomeOfEachTransactionStatus(t *testing.T) {
	t.Run("remediation-outcome/AC-02", func(t *testing.T) {
		boom := errors.New("induced engine error")
		cases := []struct {
			name      string
			preErrors bool
			txr       api.TransactionResult
			want      api.ComplianceStatus
			detail    string
			evidence  bool
			err       string
		}{
			{name: "verified commit", txr: api.TransactionResult{Status: api.StatusCommitted, Verified: true},
				want: api.CompliancePass, detail: "remediated; the rule's check passes after apply"},
			{name: "unverified commit, re-check could not read the host",
				txr:  api.TransactionResult{Status: api.StatusCommitted, Envelope: recheckEnvelope("unverified: post-apply re-check could not read host state")},
				want: api.ComplianceError, detail: "unverified: post-apply re-check could not read host state",
				err: "remediation applied but not verified by the rule's check: unverified: post-apply re-check could not read host state"},
			{name: "unverified commit, re-check did not run",
				txr:  api.TransactionResult{Status: api.StatusCommitted, Envelope: &api.EvidenceEnvelope{}},
				want: api.ComplianceError, detail: "the rule's check did not run after apply",
				err: "remediation applied but not verified by the rule's check: the rule's check did not run after apply"},
			{name: "verified commit whose cleanup failed", txr: api.TransactionResult{Status: api.StatusCommitted, Verified: true, Error: boom},
				want: api.CompliancePass, detail: "remediated; the rule's check passes after apply"},
			{name: "staged", txr: api.TransactionResult{Status: api.StatusStaged},
				want: api.ComplianceFail, detail: "reboot required to load", evidence: true},
			{name: "rolled back, host unchanged", txr: api.TransactionResult{Status: api.StatusRolledBack, HostUnchanged: true},
				want: api.ComplianceFail, detail: "rolled_back", evidence: true},
			{name: "errored before apply, host unchanged", txr: api.TransactionResult{Status: api.StatusErrored, HostUnchanged: true, Error: boom},
				want: api.ComplianceFail, detail: "induced engine error", evidence: true},
			{name: "rolled back, host not shown unchanged", txr: api.TransactionResult{Status: api.StatusRolledBack},
				want: api.ComplianceError, detail: "rolled_back", err: "remediation ended rolled_back without proof of the host's state"},
			{name: "errored, host changed", txr: api.TransactionResult{Status: api.StatusErrored, Error: boom},
				want: api.ComplianceError, detail: "induced engine error", err: "induced engine error"},
			{name: "rollback failed", txr: api.TransactionResult{Status: api.StatusRollbackFailed},
				want: api.ComplianceError, detail: "rollback_failed", err: "remediation ended rollback_failed without proof of the host's state"},
			{name: "partially applied", txr: api.TransactionResult{Status: api.StatusPartiallyApplied, Error: boom},
				want: api.ComplianceError, detail: "induced engine error", err: "induced engine error"},
			{name: "recovered", txr: api.TransactionResult{Status: api.StatusRecovered, HostUnchanged: true},
				want: api.ComplianceError, detail: "recovered", err: "remediation ended recovered without proof of the host's state"},
			// A check that could not run before the transaction cannot stand
			// behind a fail, whatever the transaction did.
			{name: "check errored, then rolled back unchanged", preErrors: true,
				txr:  api.TransactionResult{Status: api.StatusRolledBack, HostUnchanged: true},
				want: api.ComplianceError, detail: "rolled_back", err: "remediation ended rolled_back without proof of the host's state"},
			{name: "check errored, then staged", preErrors: true, txr: api.TransactionResult{Status: api.StatusStaged},
				want: api.ComplianceError, detail: "reboot required to load", err: "remediation ended staged without proof of the host's state"},
			{name: "check errored, then errored unchanged", preErrors: true,
				txr:  api.TransactionResult{Status: api.StatusErrored, HostUnchanged: true, Error: boom},
				want: api.ComplianceError, detail: "induced engine error", err: "induced engine error"},
			{name: "check errored, then a verified commit", preErrors: true,
				txr:  api.TransactionResult{Status: api.StatusCommitted, Verified: true},
				want: api.CompliancePass, detail: "remediated; the rule's check passes after apply"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var tp api.Transport = failingPreCheck()
				if tc.preErrors {
					tp = &erroringPreCheckTransport{}
				}
				txr := tc.txr
				txr.TransactionID = uuid.New()
				eng := &fakeEngine{result: &txr}
				res, err := scan.New(eng).Remediate(context.Background(), tp, []*api.Rule{remediableRule("rule-x")})
				if err != nil {
					t.Fatal(err)
				}
				if eng.runs != 1 || len(res.Outcomes) != 1 || len(res.Transactions) != 1 {
					t.Fatalf("runs=%d outcomes=%d transactions=%d", eng.runs, len(res.Outcomes), len(res.Transactions))
				}
				o := res.Outcomes[0]
				if o.Status != tc.want || o.Detail != tc.detail {
					t.Errorf("outcome %s %q, want %s %q", o.Status, o.Detail, tc.want, tc.detail)
				}
				if (o.Err != nil) != (o.Status == api.ComplianceError) {
					t.Errorf("Err=%v on a %s outcome; Err must be non-nil exactly on an error", o.Err, o.Status)
				}
				if tc.err != "" && (o.Err == nil || o.Err.Error() != tc.err) {
					t.Errorf("Err=%v, want %q", o.Err, tc.err)
				}
				if tc.txr.Error != nil && tc.want == api.ComplianceError && !strings.HasPrefix(tc.err, "remediation") && !errors.Is(o.Err, tc.txr.Error) {
					t.Errorf("Err=%v does not carry the transaction's error", o.Err)
				}
				if got := len(o.Evidence) > 0; got != tc.evidence {
					t.Errorf("evidence present=%v, want %v: %+v", got, tc.evidence, o.Evidence)
				}
				if o.RuleID != "rule-x" || o.Severity != "high" || len(o.FrameworkRefs) == 0 || o.SkipReason != api.SkipUnspecified {
					t.Errorf("identity fields: %+v", o)
				}
			})
		}
	})
}

// sequenceTransport answers the rule's check with "1" (failing) the first
// time and "0" (passing) after that, so the pre-check fails and the engine's
// post-apply re-check passes.
type sequenceTransport struct {
	fakeTransport
	calls int
}

func (t *sequenceTransport) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if cmd == "sysctl -n 'net.ipv4.ip_forward'" {
		t.calls++
		if t.calls == 1 {
			return &api.CommandResult{Stdout: "1"}, nil
		}
		return &api.CommandResult{Stdout: "0"}, nil
	}
	return t.fakeTransport.Run(ctx, cmd)
}

// Through the real engine: a commit whose re-check passed is a pass, and the
// same commit with the re-check disabled is an error that says so.
//
// @spec remediation-outcome
// @ac AC-03
func TestRemediate_OutcomeThroughTheEngine(t *testing.T) {
	t.Run("remediation-outcome/AC-03", func(t *testing.T) {
		for _, recheck := range []bool{true, false} {
			reg := handler.NewRegistry()
			reg.Register(&engine.FakeHandler{HandlerName: "sysctl_set", IsCapturable: true})
			eng := engine.New(engine.WithRegistry(reg), engine.WithPostApplyRecheck(recheck))
			res, err := scan.New(eng).Remediate(context.Background(), &sequenceTransport{}, []*api.Rule{remediableRule("rule-e2e")})
			if err != nil {
				t.Fatal(err)
			}
			txr, o := res.Transactions[0], res.Outcomes[0]
			if txr.Status != api.StatusCommitted || txr.AlreadyCompliant {
				t.Fatalf("recheck=%v: transaction %s already=%v; want a real commit", recheck, txr.Status, txr.AlreadyCompliant)
			}
			if recheck {
				if !txr.Verified || o.Status != api.CompliancePass || o.Err != nil {
					t.Errorf("re-check on: verified=%v outcome=%s err=%v; want a verified pass", txr.Verified, o.Status, o.Err)
				}
				continue
			}
			if txr.Verified || o.Status != api.ComplianceError || o.Err == nil ||
				o.Detail != "the rule's check did not run after apply" {
				t.Errorf("re-check off: verified=%v outcome=%s %q err=%v; want an unverified error", txr.Verified, o.Status, o.Detail, o.Err)
			}
		}
	})
}

// The skips remediate decides carry their reason, as in a scan, and never
// reach the engine. An invalid `when` is an error. A rule the engine could
// not run is an error carrying the engine's error.
//
// @spec remediation-outcome
// @ac AC-04
func TestRemediate_SkipsAndErrorsBeforeTheEngine(t *testing.T) {
	t.Run("remediation-outcome/AC-04", func(t *testing.T) {
		tp := skipTransport("-w /etc/passwd -p wa -k audit_rules_usergroup_modification")
		eng := &fakeEngine{}
		sink := &recordingSink{}
		res, err := scan.New(eng, scan.WithProgress(sink)).Remediate(context.Background(), tp, []*api.Rule{
			rhelMinRule("rule-platform", 9),
			notApplicableRule("rule-noimpl"),
			auditWatchRule("rule-ambiguous"),
			malformedWhenRule("rule-badwhen"),
		})
		if err != nil {
			t.Fatal(err)
		}
		if eng.runs != 0 {
			t.Fatalf("the engine ran %d times", eng.runs)
		}
		want := []struct {
			status api.ComplianceStatus
			reason api.SkipReason
		}{
			{api.ComplianceSkipped, api.SkipPlatformNotApplicable},
			{api.ComplianceSkipped, api.SkipImplementationUnavailable},
			{api.ComplianceSkipped, api.SkipAmbiguousEvidence},
			{api.ComplianceError, api.SkipUnspecified},
		}
		if len(res.Outcomes) != len(want) || len(res.Transactions) != len(want) {
			t.Fatalf("outcomes=%d transactions=%d, want %d each", len(res.Outcomes), len(res.Transactions), len(want))
		}
		for i, w := range want {
			o := res.Outcomes[i]
			if o.Status != w.status || o.SkipReason != w.reason {
				t.Errorf("%s: %s/%q, want %s/%q", o.RuleID, o.Status, o.SkipReason, w.status, w.reason)
			}
			if (o.Err != nil) != (o.Status == api.ComplianceError) || o.Detail == "" {
				t.Errorf("%s: err=%v detail=%q", o.RuleID, o.Err, o.Detail)
			}
		}
		if len(res.Outcomes[2].Evidence) == 0 {
			t.Error("the ambiguous skip lost the evidence that made it ambiguous")
		}
		// Progress agrees with the verdict: a rule with no implementation is
		// a skip, not an error.
		for _, u := range sink.got {
			if u.RuleID == "rule-noimpl" && (!u.Skipped || u.Errored) {
				t.Errorf("progress for rule-noimpl: skipped=%v errored=%v", u.Skipped, u.Errored)
			}
			if u.RuleID == "rule-badwhen" && (u.Skipped || !u.Errored) {
				t.Errorf("progress for rule-badwhen: skipped=%v errored=%v", u.Skipped, u.Errored)
			}
		}

		failing := &failingEngine{err: errors.New("induced run failure")}
		res, err = scan.New(failing).Remediate(context.Background(), failingPreCheck(), []*api.Rule{remediableRule("rule-runerr")})
		if err != nil {
			t.Fatal(err)
		}
		if o := res.Outcomes[0]; o.Status != api.ComplianceError || !errors.Is(o.Err, failing.err) {
			t.Errorf("engine Run error: outcome %s err=%v", o.Status, o.Err)
		}
	})
}

// failingEngine returns err from every Run.
type failingEngine struct {
	fakeEngine
	err error
}

func (e *failingEngine) Run(context.Context, api.Transport, *api.Transaction, bool) (*api.TransactionResult, error) {
	return nil, e.err
}

// Outcomes is index-aligned with Transactions, one per rule and in input
// order, including on the partial result returned when a recovery holds
// the store.
//
// @spec remediation-outcome
// @ac AC-05
func TestRemediate_OutcomesAlignWithTransactions(t *testing.T) {
	t.Run("remediation-outcome/AC-05", func(t *testing.T) {
		tp := skipTransport("")
		tp.results["sysctl -n 'net.ipv4.ip_forward'"] = api.CommandResult{Stdout: "1"}
		rules := []*api.Rule{
			rhelMinRule("rule-platform", 9),
			sysctlRule("rule-compliant", "low", "net.ipv4.ip_forward", "1"),
			remediableRule("rule-fixed"),
			remediableRule("rule-held"),
			remediableRule("rule-never"),
		}
		eng := &recoverOnEngine{failOn: 2}
		res, err := scan.New(eng).Remediate(context.Background(), tp, rules)
		if !errors.Is(err, api.ErrRecoverActive) {
			t.Fatalf("err=%v, want ErrRecoverActive", err)
		}
		if len(res.Outcomes) != 3 || len(res.Transactions) != 3 {
			t.Fatalf("outcomes=%d transactions=%d, want 3 each on the partial result", len(res.Outcomes), len(res.Transactions))
		}
		wantIDs := []string{"rule-platform", "rule-compliant", "rule-fixed"}
		wantStatus := []api.ComplianceStatus{api.ComplianceSkipped, api.CompliancePass, api.CompliancePass}
		for i := range wantIDs {
			if res.Outcomes[i].RuleID != wantIDs[i] || res.Outcomes[i].Status != wantStatus[i] {
				t.Errorf("outcome %d: %s %s, want %s %s", i, res.Outcomes[i].RuleID, res.Outcomes[i].Status, wantIDs[i], wantStatus[i])
			}
		}
		if !res.Transactions[1].AlreadyCompliant || res.Transactions[2].AlreadyCompliant {
			t.Errorf("transactions are not aligned with outcomes: %+v", res.Transactions)
		}
	})
}

// recoverOnEngine commits a verified change until its failOn-th Run, which
// reports that a recovery holds the store.
type recoverOnEngine struct {
	fakeEngine
	failOn int
	n      int
}

func (e *recoverOnEngine) Run(_ context.Context, _ api.Transport, txn *api.Transaction, _ bool) (*api.TransactionResult, error) {
	e.n++
	if e.n == e.failOn {
		return nil, api.ErrRecoverActive
	}
	return &api.TransactionResult{TransactionID: txn.ID, Status: api.StatusCommitted, Verified: true}, nil
}
