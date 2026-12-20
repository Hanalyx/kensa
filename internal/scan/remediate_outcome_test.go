package scan_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/check"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/output"
	"github.com/Hanalyx/kensa/internal/progress"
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
const (
	refusedReason    = "audit_rule_set: refusing: the rule duplicates one in /etc/audit/rules.d/10-base.rules"
	refusedUnchecked = "the remediation was refused before any change, but the rule's check could not run before it, so the verdict is not known"
	refusedWhy       = "verdict not known: the rule's check could not run before the change"
)

// refusedTxn is a transaction whose one step was refused before any change.
func refusedTxn() api.TransactionResult {
	return api.TransactionResult{Status: api.StatusRefused, HostUnchanged: true,
		Steps: []api.StepResult{{StepIndex: 0, Mechanism: "audit_rule_set", Success: false, Detail: refusedReason}}}
}

func failingPreCheck() *fakeTransport {
	return &fakeTransport{results: map[string]api.CommandResult{
		check.SysctlReadCommand("net.ipv4.ip_forward"): {Stdout: "1"},
	}}
}

// erroringPreCheckTransport cannot run the rule's check at all.
type erroringPreCheckTransport struct{ fakeTransport }

func (t *erroringPreCheckTransport) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if cmd == check.SysctlReadCommand("net.ipv4.ip_forward") {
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
			{name: "refused before any change", txr: refusedTxn(),
				want: api.ComplianceFail, detail: refusedReason, evidence: true},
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
			{name: "check errored, then refused", preErrors: true, txr: refusedTxn(),
				want: api.ComplianceError, detail: refusedReason + "; " + refusedWhy, err: refusedUnchecked},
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
	if cmd == check.SysctlReadCommand("net.ipv4.ip_forward") {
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

// Through the real engine: a handler that refuses before any change gives a
// refused transaction, and the rule's outcome is fail with the refusal as
// its detail, the live row REFUSED, and no later re-check of earlier passes
// (the host is unchanged).
//
// @spec remediation-outcome
// @ac AC-03
func TestRemediate_RefusalThroughTheEngine(t *testing.T) {
	t.Run("remediation-outcome/AC-03", func(t *testing.T) {
		reg := handler.NewRegistry()
		reg.Register(&engine.FakeHandler{HandlerName: "sysctl_set", IsCapturable: true,
			CapturePreState: &api.PreState{Mechanism: "sysctl_set", Capturable: true, Data: map[string]interface{}{"value": "1"}},
			ApplyErr:        fmt.Errorf("%s: %w", refusedReason, api.ErrRefused)})
		rules := []*api.Rule{remediableRule("rule-refused")}
		var buf bytes.Buffer
		sw := output.NewStreamScanWriter(&buf, false, rules)
		res, err := scan.New(engine.New(engine.WithRegistry(reg)), scan.WithProgress(sw)).Remediate(context.Background(), failingPreCheck(), rules)
		if err != nil {
			t.Fatal(err)
		}
		sw.Summary()
		txr, o := res.Transactions[0], res.Outcomes[0]
		if txr.Status != api.StatusRefused || !txr.HostUnchanged {
			t.Fatalf("transaction %s, HostUnchanged=%v (error %v); want refused", txr.Status, txr.HostUnchanged, txr.Error)
		}
		if o.Status != api.ComplianceFail || o.Detail != refusedReason || o.Err != nil || len(o.Evidence) == 0 {
			t.Errorf("outcome %s %q err=%v evidence=%d; want fail with the refusal and the pre-check evidence", o.Status, o.Detail, o.Err, len(o.Evidence))
		}
		out := buf.String()
		if f := strings.Fields(out); len(f) == 0 || f[0] != "REFUSED" || !strings.Contains(out, refusedReason) || !strings.Contains(out, "1 failed (1 refused, host unchanged)") {
			t.Errorf("live rows:\n%s\nwant a REFUSED row with the reason, counted once", out)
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
		tp.results[check.SysctlReadCommand("net.ipv4.ip_forward")] = api.CommandResult{Stdout: "1"}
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

// sysctlHost is a fake host whose sysctl values the rules read and the
// sysctlSetter handler writes. A value of "ERR" makes the read fail.
type sysctlHost struct {
	fakeTransport
	values map[string]string
	reads  []string
}

func (h *sysctlHost) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	for k, v := range h.values {
		if cmd == check.SysctlReadCommand(k) {
			h.reads = append(h.reads, k)
			if v == "ERR" {
				return nil, errors.New("induced read failure")
			}
			return &api.CommandResult{Stdout: v}, nil
		}
	}
	return h.fakeTransport.Run(ctx, cmd)
}

// sysctlSetter writes params["value"] to params["key"] on the sysctlHost,
// and when params["breaks"] names a key, makes that key unreadable.
type sysctlSetter struct {
	*engine.FakeHandler
	host *sysctlHost
}

func (s sysctlSetter) Apply(ctx context.Context, tr api.Transport, p api.Params, pre *api.PreState) (*api.StepResult, error) {
	s.host.values[p["key"].(string)] = p["value"].(string)
	if b, ok := p["breaks"].(string); ok {
		s.host.values[b] = "ERR"
	}
	return s.FakeHandler.Apply(ctx, tr, p, pre)
}

// setRule wants key at want, and its remediation sets it, plus extra params.
func setRule(id, key, want string, extra api.Params) *api.Rule {
	params := api.Params{"key": key, "value": want}
	for k, v := range extra {
		params[k] = v
	}
	return &api.Rule{ID: id, Severity: "medium", Transactional: true, Implementations: []api.Implementation{{
		Default:     true,
		Check:       api.Check{Method: "sysctl_value", Params: api.Params{"key": key, "expected": want}},
		Remediation: api.Remediation{Mechanism: "sysctl_set", Params: params},
	}}}
}

// A pass is re-checked after the last rule. Two rules that want the same
// key at different values both commit verified, but the host ends at the
// second value, so the first rule's pass becomes a fail, and its live row
// is replaced. An already-compliant pass that a later rule breaks fails
// too, and a pass whose check can no longer run becomes an error. A pass
// no later rule could have touched is not re-checked.
//
// @spec remediation-outcome
// @ac AC-09
func TestRemediate_PassesAreRecheckedAfterTheLastRule(t *testing.T) {
	t.Run("remediation-outcome/AC-09", func(t *testing.T) {
		cases := []struct {
			name  string
			start map[string]string
			rules []*api.Rule
			want  []api.ComplianceStatus
		}{
			{"two rules fight over one key", map[string]string{"net.ipv4.ip_forward": "2"},
				[]*api.Rule{setRule("r-a", "net.ipv4.ip_forward", "0", nil), setRule("r-b", "net.ipv4.ip_forward", "1", nil)},
				[]api.ComplianceStatus{api.ComplianceFail, api.CompliancePass}},
			{"a later rule breaks an already-compliant one", map[string]string{"net.ipv4.ip_forward": "0"},
				[]*api.Rule{setRule("r-a", "net.ipv4.ip_forward", "0", nil), setRule("r-b", "net.ipv4.ip_forward", "1", nil)},
				[]api.ComplianceStatus{api.ComplianceFail, api.CompliancePass}},
			{"a later rule makes the check unreadable", map[string]string{"k.a": "2", "k.b": "2"},
				[]*api.Rule{setRule("r-a", "k.a", "0", nil), setRule("r-b", "k.b", "1", api.Params{"breaks": "k.a"})},
				[]api.ComplianceStatus{api.ComplianceError, api.CompliancePass}},
			{"rules that do not overlap", map[string]string{"k.a": "2", "k.b": "2"},
				[]*api.Rule{setRule("r-a", "k.a", "0", nil), setRule("r-b", "k.b", "1", nil)},
				[]api.ComplianceStatus{api.CompliancePass, api.CompliancePass}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				host := &sysctlHost{values: tc.start}
				reg := handler.NewRegistry()
				reg.Register(sysctlSetter{FakeHandler: &engine.FakeHandler{HandlerName: "sysctl_set", IsCapturable: true}, host: host})
				eng := engine.New(engine.WithRegistry(reg))
				sink := &recordingSink{}
				res, err := scan.New(eng, scan.WithProgress(sink)).Remediate(context.Background(), host, tc.rules)
				if err != nil {
					t.Fatal(err)
				}
				for i, w := range tc.want {
					o := res.Outcomes[i]
					if o.Status != w {
						t.Errorf("%s: %s %q, want %s", o.RuleID, o.Status, o.Detail, w)
					}
					if (o.Err != nil) != (o.Status == api.ComplianceError) {
						t.Errorf("%s: Err=%v on %s", o.RuleID, o.Err, o.Status)
					}
					if o.Status != api.CompliancePass && !strings.HasPrefix(o.Detail, "passed when its own rule was done, but a later rule in this run may have changed the host: ") {
						t.Errorf("%s: detail %q does not say a later rule changed the host", o.RuleID, o.Detail)
					}
					// A revised fail carries the evidence of the check run
					// after the last rule, which shows the final value.
					if o.Status == api.ComplianceFail {
						final := host.values[tc.rules[i].Implementations[0].Check.Params["key"].(string)]
						if !evidenceShows(o.Evidence, final) {
							t.Errorf("%s: evidence %+v does not show the final value %q", o.RuleID, o.Evidence, final)
						}
					}
					// The last progress row for the rule matches its outcome.
					var last progress.Update
					for _, u := range sink.got {
						if u.RuleID == o.RuleID {
							last = u
						}
					}
					if last.OK != (o.Status == api.CompliancePass) || last.Errored != (o.Status == api.ComplianceError) {
						t.Errorf("%s: last progress ok=%v errored=%v for a %s outcome", o.RuleID, last.OK, last.Errored, o.Status)
					}
				}
			})
		}
	})
}

// A multi check whose ambiguous part sits beside a part that failed to run
// is an error on remediate, as on a scan, and still never reaches the
// engine.
//
// @spec remediation-outcome
// @ac AC-04
func TestRemediate_AmbiguousBesideAnErrorIsAnError(t *testing.T) {
	t.Run("remediation-outcome/AC-04", func(t *testing.T) {
		rule := oneCheckRule("r-mixed", api.Check{Method: "multi", Checks: []api.Check{auditCheck, failingCheck}})
		eng := &fakeEngine{}
		res, err := scan.New(eng).Remediate(context.Background(), skipTransport("-w /etc/passwd -p wa -k audit_rules_usergroup_modification"), []*api.Rule{rule})
		if err != nil {
			t.Fatal(err)
		}
		if eng.runs != 0 {
			t.Fatalf("the engine ran %d times", eng.runs)
		}
		o := res.Outcomes[0]
		if o.Status != api.ComplianceError || o.Err == nil || o.SkipReason != api.SkipUnspecified {
			t.Errorf("outcome %s err=%v reason=%q; want an error", o.Status, o.Err, o.SkipReason)
		}
		if !errors.Is(o.Err, check.ErrAmbiguousEvidence) || !strings.Contains(o.Detail, "unknown method") {
			t.Errorf("the error does not carry both parts: %q", o.Detail)
		}
	})
}

// The live rows and their tally follow the verdict for every transaction
// status: FIXED only for a verified commit, and ERROR for every outcome
// whose result is not known.
//
// @spec remediation-outcome
// @ac AC-10
func TestRemediate_StreamFollowsTheVerdict(t *testing.T) {
	t.Run("remediation-outcome/AC-10", func(t *testing.T) {
		boom := errors.New("induced engine error")
		cases := []struct {
			name      string
			preErrors bool
			txr       api.TransactionResult
			word      string
			tally     string
		}{
			{"verified commit", false, api.TransactionResult{Status: api.StatusCommitted, Verified: true}, "FIXED", "1 fixed"},
			{"unverified commit", false, api.TransactionResult{Status: api.StatusCommitted}, "ERROR", "1 errored"},
			{"staged", false, api.TransactionResult{Status: api.StatusStaged}, "STAGED", "1 staged"},
			{"rolled back unchanged", false, api.TransactionResult{Status: api.StatusRolledBack, HostUnchanged: true}, "FAIL", "1 failed"},
			{"errored unchanged", false, api.TransactionResult{Status: api.StatusErrored, HostUnchanged: true, Error: boom}, "FAIL", "1 failed"},
			{"errored, host changed", false, api.TransactionResult{Status: api.StatusErrored, Error: boom}, "ERROR", "1 errored"},
			{"rollback failed", false, api.TransactionResult{Status: api.StatusRollbackFailed}, "ERROR", "1 errored"},
			{"partially applied", false, api.TransactionResult{Status: api.StatusPartiallyApplied}, "ERROR", "1 errored"},
			{"recovered", false, api.TransactionResult{Status: api.StatusRecovered, HostUnchanged: true}, "ERROR", "1 errored"},
			{"check errored, then rolled back", true, api.TransactionResult{Status: api.StatusRolledBack, HostUnchanged: true}, "ERROR", "1 errored"},
			{"refused", false, refusedTxn(), "REFUSED", "0 passed, 1 failed (1 refused, host unchanged)  (of 1)"},
			{"check errored, then refused", true, refusedTxn(), "ERROR", "0 passed, 0 failed, 1 errored (1 refused, host unchanged)  (of 1)"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var tp api.Transport = failingPreCheck()
				if tc.preErrors {
					tp = &erroringPreCheckTransport{}
				}
				txr := tc.txr
				txr.TransactionID = uuid.New()
				rules := []*api.Rule{remediableRule("rule-x")}
				var buf bytes.Buffer
				sw := output.NewStreamScanWriter(&buf, false, rules)
				if _, err := scan.New(&fakeEngine{result: &txr}, scan.WithProgress(sw)).Remediate(context.Background(), tp, rules); err != nil {
					t.Fatal(err)
				}
				sw.Summary()
				out := buf.String()
				row := strings.Fields(strings.SplitN(out, "\n", 2)[0])
				if len(row) == 0 || row[0] != tc.word {
					t.Errorf("row %q, want %s", strings.SplitN(out, "\n", 2)[0], tc.word)
				}
				if !strings.Contains(out, tc.tally) || !strings.Contains(out, "(of 1)") {
					t.Errorf("summary does not count the rule once as %q:\n%s", tc.tally, out)
				}
				if tc.txr.Status == api.StatusRefused && !strings.Contains(strings.SplitN(out, "\n", 2)[0], refusedReason) {
					t.Errorf("the refused row does not give the reason: %q", strings.SplitN(out, "\n", 2)[0])
				}
				if tc.txr.Status == api.StatusRefused && tc.preErrors && !strings.Contains(strings.SplitN(out, "\n", 2)[0], refusedWhy) {
					t.Errorf("the refused error row does not say why it is an error: %q", strings.SplitN(out, "\n", 2)[0])
				}
			})
		}
	})
}

// hostChangingErrEngine changes the sysctlHost and then fails, as an engine
// that applied part of a change before an error would.
type hostChangingErrEngine struct {
	fakeEngine
	host *sysctlHost
}

func (e *hostChangingErrEngine) Run(_ context.Context, _ api.Transport, txn *api.Transaction, _ bool) (*api.TransactionResult, error) {
	e.runs++
	e.host.values["k.a"] = "5"
	return nil, errors.New("induced engine failure after a change")
}

// A rule whose engine run fails may have changed the host, so the passes
// before it are checked again.
//
// @spec remediation-outcome
// @ac AC-09
func TestRemediate_PassesAreRecheckedAfterAnEngineError(t *testing.T) {
	t.Run("remediation-outcome/AC-09", func(t *testing.T) {
		host := &sysctlHost{values: map[string]string{"k.a": "0", "k.b": "2"}}
		eng := &hostChangingErrEngine{host: host}
		rules := []*api.Rule{setRule("r-a", "k.a", "0", nil), setRule("r-b", "k.b", "1", nil)}
		res, err := scan.New(eng).Remediate(context.Background(), host, rules)
		if err != nil {
			t.Fatal(err)
		}
		if eng.runs != 1 {
			t.Fatalf("engine ran %d times, want 1 (r-a is already compliant)", eng.runs)
		}
		if o := res.Outcomes[0]; o.Status != api.ComplianceFail {
			t.Errorf("r-a: %s %q, want fail after the later rule changed the host", o.Status, o.Detail)
		}
		if o := res.Outcomes[1]; o.Status != api.ComplianceError {
			t.Errorf("r-b: %s, want error", o.Status)
		}
	})
}

// evidenceShows reports whether any evidence item observed value.
func evidenceShows(ev []api.CheckEvidence, value string) bool {
	for _, e := range ev {
		if strings.TrimSpace(e.Actual) == value || strings.TrimSpace(e.Stdout) == value {
			return true
		}
	}
	return false
}

// scriptedEngine runs each rule's script: it may change the sysctlHost and
// returns the script's result or error.
type scriptedEngine struct {
	fakeEngine
	host   *sysctlHost
	script map[string]func(txn *api.Transaction) (*api.TransactionResult, error)
}

func (e *scriptedEngine) Run(_ context.Context, _ api.Transport, txn *api.Transaction, _ bool) (*api.TransactionResult, error) {
	e.runs++
	return e.script[txn.RuleID](txn)
}

// The partial result returned when a recovery holds the store is checked
// the same way: a pass that a rule before the hold broke is a fail.
//
// @spec remediation-outcome
// @ac AC-09
func TestRemediate_PassesAreRecheckedBeforeARecoveryHold(t *testing.T) {
	t.Run("remediation-outcome/AC-09", func(t *testing.T) {
		host := &sysctlHost{values: map[string]string{"k.a": "0", "k.b": "2", "k.c": "2"}}
		hold := fmt.Errorf("third rule: %w", api.ErrRecoverActive)
		eng := &scriptedEngine{host: host, script: map[string]func(*api.Transaction) (*api.TransactionResult, error){
			"r-b": func(txn *api.Transaction) (*api.TransactionResult, error) {
				host.values["k.a"] = "5"
				host.values["k.b"] = "1"
				return &api.TransactionResult{TransactionID: txn.ID, Status: api.StatusCommitted, Verified: true}, nil
			},
			"r-c": func(*api.Transaction) (*api.TransactionResult, error) { return nil, hold },
		}}
		rules := []*api.Rule{setRule("r-a", "k.a", "0", nil), setRule("r-b", "k.b", "1", nil), setRule("r-c", "k.c", "1", nil)}
		res, err := scan.New(eng).Remediate(context.Background(), host, rules)
		if !errors.Is(err, api.ErrRecoverActive) {
			t.Fatalf("err = %v, want the recovery hold", err)
		}
		if len(res.Outcomes) != 2 {
			t.Fatalf("%d outcomes, want 2 on the partial result", len(res.Outcomes))
		}
		if o := res.Outcomes[0]; o.Status != api.ComplianceFail {
			t.Errorf("r-a: %s %q, want fail after r-b changed the host", o.Status, o.Detail)
		}
		if o := res.Outcomes[1]; o.Status != api.CompliancePass {
			t.Errorf("r-b: %s, want pass", o.Status)
		}
	})
}

// A live remediate's OSCAL follows the run's own revision: a pass revised
// after a later rule is not satisfied, with a remark naming the revision,
// although its signed record shows a passing re-check. A pass that holds
// stays satisfied.
//
// @spec remediation-outcome
// @ac AC-11
func TestRemediate_OSCALFollowsARevisedPass(t *testing.T) {
	t.Run("remediation-outcome/AC-11", func(t *testing.T) {
		host := &sysctlHost{values: map[string]string{"net.ipv4.ip_forward": "2"}}
		reg := handler.NewRegistry()
		reg.Register(sysctlSetter{FakeHandler: &engine.FakeHandler{HandlerName: "sysctl_set", IsCapturable: true}, host: host})
		rules := []*api.Rule{setRule("r-a", "net.ipv4.ip_forward", "0", nil), setRule("r-b", "net.ipv4.ip_forward", "1", nil)}
		res, err := scan.New(engine.New(engine.WithRegistry(reg))).Remediate(context.Background(), host, rules)
		if err != nil {
			t.Fatal(err)
		}
		if res.Outcomes[0].Status != api.ComplianceFail || !res.Transactions[0].Verified {
			t.Fatalf("fixture: r-a is %s, Verified=%v; want a revised verified commit", res.Outcomes[0].Status, res.Transactions[0].Verified)
		}
		w, ok := output.RemediationWriterFor("oscal")
		if !ok {
			t.Fatal("no oscal remediation writer")
		}
		var buf bytes.Buffer
		if err := w.WriteRemediationResult(&buf, "h", rules, res); err != nil {
			t.Fatal(err)
		}
		type status struct{ State, Reason, Remarks string }
		got := map[string]status{}
		dec := json.NewDecoder(&buf)
		for dec.More() {
			var doc struct {
				AssessmentResults struct {
					Results []struct {
						Findings []struct {
							Target struct {
								TargetID string `json:"target-id"`
								Status   status
							}
						}
					}
				} `json:"assessment-results"`
			}
			if err := dec.Decode(&doc); err != nil {
				t.Fatal(err)
			}
			for _, r := range doc.AssessmentResults.Results {
				for _, f := range r.Findings {
					got[f.Target.TargetID] = f.Target.Status
				}
			}
		}
		if a := got["r-a"]; a.State != "not-satisfied" || a.Reason != "fail" || !strings.Contains(a.Remarks, "a later rule in this run may have changed the host") {
			t.Errorf("revised r-a exported %+v; want not-satisfied naming the revision", a)
		}
		if b := got["r-b"]; b.State != "satisfied" {
			t.Errorf("r-b exported %+v; want satisfied", b)
		}
	})
}

// The buffered text report counts a refusal in the verdict it maps to and
// names it there: a fail after a failing check, an error after a check that
// could not run, whose row says why the verdict is an error.
//
// @spec remediation-outcome
// @ac AC-06
func TestRemediate_TextReportCountsARefusalInItsVerdict(t *testing.T) {
	t.Run("remediation-outcome/AC-06", func(t *testing.T) {
		w, ok := output.RemediationWriterFor("text")
		if !ok {
			t.Fatal("no text remediation writer")
		}
		for _, tc := range []struct {
			name      string
			preErrors bool
			row       []string
			tally     string
		}{
			{"after a failing check", false, []string{"fail: refused: " + refusedReason},
				"0 rolled_back, 1 refused (host unchanged), 0 stopped (host unchanged), 0 failed after a later rule, 0 errors, 0 skipped"},
			{"after a check that could not run", true, []string{"error: refused: " + refusedReason, refusedWhy},
				"0 refused (host unchanged), 0 stopped (host unchanged), 0 failed after a later rule, 1 errors (1 refused, host unchanged), 0 skipped"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var tp api.Transport = failingPreCheck()
				if tc.preErrors {
					tp = &erroringPreCheckTransport{}
				}
				txr := refusedTxn()
				txr.TransactionID = uuid.New()
				rules := []*api.Rule{remediableRule("rule-x")}
				res, err := scan.New(&fakeEngine{result: &txr}).Remediate(context.Background(), tp, rules)
				if err != nil {
					t.Fatal(err)
				}
				var buf bytes.Buffer
				if err := w.WriteRemediationResult(&buf, "h", rules, res); err != nil {
					t.Fatal(err)
				}
				out := buf.String()
				for _, want := range append(tc.row, tc.tally) {
					if !strings.Contains(out, want) {
						t.Errorf("text report lacks %q:\n%s", want, out)
					}
				}
			})
		}
	})
}

// An injected engine can report both a transaction and a call error.
// The transaction may have invalidated an earlier pass.
//
// @spec remediation-outcome
// @ac AC-09
func TestRemediate_EngineResultWithError(t *testing.T) {
	for _, tc := range []struct {
		status api.TransactionStatus
		ended  bool
		more   bool
	}{
		{api.StatusRollbackFailed, false, false},
		{api.StatusRollbackFailed, false, true},
		{api.StatusRollbackFailed, true, false},
		{api.StatusCommitted, true, false},
		{api.StatusCommitted, true, true},
		{api.StatusStaged, true, false},
		{api.StatusStaged, true, true},
	} {
		t.Run(fmt.Sprintf("remediation-outcome/AC-09/%s/canceled=%t/more=%t", tc.status, tc.ended, tc.more), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			host := &sysctlHost{values: map[string]string{"k.a": "0", "k.b": "2"}}
			runErr := errors.New("engine failed after mutation")
			env := &api.EvidenceEnvelope{}
			eng := &scriptedEngine{host: host, script: map[string]func(*api.Transaction) (*api.TransactionResult, error){
				"r-b": func(txn *api.Transaction) (*api.TransactionResult, error) {
					host.values["k.a"] = "5"
					env.TransactionID = txn.ID
					if tc.ended {
						cancel()
					}
					return &api.TransactionResult{TransactionID: txn.ID, Status: tc.status, Envelope: env}, runErr
				},
			}}
			rules := []*api.Rule{setRule("r-a", "k.a", "0", nil), setRule("r-b", "k.b", "1", nil)}
			if tc.more {
				rules = append(rules, setRule("r-c", "k.c", "1", nil))
				host.values["k.c"] = "2"
				eng.script["r-c"] = func(*api.Transaction) (*api.TransactionResult, error) {
					t.Fatal("dispatched another transaction after the engine error")
					return nil, nil
				}
			}
			res, err := scan.New(eng).Remediate(ctx, host, rules)
			if tc.more && slices.Contains(host.reads, "k.c") {
				t.Fatalf("checked the next rule after an engine error: %v", host.reads)
			}
			wantErr, wantPassRevision := runErr, api.ComplianceFail
			if tc.ended {
				wantPassRevision = api.ComplianceError
				if tc.more || tc.status == api.StatusRollbackFailed {
					wantErr = context.Canceled
				}
			}
			if err != wantErr || res == nil || len(res.Transactions) != 2 || len(res.Outcomes) != 2 {
				t.Fatalf("want two entries and %v, got %+v and %v", wantErr, res, err)
			}
			if tx := res.Transactions[1]; tx.Status != tc.status || tx.Envelope != env || tx.TransactionID != env.TransactionID {
				t.Fatalf("lost transaction: %+v", tx)
			}
			if o := res.Outcomes[1]; o.Status != api.ComplianceError || !errors.Is(o.Err, runErr) {
				t.Fatalf("lost engine error: %+v", o)
			}
			if o := res.Outcomes[0]; o.Status != wantPassRevision || (tc.ended && !errors.Is(o.Err, context.Canceled)) {
				t.Fatalf("earlier pass not settled: %+v", o)
			}
		})
	}
}

// A nil result alone does not establish that an injected engine refused
// before mutation. A recovery hold does provide that guarantee.
//
// @spec remediation-outcome
// @ac AC-09
func TestRemediate_CanceledWithoutEngineResult(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		change bool
	}{
		{"ordinary-error", errors.New("failed after apply"), true},
		{"wrapped-cancellation", fmt.Errorf("failed after apply: %w", context.Canceled), true},
		{"recovery-hold", fmt.Errorf("refused: %w", api.ErrRecoverActive), false},
	} {
		t.Run("remediation-outcome/AC-09/"+tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			host := &sysctlHost{values: map[string]string{"k.a": "0", "k.b": "2"}}
			eng := &scriptedEngine{host: host, script: map[string]func(*api.Transaction) (*api.TransactionResult, error){
				"r-b": func(*api.Transaction) (*api.TransactionResult, error) {
					if tc.change {
						host.values["k.a"] = "5"
					}
					cancel()
					return nil, tc.err
				},
			}}
			rules := []*api.Rule{setRule("r-a", "k.a", "0", nil), setRule("r-b", "k.b", "1", nil)}
			res, err := scan.New(eng).Remediate(ctx, host, rules)
			if eng.runs != 1 || err != context.Canceled || res == nil || len(res.Transactions) != 1 || len(res.Outcomes) != 1 || res.Outcomes[0].RuleID != "r-a" {
				t.Fatalf("want only r-a and context.Canceled after one engine call, got %+v and %v (%d calls)", res, err, eng.runs)
			}
			o := res.Outcomes[0]
			if tc.change {
				if o.Status != api.ComplianceError || !errors.Is(o.Err, context.Canceled) {
					t.Fatalf("stale pass after mutation: k.a=%s, outcome %+v", host.values["k.a"], o)
				}
			} else if o.Status != api.CompliancePass || o.Err != nil {
				t.Fatalf("recovery hold invalidated an earlier pass: %+v", o)
			}
		})
	}
}

type cancelOnLockHost struct {
	*sysctlHost
	cancel context.CancelFunc
}

func (h *cancelOnLockHost) HostID() string {
	h.cancel()
	return "lock-host"
}

// Engine.Run samples HostID when acquiring the host lock. A directory
// cannot be opened for writing as the subsequent recovery lock file.
//
// @spec remediation-outcome
// @ac AC-09
func TestRemediate_CanceledBeforeCapture(t *testing.T) {
	t.Run("remediation-outcome/AC-09/lock-error", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		host := &cancelOnLockHost{&sysctlHost{values: map[string]string{"k.a": "0", "k.b": "2"}}, cancel}
		eng := engine.New(engine.WithRecoverLock(t.TempDir()))
		rules := []*api.Rule{setRule("r-a", "k.a", "0", nil), setRule("r-b", "k.b", "1", nil)}
		res, err := scan.New(eng).Remediate(ctx, host, rules)
		if err != context.Canceled || res == nil || len(res.Transactions) != 1 || len(res.Outcomes) != 1 || res.Outcomes[0].RuleID != "r-a" || res.Outcomes[0].Status != api.CompliancePass {
			t.Fatalf("want earlier pass intact after lock failure and context.Canceled, got %+v and %v", res, err)
		}
	})
}
