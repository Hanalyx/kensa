package api_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/check"
	"github.com/Hanalyx/kensa/internal/detect"
	"github.com/Hanalyx/kensa/internal/progress"
	"github.com/Hanalyx/kensa/internal/scan"
)

// These tests drive the real scan.Runner through api.Kensa.Remediate. The
// transport and the engine are doubles, so the context can end at an exact
// point: on a given command, at connection, or inside a transaction.

// endingCtx ends with a chosen error when end is called: context.Canceled or
// context.DeadlineExceeded, at the same exact point either way.
type endingCtx struct {
	context.Context
	once sync.Once
	done chan struct{}
	mu   sync.Mutex
	err  error
}

func newEndingCtx() *endingCtx {
	return &endingCtx{Context: context.Background(), done: make(chan struct{})}
}

func (c *endingCtx) Done() <-chan struct{} { return c.done }
func (c *endingCtx) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}
func (c *endingCtx) end(err error) {
	c.once.Do(func() {
		c.mu.Lock()
		c.err = err
		c.mu.Unlock()
		close(c.done)
	})
}

const cancelOSRelease = detect.OSReleaseCommand

// cancelHost answers the runner's detection and checks. Every probe answers
// "absent" unless defaultOK is set. A command sent on an ended context fails
// with that context's error, as the SSH transport does.
//
// A command that is running when the context ends never answers truthfully.
// A transport that breaks the Transport contract may report exit -1 with a
// nil error when its client is killed; the contract requires an error. SSH
// returns an error wrapping the context error in that case.
// Every case runs both ways, chosen by killErr.
type cancelHost struct {
	sysctl    map[string]string
	results   map[string]api.CommandResult
	defaultOK bool
	killErr   bool
	endOn     func(cmd string) bool
	end       func()
	commands  []string
	afterEnd  []string
	ended     bool
}

func (h *cancelHost) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if err := ctx.Err(); err != nil {
		h.afterEnd = append(h.afterEnd, cmd)
		return nil, err
	}
	h.commands = append(h.commands, cmd)
	if h.endOn != nil && !h.ended && h.endOn(cmd) {
		h.ended = true
		h.end()
		if h.killErr {
			return nil, fmt.Errorf("ssh: run %q: %w", cmd, ctx.Err())
		}
		return &api.CommandResult{ExitCode: -1}, nil
	}
	if r, ok := h.results[cmd]; ok {
		return &r, nil
	}
	if cmd == cancelOSRelease {
		return &api.CommandResult{Stdout: "ID=rhel\nVERSION_ID=\"9.6\"\n"}, nil
	}
	for key, value := range h.sysctl {
		if cmd == check.SysctlReadCommand(key) {
			return &api.CommandResult{Stdout: value + "\n"}, nil
		}
	}
	if h.defaultOK {
		return &api.CommandResult{}, nil
	}
	return &api.CommandResult{ExitCode: 1}, nil
}
func (*cancelHost) Put(context.Context, string, string, fs.FileMode) error {
	return errors.New("unexpected upload")
}
func (*cancelHost) Get(context.Context, string, string) error {
	return errors.New("unexpected download")
}
func (*cancelHost) ControlChannelSensitive() bool { return false }
func (*cancelHost) Close() error                  { return nil }

type cancelFactory struct {
	host       *cancelHost
	onConnect  func()
	connectErr error
	connects   int
}

func (f *cancelFactory) Connect(context.Context, api.HostConfig) (api.Transport, error) {
	f.connects++
	if f.onConnect != nil {
		f.onConnect()
	}
	if f.connectErr != nil {
		return nil, f.connectErr
	}
	return f.host, nil
}

// cancelStep is what the engine double does for one rule.
type cancelStep struct {
	endFirst bool                  // end the context inside the transaction
	status   api.TransactionStatus // the transaction's own outcome
	runErr   error                 // Run returns this error and no result
}

// cancelEngine mimics engine.Run's contract: on a context that ended before
// the transaction, it refuses before capture with an errored result and a
// nil error, which the store would persist as a history row.
type cancelEngine struct {
	api.Engine
	end      func()
	steps    map[string]cancelStep
	calls    []string
	returned []api.TransactionResult
}

func (e *cancelEngine) Run(ctx context.Context, _ api.Transport, txn *api.Transaction, _ bool) (*api.TransactionResult, error) {
	e.calls = append(e.calls, txn.RuleID)
	at := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	result := api.TransactionResult{TransactionID: txn.ID, StartedAt: at, FinishedAt: at}
	if err := ctx.Err(); err != nil {
		result.Status, result.HostUnchanged, result.Error = api.StatusErrored, true, err
		result.Envelope = &api.EvidenceEnvelope{TransactionID: txn.ID, RuleID: txn.RuleID, Decision: api.StatusErrored, Signature: []byte{}}
		e.returned = append(e.returned, result)
		return &result, nil
	}
	step := e.steps[txn.RuleID]
	if step.endFirst {
		e.end()
	}
	if step.runErr != nil {
		return nil, step.runErr
	}
	result.Status = step.status
	switch step.status {
	case api.StatusCommitted:
		result.CommittedAt = &at
	case api.StatusRolledBack:
		result.RolledBackAt, result.HostUnchanged = &at, true
	case api.StatusRefused:
		result.HostUnchanged = true
	}
	result.Envelope = &api.EvidenceEnvelope{TransactionID: txn.ID, RuleID: txn.RuleID, Decision: step.status, SigningKeyID: "fixture-key", Signature: []byte{1}}
	e.returned = append(e.returned, result)
	return &result, nil
}

// failingRule fails on a fresh cancelHost (the key reads 1, 0 is wanted).
func failingRule(id, key string) *api.Rule {
	return &api.Rule{ID: id, Severity: "medium", Transactional: true, Implementations: []api.Implementation{{
		Default:     true,
		Check:       api.Check{Method: "sysctl_value", Params: api.Params{"key": key, "expected": "0"}},
		Remediation: api.Remediation{Mechanism: "sysctl_set", Params: api.Params{"key": key, "value": "0"}},
	}}}
}

// installedPackage is the dpkg_absent query for telnet; the host answers that
// telnet is installed (installedAnswer).
const installedPackage = "LC_ALL=C; export LC_ALL; command -v dpkg-query >/dev/null 2>&1 || { echo kensa-no-tool; exit 0; }; dpkg-query -W -f='kensa-db ${db:Status-Abbrev}\\n' dpkg 2>&1; echo \"kensa-db-exit $?\"; dpkg-query -W -f='kensa-pkg ${db:Status-Abbrev}|${Package}\\n' -- 'telnet' 2>&1; echo \"kensa-exit $?\""

// installedAnswer is the dpkg database listing telnet as installed.
var installedAnswer = api.CommandResult{Stdout: "kensa-db ii \nkensa-db-exit 0\nkensa-pkg ii |telnet\nkensa-exit 0\n"}

// absentRule wants telnet absent. Before its check required the dpkg database
// to answer, it passed on any nonzero exit, so a query the context killed read
// as compliant if a verdict was taken from it. The cases keep that check
// polarity as the one under test.
func absentRule(id string) *api.Rule {
	return &api.Rule{ID: id, Severity: "high", Transactional: true, Implementations: []api.Implementation{{
		Default:     true,
		Check:       api.Check{Method: "dpkg_absent", Params: api.Params{"name": "telnet"}},
		Remediation: api.Remediation{Mechanism: "package_absent", Params: api.Params{"name": "telnet"}},
	}}}
}

// ambiguousMultiRule has a multi check: an audit watch whose listing is
// ambiguous, then a sysctl read.
func ambiguousMultiRule(id string) *api.Rule {
	return &api.Rule{ID: id, Severity: "medium", Transactional: true, Implementations: []api.Implementation{{
		Default: true,
		Check: api.Check{Checks: []api.Check{
			{Method: "audit_rule_exists", Params: api.Params{"rule": "-w /etc/passwd -p wa -k identity"}},
			{Method: "sysctl_value", Params: api.Params{"key": "net.multi", "expected": "0"}},
		}},
		Remediation: api.Remediation{Mechanism: "audit_rule_set", Params: api.Params{
			"rule": "-w /etc/passwd -p wa -k identity", "persist_file": "/etc/audit/rules.d/50-identity.rules"}},
	}}}
}

// compliantRule already passes on a fresh cancelHost.
func compliantRule(id string) *api.Rule {
	return &api.Rule{ID: id, Severity: "low", Transactional: true, Implementations: []api.Implementation{{
		Default:     true,
		Check:       api.Check{Method: "sysctl_value", Params: api.Params{"key": "kernel.compliant", "expected": "0"}},
		Remediation: api.Remediation{Mechanism: "sysctl_set", Params: api.Params{"key": "kernel.compliant", "value": "0"}},
	}}}
}

type cancelCase struct {
	ac         string // the acceptance criterion the case proves
	name       string
	rules      []*api.Rule
	steps      map[string]cancelStep
	endOn      func(cmd string) bool      // end while this command runs
	endOnEmit  func(progress.Update) bool // end when this progress row is emitted
	defaultOK  bool                       // unknown commands succeed
	endConnect bool                       // end while connecting
	connectErr error                      // the connection then fails with this
	endBefore  bool                       // end before the call
	// What the call must return.
	wantNilResult bool
	wantErr       bool     // ctx.Err() itself; otherwise nil
	wantRules     []string // the rule of each entry, in order
	wantEngine    []string // the rules the engine ran
	wantNoCommand bool     // no transport command at all
	wantNoConnect bool     // no connection attempt
	// Detection keeps probing on an ended context and reports each failed
	// probe as an absent capability; the runner discards that detection. No
	// check command may follow.
	detectionAfterEnd bool
	// The outcomes revised to an error because a later rule may have
	// changed the host; every other outcome must not be revised.
	wantRevised []int
}

func isCheck(key string) func(string) bool {
	return func(cmd string) bool { return cmd == check.SysctlReadCommand(key) }
}

// nthCheck ends on the nth read of key.
func nthCheck(key string, n int) func(string) bool {
	seen := 0
	return func(cmd string) bool {
		if cmd != check.SysctlReadCommand(key) {
			return false
		}
		seen++
		return seen == n
	}
}

// rowFor ends when the rule's progress row is emitted: after its verdict is
// recorded, so the check that gave it finished on a live context.
func rowFor(ruleID string) func(progress.Update) bool {
	return func(u progress.Update) bool { return u.RuleID == ruleID }
}

// endingSink ends the context on the first row endOn matches.
type endingSink struct {
	endOn func(progress.Update) bool
	end   func()
}

func (s endingSink) Update(u progress.Update) {
	if s.endOn != nil && s.endOn(u) {
		s.end()
	}
}

func cancelCases() []cancelCase {
	first, second, third := failingRule("first", "net.first"), failingRule("second", "net.second"), failingRule("third", "net.third")
	committed := cancelStep{status: api.StatusCommitted}
	return []cancelCase{
		{ac: "AC-01", name: "before-the-call", rules: []*api.Rule{first}, endBefore: true,
			wantNilResult: true, wantErr: true, wantNoCommand: true, wantNoConnect: true},
		{ac: "AC-01", name: "connection-fails-on-the-ended-context", rules: []*api.Rule{first}, endConnect: true,
			connectErr:    errors.New("ssh: connect failed: signal: killed"),
			wantNilResult: true, wantErr: true, wantNoCommand: true},
		{ac: "AC-01", name: "while-connecting", rules: []*api.Rule{first}, endConnect: true,
			wantNilResult: true, wantErr: true, wantNoCommand: true},
		{ac: "AC-02", name: "during-capability-detection", rules: []*api.Rule{first},
			endOn:         func(cmd string) bool { return cmd != cancelOSRelease && !strings.HasPrefix(cmd, "sysctl") },
			wantNilResult: true, wantErr: true, detectionAfterEnd: true},
		{ac: "AC-02", name: "during-os-detection", rules: []*api.Rule{first},
			endOn:         func(cmd string) bool { return cmd == cancelOSRelease },
			wantNilResult: true, wantErr: true},
		{ac: "AC-03", name: "during-a-check", rules: []*api.Rule{first, second}, steps: map[string]cancelStep{"first": committed},
			endOn:   isCheck("net.second"),
			wantErr: true, wantRules: []string{"first"}, wantEngine: []string{"first"}},
		{ac: "AC-03", name: "after-an-already-compliant-rule", rules: []*api.Rule{compliantRule("compliant"), first},
			endOnEmit: rowFor("compliant"),
			wantErr:   true, wantRules: []string{"compliant"}},
		{ac: "AC-03", name: "during-an-already-compliant-check", rules: []*api.Rule{first, compliantRule("compliant"), second},
			steps:   map[string]cancelStep{"first": committed},
			endOn:   isCheck("kernel.compliant"),
			wantErr: true, wantRules: []string{"first"}, wantEngine: []string{"first"}},
		{ac: "AC-03", name: "between-rules-after-a-commit", rules: []*api.Rule{first, second, third},
			steps:   map[string]cancelStep{"first": committed, "second": {endFirst: true, status: api.StatusCommitted}},
			wantErr: true, wantRules: []string{"first", "second"}, wantEngine: []string{"first", "second"}},
		{ac: "AC-04", name: "last-rule-rolls-back", rules: []*api.Rule{first, second},
			steps:   map[string]cancelStep{"first": committed, "second": {endFirst: true, status: api.StatusRolledBack}},
			wantErr: true, wantRules: []string{"first", "second"}, wantEngine: []string{"first", "second"}},
		{ac: "AC-04", name: "last-rule-rollback-failed", rules: []*api.Rule{first},
			steps:   map[string]cancelStep{"first": {endFirst: true, status: api.StatusRollbackFailed}},
			wantErr: true, wantRules: []string{"first"}, wantEngine: []string{"first"}},
		{ac: "AC-04", name: "last-rule-refused", rules: []*api.Rule{first},
			steps:   map[string]cancelStep{"first": {endFirst: true, status: api.StatusRefused}},
			wantErr: true, wantRules: []string{"first"}, wantEngine: []string{"first"}},
		{ac: "AC-04", name: "last-rule-refused-after-a-pass", rules: []*api.Rule{compliantRule("compliant"), first},
			steps:   map[string]cancelStep{"first": {endFirst: true, status: api.StatusRefused}},
			wantErr: true, wantRules: []string{"compliant", "first"}, wantEngine: []string{"first"}},
		{ac: "AC-05", name: "last-rule-commits", rules: []*api.Rule{first, second},
			steps:     map[string]cancelStep{"first": committed, "second": {endFirst: true, status: api.StatusCommitted}},
			wantRules: []string{"first", "second"}, wantEngine: []string{"first", "second"}},
		{ac: "AC-05", name: "last-rule-stages", rules: []*api.Rule{first},
			steps:     map[string]cancelStep{"first": {endFirst: true, status: api.StatusStaged}},
			wantRules: []string{"first"}, wantEngine: []string{"first"}},
		{ac: "AC-05", name: "last-rule-already-compliant", rules: []*api.Rule{first, compliantRule("compliant")},
			steps:     map[string]cancelStep{"first": committed},
			endOnEmit: rowFor("compliant"),
			wantRules: []string{"first", "compliant"}, wantEngine: []string{"first"}},
		{ac: "AC-03", name: "engine-refuses-on-the-ended-context", rules: []*api.Rule{first, second},
			steps:   map[string]cancelStep{"first": committed, "second": {endFirst: true, runErr: errors.New("engine: context ended before capture")}},
			wantErr: true, wantRules: []string{"first"}, wantEngine: []string{"first", "second"}},
		{ac: "AC-03", name: "unknown-engine-failure-after-a-pass", rules: []*api.Rule{compliantRule("compliant"), second, third},
			steps:   map[string]cancelStep{"second": {endFirst: true, runErr: errors.New("engine failed")}},
			wantErr: true, wantRules: []string{"compliant"}, wantEngine: []string{"second"}, wantRevised: []int{0}},
		{ac: "AC-11", name: "pass-then-a-change-with-a-rule-left", rules: []*api.Rule{compliantRule("compliant"), first, second},
			steps:   map[string]cancelStep{"first": {endFirst: true, status: api.StatusCommitted}},
			wantErr: true, wantRules: []string{"compliant", "first"}, wantEngine: []string{"first"}, wantRevised: []int{0}},
		{ac: "AC-11", name: "pass-then-a-change-as-the-last-rule", rules: []*api.Rule{compliantRule("compliant"), first},
			steps:     map[string]cancelStep{"first": {endFirst: true, status: api.StatusCommitted}},
			wantRules: []string{"compliant", "first"}, wantEngine: []string{"first"}, wantRevised: []int{0}},
		{ac: "AC-12", name: "pass-polarity-check-killed-as-the-last-rule", rules: []*api.Rule{first, absentRule("absent")},
			steps:   map[string]cancelStep{"first": committed},
			endOn:   func(cmd string) bool { return cmd == installedPackage },
			wantErr: true, wantRules: []string{"first"}, wantEngine: []string{"first"}},
		{ac: "AC-12", name: "pass-polarity-check-killed-as-a-middle-rule", rules: []*api.Rule{first, absentRule("absent"), second},
			steps:   map[string]cancelStep{"first": committed},
			endOn:   func(cmd string) bool { return cmd == installedPackage },
			wantErr: true, wantRules: []string{"first"}, wantEngine: []string{"first"}},
		{ac: "AC-13", name: "ambiguous-multi-check-cut-short-as-the-last-rule", rules: []*api.Rule{first, ambiguousMultiRule("multi")},
			steps:     map[string]cancelStep{"first": committed},
			defaultOK: true,
			endOn:     isCheck("net.multi"),
			wantErr:   true, wantRules: []string{"first"}, wantEngine: []string{"first"}},
		{ac: "AC-14", name: "recheck-killed-after-the-last-rule", rules: []*api.Rule{compliantRule("compliant"), first},
			steps:     map[string]cancelStep{"first": committed},
			endOn:     nthCheck("kernel.compliant", 2),
			wantRules: []string{"compliant", "first"}, wantEngine: []string{"first"}, wantRevised: []int{0}},
		{ac: "AC-15", name: "recover-active-after-the-context-ended", rules: []*api.Rule{first, second, third},
			steps:   map[string]cancelStep{"first": committed, "second": {endFirst: true, runErr: api.ErrRecoverActive}},
			wantErr: true, wantRules: []string{"first"}, wantEngine: []string{"first", "second"}},
	}
}

const laterChange = "passed when its own rule was done, but a later rule in this run may have changed the host: "

// requireOutcomes checks that Outcomes is index-aligned with Transactions,
// one per rule that ran, and that exactly the passes in revised became an
// error wrapping endErr.
func requireOutcomes(t *testing.T, got *api.RemediationResult, wantRules []string, revised []int, endErr error) {
	t.Helper()
	if got == nil {
		return
	}
	if len(got.Outcomes) != len(got.Transactions) {
		t.Fatalf("outcomes = %d, transactions = %d: not index-aligned", len(got.Outcomes), len(got.Transactions))
	}
	isRevised := map[int]bool{}
	for _, i := range revised {
		isRevised[i] = true
	}
	for i, o := range got.Outcomes {
		if i < len(wantRules) && o.RuleID != wantRules[i] {
			t.Errorf("outcome %d is for %q, want %q", i, o.RuleID, wantRules[i])
		}
		was := strings.HasPrefix(o.Detail, laterChange)
		switch {
		case isRevised[i] && (!was || o.Status != api.ComplianceError || !errors.Is(o.Err, endErr)):
			t.Errorf("outcome %d = %s %q (%v), want an error revised after the later change, wrapping %v", i, o.Status, o.Detail, o.Err, endErr)
		case !isRevised[i] && was:
			t.Errorf("outcome %d revised, want it unrevised: %q", i, o.Detail)
		}
	}
}

// requireContract checks every entry: each Status is the one the
// engine returned, and each envelope is nil or names its own transaction.
func requireContract(t *testing.T, got *api.RemediationResult, engine *cancelEngine) {
	t.Helper()
	if got == nil {
		return
	}
	byID := map[uuid.UUID]api.TransactionResult{}
	for _, r := range engine.returned {
		byID[r.TransactionID] = r
	}
	for i, txn := range got.Transactions {
		if txn.Envelope != nil && txn.Envelope.TransactionID != txn.TransactionID {
			t.Errorf("entry %d: envelope names %s, transaction is %s", i, txn.Envelope.TransactionID, txn.TransactionID)
		}
		if want, ok := byID[txn.TransactionID]; ok && (txn.Status != want.Status || txn.Envelope != want.Envelope) {
			t.Errorf("entry %d: status %s envelope %p, engine returned %s %p", i, txn.Status, txn.Envelope, want.Status, want.Envelope)
		}
	}
}

func entryRules(got *api.RemediationResult, engine *cancelEngine, rules []*api.Rule) []string {
	var out []string
	if got == nil {
		return out
	}
	ruleOf := map[uuid.UUID]string{}
	for i, r := range engine.returned {
		ruleOf[r.TransactionID] = engine.calls[i]
	}
	for _, txn := range got.Transactions {
		if id, ok := ruleOf[txn.TransactionID]; ok {
			out = append(out, id)
			continue
		}
		if txn.AlreadyCompliant {
			out = append(out, "compliant")
			continue
		}
		out = append(out, fmt.Sprintf("runner-entry(%s: %v)", txn.Status, txn.Error))
	}
	return out
}

func runCancelCase(t *testing.T, tc cancelCase, endErr error, killErr bool) {
	if tc.ac == "AC-13" {
		// Prove the first child is genuinely ambiguous on a fresh, live
		// transport before interrupting the second child below.
		control := &cancelHost{defaultOK: true, results: map[string]api.CommandResult{
			"auditctl -l": {Stdout: "-w /etc/passwd -p wa -k identity"},
		}}
		first := tc.rules[len(tc.rules)-1].Implementations[0].Check.Checks[0]
		_, err := check.Run(context.Background(), control, first)
		if !errors.Is(err, check.ErrAmbiguousEvidence) || !slices.Contains(control.commands, "auditctl -l") {
			t.Fatalf("first multi child control was not ambiguous: error=%v commands=%v", err, control.commands)
		}
	}
	ctx := newEndingCtx()
	end := func() { ctx.end(endErr) }
	host := &cancelHost{
		sysctl:    map[string]string{"net.first": "1", "net.second": "1", "net.third": "1", "net.multi": "0", "kernel.compliant": "0"},
		results:   map[string]api.CommandResult{installedPackage: installedAnswer, "auditctl -l": {Stdout: "-w /etc/passwd -p wa -k identity"}},
		defaultOK: tc.defaultOK, killErr: killErr, endOn: tc.endOn, end: end,
	}
	engine := &cancelEngine{end: end, steps: tc.steps}
	factory := &cancelFactory{host: host, connectErr: tc.connectErr}
	if tc.endConnect {
		factory.onConnect = end
	}
	if tc.endBefore {
		end()
	}
	runner := scan.New(engine, scan.WithProgress(endingSink{endOn: tc.endOnEmit, end: end}))
	k, err := api.New(api.Config{Scanner: runner, TransportFactory: factory})
	if err != nil {
		t.Fatal(err)
	}
	got, gotErr := k.Remediate(ctx, api.HostConfig{Hostname: "cancel-host"}, tc.rules)
	if tc.ac == "AC-13" {
		audit, interrupted := slices.Index(host.commands, "auditctl -l"), slices.Index(host.commands, check.SysctlReadCommand("net.multi"))
		if audit < 0 || interrupted <= audit || !host.ended {
			t.Fatalf("multi check did not observe audit before the interrupted sysctl: commands=%v ended=%v", host.commands, host.ended)
		}
	}

	if ctx.Err() == nil {
		t.Fatal("fixture: the context never ended")
	}
	if tc.wantErr {
		if gotErr != endErr {
			t.Fatalf("error = %v (%T), want ctx.Err() itself: %v", gotErr, gotErr, endErr)
		}
	} else if gotErr != nil {
		t.Fatalf("error = %v, want nil: the last rule reached its own outcome", gotErr)
	}
	if tc.wantNilResult != (got == nil) {
		t.Fatalf("result = %#v, want nil: %v", got, tc.wantNilResult)
	}
	if got != nil && got.HostID != "cancel-host" {
		t.Errorf("HostID = %q", got.HostID)
	}
	if rules := entryRules(got, engine, tc.rules); fmt.Sprint(rules) != fmt.Sprint(tc.wantRules) {
		t.Errorf("entries = %v, want %v", rules, tc.wantRules)
	}
	if fmt.Sprint(engine.calls) != fmt.Sprint(tc.wantEngine) {
		t.Errorf("engine ran %v, want %v", engine.calls, tc.wantEngine)
	}
	for _, cmd := range host.afterEnd {
		if !tc.detectionAfterEnd || strings.HasPrefix(cmd, "sysctl") {
			t.Errorf("transport command after the context ended: %q", cmd)
		}
	}
	if tc.wantNoConnect && factory.connects != 0 {
		t.Errorf("connection attempts = %d, want none", factory.connects)
	}
	if tc.wantNoCommand && len(host.commands) != 0 {
		t.Errorf("transport commands = %d, want none", len(host.commands))
	}
	requireContract(t, got, engine)
	requireOutcomes(t, got, tc.wantRules, tc.wantRevised, endErr)
	if tc.name == "last-rule-already-compliant" {
		if len(got.Transactions) == 0 {
			t.Fatal("missing already-compliant transaction")
		}
		last := got.Transactions[len(got.Transactions)-1]
		if last.Status != api.StatusCommitted || !last.AlreadyCompliant {
			t.Fatalf("last transaction: status %s, AlreadyCompliant %t, want committed and true", last.Status, last.AlreadyCompliant)
		}
	}
	if got != nil && strings.HasPrefix(tc.name, "last-rule-refused") {
		last := len(got.Transactions) - 1
		if last < 0 || got.Transactions[last].Status != api.StatusRefused || !got.Transactions[last].HostUnchanged ||
			got.Transactions[last].Error != nil || got.Outcomes[last].Status != api.ComplianceFail {
			t.Fatalf("refusal lost its unchanged host and failing verdict: %+v", got)
		}
		if last > 0 && got.Outcomes[0].Status != api.CompliancePass {
			t.Fatalf("earlier pass changed by a later refusal: %+v", got.Outcomes)
		}
	}
	if got != nil && tc.name == "last-rule-stages" {
		if len(got.Transactions) != 1 || got.Transactions[0].Status != api.StatusStaged || got.Transactions[0].CommittedAt != nil {
			t.Fatalf("staged transaction has a commit time: %+v", got.Transactions)
		}
	}
}

// AC-06 (each entry keeps the Status the engine returned, and each
// envelope is nil or names its own transaction) is asserted in every case by
// requireContract, and run again on its own under AC-06.
//
// @spec remediation-cancellation
// @ac AC-01
// @ac AC-02
// @ac AC-03
// @ac AC-04
// @ac AC-05
// @ac AC-06
// @ac AC-11
// @ac AC-12
// @ac AC-13
// @ac AC-14
// @ac AC-15
func TestRemediateCancellation(t *testing.T) {
	for _, ac := range []string{"AC-01", "AC-02", "AC-03", "AC-04", "AC-05", "AC-06", "AC-11", "AC-12", "AC-13", "AC-14", "AC-15"} {
		ac := ac
		t.Run("remediation-cancellation/"+ac, func(t *testing.T) {
			for _, endErr := range []error{context.Canceled, context.DeadlineExceeded} {
				for _, killErr := range []bool{false, true} {
					kill := "killed-exit-minus-1"
					if killErr {
						kill = "killed-with-the-context-error"
					}
					// Fresh cases each run: some end on a counted command.
					for _, tc := range cancelCases() {
						if tc.ac != ac && !(ac == "AC-06" && !tc.wantNilResult) {
							continue
						}
						tc, endErr, killErr := tc, endErr, killErr
						t.Run(tc.name+"/"+strings.ReplaceAll(endErr.Error(), " ", "-")+"/"+kill, func(t *testing.T) {
							runCancelCase(t, tc, endErr, killErr)
						})
					}
				}
			}
		})
	}
}

// A live context is unchanged: every rule runs and the error is nil.
//
// @spec remediation-cancellation
// @ac AC-07
func TestRemediateLiveContextUnchanged(t *testing.T) {
	t.Run("remediation-cancellation/AC-07", testLiveContextUnchanged)
}

func testLiveContextUnchanged(t *testing.T) {
	host := &cancelHost{sysctl: map[string]string{"net.first": "1", "net.second": "1", "kernel.compliant": "0"}}
	engine := &cancelEngine{steps: map[string]cancelStep{"first": {status: api.StatusCommitted}, "second": {status: api.StatusRolledBack}}}
	k, err := api.New(api.Config{Scanner: scan.New(engine), TransportFactory: &cancelFactory{host: host}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := k.Remediate(context.Background(), api.HostConfig{Hostname: "cancel-host"},
		[]*api.Rule{failingRule("first", "net.first"), compliantRule("compliant"), failingRule("second", "net.second")})
	if err != nil || got == nil || len(got.Transactions) != 3 || fmt.Sprint(engine.calls) != "[first second]" {
		t.Fatalf("live run: %#v, %v, engine %v", got, err, engine.calls)
	}
	requireContract(t, got, engine)
	requireOutcomes(t, got, []string{"first", "compliant", "second"}, nil, nil)
}

// A context that has already ended gives ctx.Err() before any refusal of the
// call's own configuration.
//
// @spec remediation-cancellation
// @ac AC-01
func TestRemediateEndedContextBeforeConfigRefusals(t *testing.T) {
	t.Run("remediation-cancellation/AC-01", func(t *testing.T) {
		for _, endErr := range []error{context.Canceled, context.DeadlineExceeded} {
			ctx := newEndingCtx()
			ctx.end(endErr)
			unconfigured, err := api.New(api.Config{})
			if err != nil {
				t.Fatal(err)
			}
			factory := &cancelFactory{host: &cancelHost{}}
			noTarget, err := api.New(api.Config{Scanner: plainScanner{}, TransportFactory: factory})
			if err != nil {
				t.Fatal(err)
			}
			for name, call := range map[string]func() (*api.RemediationResult, error){
				"no scanner": func() (*api.RemediationResult, error) {
					return unconfigured.Remediate(ctx, api.HostConfig{Hostname: "h"}, nil)
				},
				"a HostUUID the scanner cannot take": func() (*api.RemediationResult, error) {
					return noTarget.Remediate(ctx, api.HostConfig{Hostname: "h", HostUUID: "u"}, nil)
				},
			} {
				if got, err := call(); got != nil || err != endErr {
					t.Errorf("%s: %v, %v; want nil, %v", name, got, err, endErr)
				}
			}
			if factory.connects != 0 {
				t.Errorf("connected %d times", factory.connects)
			}
		}
	})
}

// plainScanner is a ScannerBackend without RemediateForTarget.
type plainScanner struct{}

func (plainScanner) Scan(context.Context, api.Transport, []*api.Rule) (*api.ScanResult, error) {
	return nil, errors.New("unexpected scan")
}
func (plainScanner) Remediate(context.Context, api.Transport, []*api.Rule) (*api.RemediationResult, error) {
	return nil, errors.New("unexpected remediate")
}
