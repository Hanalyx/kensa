package kensa

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/check"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/progress"
)

// These tests cover RemediateWithProgress at each point the context can end,
// through the real runner and the SSH transport (the test binary stands in
// for ssh), and measure with the real engine and store that a rule which never
// started leaves no history row.

// cancelOnceCtx is a context whose end, at an exact point, carries a chosen
// error: context.Canceled or context.DeadlineExceeded.
type cancelOnceCtx struct {
	context.Context
	once sync.Once
	done chan struct{}
	mu   sync.Mutex
	err  error
}

func newCancelOnceCtx() *cancelOnceCtx {
	return &cancelOnceCtx{Context: context.Background(), done: make(chan struct{})}
}
func (c *cancelOnceCtx) Done() <-chan struct{} { return c.done }
func (c *cancelOnceCtx) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}
func (c *cancelOnceCtx) end(err error) {
	c.once.Do(func() {
		c.mu.Lock()
		c.err = err
		c.mu.Unlock()
		close(c.done)
	})
}

// endingEngine ends the context inside a chosen rule's transaction and returns
// that rule's chosen status. On a context that already ended it refuses before
// capture with an errored result and a nil error, as engine.Run does.
type endingEngine struct {
	api.Engine
	end      func()
	endIn    string
	status   map[string]api.TransactionStatus
	calls    []string
	returned []api.TransactionResult
}

func (e *endingEngine) Run(ctx context.Context, _ api.Transport, txn *api.Transaction, _ bool) (*api.TransactionResult, error) {
	e.calls = append(e.calls, txn.RuleID)
	at := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	result := api.TransactionResult{TransactionID: txn.ID, StartedAt: at, FinishedAt: at}
	if err := ctx.Err(); err != nil {
		result.Status, result.HostUnchanged, result.Error = api.StatusErrored, true, err
		e.returned = append(e.returned, result)
		return &result, nil
	}
	if txn.RuleID == e.endIn {
		e.end()
	}
	result.Status = e.status[txn.RuleID]
	if result.Status == api.StatusCommitted {
		result.CommittedAt = &at
	}
	result.Envelope = &api.EvidenceEnvelope{TransactionID: txn.ID, RuleID: txn.RuleID, Decision: result.Status, SigningKeyID: "fixture-key", Signature: []byte{1}}
	e.returned = append(e.returned, result)
	return &result, nil
}

type endingSink struct{ end func() }

func (s endingSink) Update(progress.Update) { s.end() }

func requireOwnEnvelopes(t *testing.T, got *api.RemediationResult) {
	t.Helper()
	if got == nil {
		return
	}
	for i, txn := range got.Transactions {
		if txn.Envelope != nil && txn.Envelope.TransactionID != txn.TransactionID {
			t.Errorf("entry %d: envelope names %s, transaction is %s", i, txn.Envelope.TransactionID, txn.TransactionID)
		}
	}
	if len(got.Outcomes) != len(got.Transactions) {
		t.Errorf("outcomes = %d, transactions = %d: not index-aligned", len(got.Outcomes), len(got.Transactions))
	}
}

// @spec remediation-cancellation
// @ac AC-08
func TestRemediateWithProgressCancellation(t *testing.T) {
	t.Run("remediation-cancellation/AC-08", func(t *testing.T) {
		committed := api.StatusCommitted
		for _, endErr := range []error{context.Canceled, context.DeadlineExceeded} {
			endErr := endErr
			for _, tc := range []struct {
				name       string
				before     bool
				endIn      string
				sinkEnds   bool
				status     map[string]api.TransactionStatus
				wantNil    bool
				wantErr    bool
				wantEntry  []string
				wantEngine []string
			}{
				{name: "before-the-call", before: true, wantNil: true, wantErr: true},
				{name: "between-rules-after-a-commit", sinkEnds: true,
					status:  map[string]api.TransactionStatus{"first-rule": committed},
					wantErr: true, wantEntry: []string{"first-rule"}, wantEngine: []string{"first-rule"}},
				{name: "last-rule-rolls-back", endIn: "must-not-run",
					status:  map[string]api.TransactionStatus{"first-rule": committed, "second-rule": committed, "must-not-run": api.StatusRolledBack},
					wantErr: true, wantEntry: []string{"first-rule", "second-rule", "must-not-run"}, wantEngine: []string{"first-rule", "second-rule", "must-not-run"}},
				{name: "last-rule-commits", endIn: "must-not-run",
					status:    map[string]api.TransactionStatus{"first-rule": committed, "second-rule": committed, "must-not-run": committed},
					wantEntry: []string{"first-rule", "second-rule", "must-not-run"}, wantEngine: []string{"first-rule", "second-rule", "must-not-run"}},
			} {
				tc := tc
				t.Run(tc.name+"/"+endErr.Error(), func(t *testing.T) {
					installRemediationSSH(t, false)
					ctx := newCancelOnceCtx()
					end := func() { ctx.end(endErr) }
					engine := &endingEngine{end: end, endIn: tc.endIn, status: tc.status}
					var sink progress.Sink
					if tc.sinkEnds {
						sink = endingSink{end: end}
					}
					if tc.before {
						end()
					}
					got, err := (&Service{eng: engine}).RemediateWithProgress(ctx, api.HostConfig{Hostname: "fixture-host"}, progressRemediationRules(), sink)
					if ctx.Err() != endErr {
						t.Fatalf("context = %v, want it ended with %v after the final outcome", ctx.Err(), endErr)
					}
					if tc.wantErr && err != endErr {
						t.Fatalf("error = %v (%T), want ctx.Err() itself: %v", err, err, endErr)
					}
					if !tc.wantErr && err != nil {
						t.Fatalf("error = %v, want nil", err)
					}
					if tc.wantNil != (got == nil) {
						t.Fatalf("result = %#v, want nil: %v", got, tc.wantNil)
					}
					var entries []string
					if got != nil {
						for i, txn := range got.Transactions {
							if i < len(engine.returned) && txn.TransactionID == engine.returned[i].TransactionID && txn.Status == engine.returned[i].Status {
								entries = append(entries, engine.calls[i])
							} else {
								entries = append(entries, "runner-entry:"+string(txn.Status))
							}
						}
					}
					if len(entries) != len(tc.wantEntry) || len(engine.calls) != len(tc.wantEngine) {
						t.Fatalf("entries %v (want %v), engine ran %v (want %v)", entries, tc.wantEntry, engine.calls, tc.wantEngine)
					}
					for i := range entries {
						if entries[i] != tc.wantEntry[i] {
							t.Fatalf("entries %v, want %v", entries, tc.wantEntry)
						}
					}
					requireOwnEnvelopes(t, got)
				})
			}
		}
	})
}

// installDeadlineSSH keeps the race runtime's exit delay in a successful
// stand-in process from consuming the deadline before the slow command
// starts. The child processes still run with race detection enabled.
func installDeadlineSSH(t *testing.T) {
	t.Helper()
	t.Setenv("GORACE", strings.TrimSpace(os.Getenv("GORACE")+" atexit_sleep_ms=0"))
	installRemediationSSH(t, false)
}

// A real deadline that passes during host detection: the first capability
// probe outlasts it, and the SSH transport kills it. The detection is
// discarded rather than read as a host with no capabilities.
//
// @spec remediation-cancellation
// @ac AC-09
func TestRemediateWithProgressDeadlineDuringDetection(t *testing.T) {
	t.Run("remediation-cancellation/AC-09", func(t *testing.T) {
		installDeadlineSSH(t)
		slowFirstProbe(t)
		engine := &endingEngine{status: map[string]api.TransactionStatus{}}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		start := time.Now()
		got, err := (&Service{eng: engine}).RemediateWithProgress(ctx, api.HostConfig{Hostname: "fixture-host"}, progressRemediationRules(), nil)
		if err != context.DeadlineExceeded || got != nil || len(engine.calls) != 0 {
			t.Fatalf("got %#v, %v; engine ran %v", got, err, engine.calls)
		}
		if took := time.Since(start); took > 20*time.Second {
			t.Fatalf("took %s: the slow probe was not stopped", took)
		}
		requireInterruptedSSHCommand(t, remediationCapabilityCommands[0])
	})
}

// A real deadline that passes during the first rule's check: the check is cut
// short, which is not evidence that the rule fails, so its transaction never
// starts.
//
// @spec remediation-cancellation
// @ac AC-09
func TestRemediateWithProgressDeadlineDuringCheck(t *testing.T) {
	t.Run("remediation-cancellation/AC-09", func(t *testing.T) {
		installDeadlineSSH(t)
		slowCommand(t, check.SysctlReadCommand("net.ipv4.ip_forward"))
		engine := &endingEngine{status: map[string]api.TransactionStatus{}}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		start := time.Now()
		got, err := (&Service{eng: engine}).RemediateWithProgress(ctx, api.HostConfig{Hostname: "fixture-host"}, progressRemediationRules(), nil)
		if err != context.DeadlineExceeded || got == nil || len(got.Transactions) != 0 || len(engine.calls) != 0 {
			t.Fatalf("got %#v, %v; engine ran %v", got, err, engine.calls)
		}
		if took := time.Since(start); took > 20*time.Second {
			t.Fatalf("took %s: the slow check was not stopped", took)
		}
		requireInterruptedSSHCommand(t, check.SysctlReadCommand("net.ipv4.ip_forward"))
	})
}

// slowFirstProbe makes the fixture's first capability probe sleep for 30 s.
func slowFirstProbe(t *testing.T) {
	t.Helper()
	slowCommand(t, remediationCapabilityCommands[0])
}

// slowCommand makes the fixture sleep 30 s before answering cmd.
func slowCommand(t *testing.T, cmd string) {
	t.Helper()
	path := os.Getenv("KENSA_KN198_SSH_FIXTURE")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fixture remediationSSHFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	fixture.SleepSeconds = map[string]int{cmd: 30}
	if data, err = json.Marshal(fixture); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// requireInterruptedSSHCommand checks the stand-in's process log. The slow
// subprocess must have started and must not have reached its answer.
func requireInterruptedSSHCommand(t *testing.T, command string) {
	t.Helper()
	data, err := os.ReadFile(os.Getenv("KENSA_KN198_SSH_FIXTURE"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture remediationSSHFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(fixture.EventLog)
	if err != nil {
		t.Fatal(err)
	}
	starts, done := 0, 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		switch line {
		case "start\t" + command:
			starts++
		case "done\t" + command:
			done++
		}
	}
	t.Logf("stand-in SSH command %q started %d times and completed %d times", command, starts, done)
	if starts != 1 || done != 0 {
		t.Fatalf("interrupted command %q started %d times and completed %d times; log=%q", command, starts, done, data)
	}
}

// targetKptrFailingRule fails on a fresh fixture host and persists to the
// alternate file, so the host shows whether it was ever applied.
func targetKptrFailingRule(id string) *api.Rule {
	return &api.Rule{ID: id, Severity: "medium", Transactional: true, Implementations: []api.Implementation{{
		Default: true,
		Check:   api.Check{Method: "sysctl_value", Params: api.Params{"key": targetKptrKey, "expected": "0"}},
		Remediation: api.Remediation{Mechanism: "sysctl_set", Params: api.Params{
			"key": targetKptrKey, "value": "0", "persist_file": targetAlternatePath,
		}},
	}}}
}

func describeRows(rows []api.TransactionRecord) string {
	var out []string
	for _, r := range rows {
		out = append(out, fmt.Sprintf("%s %s %s", r.ID, r.RuleID, r.Status))
	}
	return strings.Join(out, "; ")
}

func storedRows(t *testing.T, svc *Service, rule string) []api.TransactionRecord {
	t.Helper()
	page, err := svc.store.Query(context.Background(), api.LogFilter{RuleIDs: []string{rule}}, api.Page{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("store query for %s returned %d rows: %s", rule, len(page.Transactions), describeRows(page.Transactions))
	return page.Transactions
}

// The real engine and store. The context ends during the first rule's Apply
// (api.Kensa.Remediate) or right after the first rule's outcome
// (RemediateWithProgress). The second rule never starts: it has no entry, no
// persisted history row, and its host state is untouched.
//
// @spec remediation-cancellation
// @ac AC-10
func TestRemediateCancellationRealStore(t *testing.T) {
	t.Run("remediation-cancellation/AC-10", func(t *testing.T) {
		t.Run("api-remediate-ends-during-apply", func(t *testing.T) {
			host := newTargetHost(t, targetHostA)
			svc := newTargetService(t, newTargetFleet(t, host))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			host.onFirstApply = cancel
			got, err := svc.Remediate(ctx, targetHostConfig(targetHostA, nil),
				[]*api.Rule{targetForwardRule("kn-forward"), targetKptrFailingRule("kn-kptr")})
			// Errorf, not Fatalf: the stored rows are measured whatever the call
			// returned, so a run on the old runner shows its rows too.
			if err != context.Canceled {
				t.Errorf("error = %v, want context.Canceled itself", err)
			}
			if got == nil || len(got.Transactions) == 0 {
				t.Fatalf("result = %#v, want the first rule's transaction", got)
			}
			if len(got.Transactions) != 1 {
				t.Errorf("result has %d entries, want the first rule's transaction only: %#v", len(got.Transactions), got.Transactions[1:])
			}
			first := got.Transactions[0]
			t.Logf("first rule ended %s (HostUnchanged %v, error %v)", first.Status, first.HostUnchanged, first.Error)
			requireOwnEnvelopes(t, got)
			if rows := storedRows(t, svc, "kn-forward"); len(rows) != 1 || rows[0].ID != first.TransactionID || rows[0].Status != first.Status {
				t.Errorf("first rule's stored rows = %#v, want its one transaction with status %s", rows, first.Status)
			}
			if rows := storedRows(t, svc, "kn-kptr"); len(rows) != 0 {
				t.Errorf("a rule that never started has %d stored row(s): %s", len(rows), describeRows(rows))
			}
			if v := host.value(targetKptrKey); v != "1" {
				t.Errorf("unstarted rule's sysctl = %q, want untouched 1", v)
			}
			if _, ok := host.file(targetAlternatePath); ok {
				t.Error("unstarted rule's persist file was written")
			}
		})
		t.Run("remediate-with-progress-ends-after-a-commit", func(t *testing.T) {
			read := installTargetSSH(t, targetHostA)
			svc, err := DefaultWithEngineOptions(context.Background(), filepath.Join(t.TempDir(), "results.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = svc.Close() })
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			got, err := svc.RemediateWithProgress(ctx, targetHostConfig(targetHostA, nil),
				[]*api.Rule{targetForwardRule("kn-forward"), targetKptrFailingRule("kn-kptr")}, endingSink{end: cancel})
			if err != context.Canceled {
				t.Errorf("error = %v, want context.Canceled itself", err)
			}
			if got == nil || len(got.Transactions) != 1 || got.Transactions[0].Status != api.StatusCommitted {
				t.Errorf("result = %#v, want the first rule's committed transaction only", got)
			}
			requireOwnEnvelopes(t, got)
			if rows := storedRows(t, svc, "kn-forward"); len(rows) != 1 || rows[0].Status != api.StatusCommitted {
				t.Errorf("first rule's stored rows = %#v", rows)
			} else if got != nil && len(got.Transactions) > 0 && rows[0].ID != got.Transactions[0].TransactionID {
				t.Errorf("stored transaction ID = %s, returned %s", rows[0].ID, got.Transactions[0].TransactionID)
			}
			if rows := storedRows(t, svc, "kn-kptr"); len(rows) != 0 {
				t.Errorf("a rule that never started has %d stored row(s): %s", len(rows), describeRows(rows))
			}
			st := read()
			if _, exists := st.Files[targetAlternatePath]; st.Sysctl[targetKptrKey] != "1" || exists {
				t.Errorf("unstarted rule touched the host: %+v", st)
			}
		})
	})
}

// addFixtureCommand makes the fixture host answer cmd with result after
// sleep seconds.
func addFixtureCommand(t *testing.T, cmd string, result api.CommandResult, sleep int) {
	t.Helper()
	path := os.Getenv("KENSA_KN198_SSH_FIXTURE")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fixture remediationSSHFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	fixture.Commands[cmd] = result
	if fixture.SleepSeconds == nil {
		fixture.SleepSeconds = map[string]int{}
	}
	fixture.SleepSeconds[cmd] = sleep
	if data, err = json.Marshal(fixture); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Through the SSH transport, a deadline that kills a dpkg_absent query on a
// host where the package is installed. The SSH transport returns an error
// wrapping the deadline error. The query gives no verdict, the engine
// never runs, and the call returns the deadline error itself.
//
// @spec remediation-cancellation
// @ac AC-12
func TestRemediateWithProgressDeadlineKillsAPassPolarityCheck(t *testing.T) {
	t.Run("remediation-cancellation/AC-12", func(t *testing.T) {
		installDeadlineSSH(t)
		query := "LC_ALL=C; export LC_ALL; command -v dpkg-query >/dev/null 2>&1 || { echo kensa-no-tool; exit 0; }; dpkg-query -W -f='kensa-db ${db:Status-Abbrev}\\n' dpkg 2>&1; echo \"kensa-db-exit $?\"; dpkg-query -W -f='kensa-pkg ${db:Status-Abbrev}|${Package}\\n' -- 'telnet' 2>&1; echo \"kensa-exit $?\""
		addFixtureCommand(t, query, api.CommandResult{}, 30)
		rule := &api.Rule{ID: "telnet-absent", Severity: "high", Transactional: true, Implementations: []api.Implementation{{
			Default:     true,
			Check:       api.Check{Method: "dpkg_absent", Params: api.Params{"name": "telnet"}},
			Remediation: api.Remediation{Mechanism: "package_absent", Params: api.Params{"name": "telnet"}},
		}}}
		engine := &endingEngine{status: map[string]api.TransactionStatus{}}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		start := time.Now()
		got, err := (&Service{eng: engine}).RemediateWithProgress(ctx, api.HostConfig{Hostname: "fixture-host"}, []*api.Rule{rule}, nil)
		if err != context.DeadlineExceeded || got == nil || len(got.Transactions) != 0 || len(got.Outcomes) != 0 || len(engine.calls) != 0 {
			t.Fatalf("got %#v, %v; engine ran %v", got, err, engine.calls)
		}
		if took := time.Since(start); took > 20*time.Second {
			t.Fatalf("took %s: the slow pass-polarity check was not stopped", took)
		}
		requireInterruptedSSHCommand(t, query)
	})
}
