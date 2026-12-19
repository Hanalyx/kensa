package ssh

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/scan"
	"github.com/Hanalyx/kensa/internal/targetid"
)

// @spec engine-transaction
// @ac AC-58
// @spec ssh-connection
// @ac AC-15
// @ac AC-04
func TestRunWithoutClientResult(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-58")
	t.Log("// @spec ssh-connection\n// @ac AC-15")
	t.Log("// @spec ssh-connection\n// @ac AC-04")
	saved := runClient
	t.Cleanup(func() { runClient = saved })
	for _, tc := range []struct {
		name            string
		closed, started bool
		ctxErr          error
	}{
		{name: "closed", closed: true},
		{name: "closed and canceled", closed: true, ctxErr: context.Canceled},
		{name: "start"},
		{name: "wait", started: true},
		{name: "canceled before start", ctxErr: context.Canceled},
		{name: "deadline during wait", started: true, ctxErr: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			switch tc.ctxErr {
			case context.Canceled:
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			case context.DeadlineExceeded:
				c, cancel := context.WithDeadline(ctx, time.Time{})
				defer cancel()
				ctx = c
			}
			hooked := false
			ctx = completion.WithUnknownHandler(ctx, func(error) { hooked = true })
			tr := &Transport{closed: tc.closed, cfg: Config{Host: "fixture.invalid", Password: leakSSHPassword, SudoPassword: leakSudoPassword}}
			ctx, finish := tr.BeginTransactionCall(completion.ForRestoration(ctx))
			cause := errors.New("fixture failure\n" + leakSSHPassword)
			called := false
			runClient = func(cmd *exec.Cmd) error {
				called = true
				if tc.started {
					cmd.Process = &os.Process{}
				}
				_, _ = fmt.Fprintf(cmd.Stderr, "diagnostic\r\nssh=%s sudo=%s\n", leakSSHPassword, leakSudoPassword)
				return cause
			}
			result, err := tr.Run(ctx, "private-command")
			ack, problem := finish()
			if called == tc.closed || result != nil || !errors.Is(err, completion.ErrConnectionLost) {
				t.Errorf("called=%v result=%v err=%v, want no answer", called, result, err)
			}
			started, refused, observed := completion.Calls(ctx)
			if !observed || ack || hooked != tc.started {
				t.Errorf("observed=%v ack=%v hooked=%v", observed, ack, hooked)
			}
			if tc.started {
				if started != 1 || refused != 0 || !errors.Is(problem, completion.ErrConnectionLost) {
					t.Errorf("want unknown completion, got started=%d refused=%d problem=%v", started, refused, problem)
				}
			} else if started != 0 || refused != 1 || problem != nil {
				t.Errorf("want not sent, got started=%d refused=%d problem=%v", started, refused, problem)
			}
			if tc.ctxErr != nil && !errors.Is(err, tc.ctxErr) {
				t.Errorf("lost context error: %v", err)
			}
			if !tc.started && (err == nil || !strings.Contains(err.Error(), "command not sent")) {
				t.Errorf("missing refusal diagnostic: %v", err)
			}
			if tc.closed {
				return
			}
			if !errors.Is(err, cause) {
				t.Errorf("lost error identity: %v", err)
			}
			hidesSecrets(t, "client failure", err, tr.cfg)
			if strings.ContainsAny(err.Error(), "\r\n") || strings.Contains(err.Error(), "private-command") || !strings.Contains(err.Error(), "fixture failure") {
				t.Errorf("unexpected diagnostic: %q", err)
			}
		})
	}
}

func TestRunWithClientResult(t *testing.T) {
	saved := runClient
	t.Cleanup(func() { runClient = saved })
	runClient = func(cmd *exec.Cmd) error {
		cmd.Process = &os.Process{}
		_, err := fmt.Fprintln(cmd.Stdout, "answer")
		return err
	}
	tr := &Transport{cfg: Config{Host: "fixture.invalid"}}
	ctx, finish := tr.BeginTransactionCall(completion.ForRestoration(context.Background()))
	result, err := tr.Run(ctx, "control")
	ack, problem := finish()
	if err != nil || result == nil || result.ExitCode != 0 || result.Stdout != "answer" || !ack || problem != nil {
		t.Fatalf("result=%v err=%v ack=%v problem=%v", result, err, ack, problem)
	}
}

// Inject the missing result at the SSH client, before the scanner or
// engine has classified it. A waiting client already started.
func clientCheck(t *testing.T, failure string) *Transport {
	t.Helper()
	saved := runClient
	calls := 0
	t.Cleanup(func() {
		runClient = saved
		if calls != 1 {
			t.Errorf("check calls = %d, want 1", calls)
		}
	})
	runClient = func(cmd *exec.Cmd) error {
		command := remoteScript(t, cmd.Args[len(cmd.Args)-1])
		switch {
		case command == "check-fixture":
			calls++
			if failure == "wait" {
				cmd.Process = &os.Process{}
			}
			if failure != "answer" {
				return errors.New("fixture " + failure)
			}
		case strings.Contains(command, targetid.ProbeTag):
			fmt.Fprintln(cmd.Stdout, engine.FakeProbeResult(command, &engine.FakeTargetIdentity).Stdout)
		case command == "auditctl -l":
			fmt.Fprintln(cmd.Stdout, "-w /etc/passwd -p wa -k identity")
		case strings.Contains(command, "KENSA_OSRELEASE_ABSENT"):
			fmt.Fprintln(cmd.Stdout, "KENSA_OSRELEASE_ABSENT")
		}
		return nil
	}
	return &Transport{cfg: Config{Host: "fixture.invalid"}}
}

// @spec no-answer
// @ac AC-06
func TestClientFailureBeforeApply(t *testing.T) {
	probe := api.Check{Method: "command", Params: api.Params{"cmd": "check-fixture"}}
	ambiguous := api.Check{Method: "audit_rule_exists", Params: api.Params{"rule": "-w /etc/passwd -p wa -k identity"}}
	for name, check := range map[string]api.Check{
		"single":          probe,
		"ambiguous first": {Checks: []api.Check{ambiguous, probe}},
		"ambiguous last":  {Checks: []api.Check{probe, ambiguous}},
	} {
		for _, outcome := range []string{"start", "wait", "answer"} {
			t.Run("no-answer/AC-06/"+name+"/"+outcome, func(t *testing.T) {
				tr := clientCheck(t, outcome)
				eng := &lostEngine{}
				rule := &api.Rule{ID: "fixture", Severity: "medium", Implementations: []api.Implementation{{
					Default: true, Check: check, Remediation: api.Remediation{Mechanism: "file_content"},
				}}}
				res, err := scan.New(eng).Remediate(context.Background(), tr, []*api.Rule{rule})
				if err != nil || res == nil || len(eng.ran) != 0 || len(res.Transactions) != 1 || len(res.Outcomes) != 1 {
					t.Fatalf("runs=%v result=%+v err=%v", eng.ran, res, err)
				}
				rec := res.Transactions[0]
				if outcome == "answer" {
					if name == "single" && !rec.AlreadyCompliant || name != "single" && res.Outcomes[0].Status != api.ComplianceSkipped {
						t.Fatalf("control: %+v", res)
					}
					return
				}
				if rec.Status != api.StatusErrored || !rec.HostUnchanged || rec.CommittedAt != nil ||
					!errors.Is(rec.Error, ErrConnectionLost) || res.Outcomes[0].Status != api.ComplianceError || !errors.Is(res.Outcomes[0].Err, ErrConnectionLost) {
					t.Fatalf("unexpected verdict: %+v", res)
				}
			})
		}
	}
}

// @spec no-answer
// @ac AC-10
func TestClientFailureAfterApply(t *testing.T) {
	for _, outcome := range []string{"start", "wait", "answer"} {
		t.Run("no-answer/AC-10/"+outcome, func(t *testing.T) {
			tr := clientCheck(t, outcome)
			h := &engine.FakeHandler{HandlerName: "fixture", IsCapturable: true, RollbackResult: &api.RollbackResult{Success: true}}
			reg := handler.NewRegistry()
			reg.Register(h)
			txn := &api.Transaction{
				HostID: "fixture", RuleID: "fixture", Transactional: true,
				Steps: []api.Step{{Mechanism: h.Name()}},
				Check: api.Check{Method: "command", Params: api.Params{"cmd": "check-fixture"}},
			}
			res, err := engine.New(engine.WithRegistry(reg)).Run(context.Background(), tr, txn, false)
			if err != nil || res == nil || h.ApplyCalls != 1 {
				t.Fatalf("apply calls=%d result=%+v err=%v", h.ApplyCalls, res, err)
			}
			if outcome == "answer" {
				if res.Status != api.StatusCommitted || res.CommittedAt == nil || h.RollbackCalls != 0 {
					t.Fatalf("control: %+v", res)
				}
				return
			}
			if res.Status != api.StatusRolledBack || res.CommittedAt != nil || h.RollbackCalls != 1 {
				t.Fatalf("rollbacks=%d result=%+v", h.RollbackCalls, res)
			}
			if res.Envelope != nil {
				for _, v := range res.Envelope.ValidatorResults {
					if v.Name == "post-apply-recheck" && strings.Contains(v.Detail, "got no answer") && strings.Contains(v.Detail, "fixture "+outcome) {
						return
					}
				}
			}
			t.Fatalf("no missing-result evidence for %s: %+v", outcome, res.Envelope)
		})
	}
}
