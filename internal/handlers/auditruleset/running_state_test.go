package auditruleset_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/auditnl"
	"github.com/Hanalyx/kensa/internal/handlers/auditruleset"
	"github.com/Hanalyx/kensa/internal/restoration"
)

// Each audit_rule_set partial that restored the drop-in and left only the
// live ruleset says only running state is left: an unload that failed or
// did not take (netlink), a staged rule the host may have loaded at boot
// (netlink and shell), an immutable config (shell), and an unload the
// listing cannot confirm (shell). A rollback that kept audit.rules or
// audit.rules.prev, after a script that finished and a read-back, says
// so and names both outputs as they are, which an operator may accept;
// that outranks the first, so it is never runtime residue. A rollback
// that stopped before it finished, or could not read the outputs back,
// says the disk is not restored, even where the restore of the drop-in
// said only running state was left (an immutable config, a listing that
// cannot be read). A pre-state that predates the outputs record may be
// accepted only when the outputs are read back and named. A clean restore
// says nothing.
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestEveryAuditPartialSaysWhatItLeft(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	const staged = "-a always,exit -F arch=b64 -S execve -k exec"
	const listed = "-a always,exit -F arch=b64 -S execve -F key=exec"
	d640 := compiled0.identity()
	s0, s1 := compiled0.digest(), compiled1.digest()
	netlinkCommitted := func(setup func(f *auditnl.FakeAuditTransport)) func(ctx context.Context) (*api.RollbackResult, error) {
		return func(ctx context.Context) (*api.RollbackResult, error) {
			f := fakeAudit()
			setup(f)
			h := auditruleset.New()
			params := api.Params{"rule": ruleLine}
			pre, err := h.Capture(context.Background(), f, params)
			if err != nil {
				return nil, err
			}
			if _, err := h.Apply(context.Background(), f, params, nil); err != nil {
				return nil, err
			}
			return h.Rollback(ctx, f, pre)
		}
	}
	immutableOutputs := func(m string) func(ctx context.Context) (*api.RollbackResult, error) {
		return func(ctx context.Context) (*api.RollbackResult, error) {
			tp := rollbackHost(m, &api.CommandResult{Stdout: outputsStdout(compiled0, prevNew)})
			tp.Results["auditctl -s 2>/dev/null"] = &api.CommandResult{Stdout: "enabled 2\n"}
			if m == mark(d640, d640, compiled0.digest(), s1, s0, "absent", "yes") {
				tp.Results[auditruleset.OutputsReadCmd] = &api.CommandResult{Stdout: outputsStdout(compiled0, nil)}
			}
			return auditruleset.New().Rollback(ctx, tp, shellRulePre(outputsRecord(compiled0, nil)))
		}
	}
	for _, tc := range []struct {
		name          string
		rollback      func(ctx context.Context) (*api.RollbackResult, error)
		partial, only bool
		kept          bool
	}{
		{"netlink: the rule stays loaded", netlinkCommitted(func(f *auditnl.FakeAuditTransport) { f.DeleteNoop = true }), true, true, false},
		{"netlink: the unload fails", netlinkCommitted(func(f *auditnl.FakeAuditTransport) { f.DeleteErr = errors.New("no buffer space") }), true, true, false},
		{"netlink: restored", netlinkCommitted(func(*auditnl.FakeAuditTransport) {}), false, false, false},
		{"netlink staged: the listing cannot be read", func(ctx context.Context) (*api.RollbackResult, error) {
			f := fakeAudit()
			pre := stagedNetlink(t, f, staged)
			f.GetRulesErr = errors.New("netlink: no buffer space")
			return auditruleset.New().Rollback(ctx, f, pre)
		}, true, true, false},
		{"shell staged: the listing cannot be read", func(ctx context.Context) (*api.RollbackResult, error) {
			tp := shellFake()
			tp.Results["auditctl -l"] = &api.CommandResult{ExitCode: 1}
			return auditruleset.New().Rollback(ctx, tp, stagedShellPre(staged))
		}, true, true, false},
		{"shell: the config is immutable", func(ctx context.Context) (*api.RollbackResult, error) {
			tp := shellFake()
			tp.Results["auditctl -s 2>/dev/null"] = &api.CommandResult{Stdout: "enabled 2\nfailure 1\n"}
			return auditruleset.New().Rollback(ctx, tp, &api.PreState{Data: auditruleset.WithSteadyOutputs(map[string]interface{}{
				"path": auditPath, "file_existed": false, "prior_content": "",
			})})
		}, true, true, false},
		{"shell: the status is unreadable and the rule stays loaded", func(ctx context.Context) (*api.RollbackResult, error) {
			tp := shellFake()
			tp.Results["auditctl -s 2>/dev/null"] = &api.CommandResult{ExitCode: 1}
			tp.Results["auditctl -l"] = &api.CommandResult{Stdout: listed + "\n"}
			measuredHost(tp, staged, listed)
			return auditruleset.New().Rollback(ctx, tp, &api.PreState{Mechanism: "audit_rule_set", Data: auditruleset.WithSteadyOutputs(map[string]interface{}{
				"path": auditPath, "file_existed": false, "prior_content": "",
				"file_added_lines": []string{staged}, "persist_only": false,
			})})
		}, true, true, false},
		{"shell: immutable, the outputs restored", immutableOutputs(mark(d640, d640, compiled0.digest(), s1, s0, "absent", "yes")), true, true, false},
		{"shell: immutable, audit.rules.prev kept", immutableOutputs(mark(d640, d640, prevNew.digest(), s1, s0, "absent", "yes", "prev-content")), true, false, true},
		{"shell: audit.rules.prev kept after a clean unload", func(ctx context.Context) (*api.RollbackResult, error) {
			tp := rollbackHost(mark(d640, d640, prevNew.digest(), s1, s0, "absent", "yes", "prev-content"), &api.CommandResult{Stdout: outputsStdout(compiled0, prevNew)})
			return auditruleset.New().Rollback(ctx, tp, shellRulePre(outputsRecord(compiled0, nil)))
		}, true, false, true},
		{"shell: the rollback stopped before it finished with the outputs", func(ctx context.Context) (*api.RollbackResult, error) {
			m := strings.TrimSuffix(mark(d640, d640, prevNew.digest(), s1, s0, "absent", "yes", "prev-content"), "KENSA_DONE")
			tp := rollbackHost(m, &api.CommandResult{Stdout: outputsStdout(compiled0, prevNew)})
			return auditruleset.New().Rollback(ctx, tp, shellRulePre(outputsRecord(compiled0, nil)))
		}, true, false, false},
		{"shell: the outputs cannot be read back", func(ctx context.Context) (*api.RollbackResult, error) {
			tp := rollbackHost(mark(d640, d640, prevNew.digest(), s1, s0, "absent", "yes", "prev-content"), &api.CommandResult{ExitCode: 1})
			return auditruleset.New().Rollback(ctx, tp, shellRulePre(outputsRecord(compiled0, nil)))
		}, true, false, false},
		{"shell: immutable, the outputs cannot be read back", func(ctx context.Context) (*api.RollbackResult, error) {
			tp := rollbackHost(mark(d640, d640, prevNew.digest(), s1, s0, "absent", "yes", "prev-content"), &api.CommandResult{ExitCode: 1})
			tp.Results["auditctl -s 2>/dev/null"] = &api.CommandResult{Stdout: "enabled 2\n"}
			return auditruleset.New().Rollback(ctx, tp, shellRulePre(outputsRecord(compiled0, nil)))
		}, true, false, false},
		{"shell: immutable, the rollback stopped before it finished with the outputs", func(ctx context.Context) (*api.RollbackResult, error) {
			m := strings.TrimSuffix(mark(d640, d640, prevNew.digest(), s1, s0, "absent", "yes", "prev-content"), "KENSA_DONE")
			tp := rollbackHost(m, &api.CommandResult{Stdout: outputsStdout(compiled0, prevNew)})
			tp.Results["auditctl -s 2>/dev/null"] = &api.CommandResult{Stdout: "enabled 2\n"}
			return auditruleset.New().Rollback(ctx, tp, shellRulePre(outputsRecord(compiled0, nil)))
		}, true, false, false},
		{"shell: the listing cannot be read, the outputs cannot be read back", func(ctx context.Context) (*api.RollbackResult, error) {
			tp := rollbackHost(mark(d640, d640, prevNew.digest(), s1, s0, "absent", "yes", "prev-content"), &api.CommandResult{ExitCode: 1})
			tp.Results["auditctl -l"] = &api.CommandResult{ExitCode: 1}
			return auditruleset.New().Rollback(ctx, tp, shellRulePre(outputsRecord(compiled0, nil)))
		}, true, false, false},
		{"shell: no outputs record, the outputs named as they are", func(ctx context.Context) (*api.RollbackResult, error) {
			tp := rollbackHost("", &api.CommandResult{Stdout: outputsStdout(compiled0, prevNew)})
			return auditruleset.New().Rollback(ctx, tp, shellRulePre(nil))
		}, true, false, true},
		{"shell: no outputs record, the outputs cannot be read back", func(ctx context.Context) (*api.RollbackResult, error) {
			tp := rollbackHost("", &api.CommandResult{ExitCode: 1})
			return auditruleset.New().Rollback(ctx, tp, shellRulePre(nil))
		}, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, only := restoration.Begin(context.Background())
			res, err := tc.rollback(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if res.PartialRestore != tc.partial {
				t.Fatalf("fixture: partial = %v, want %v: %+v", res.PartialRestore, tc.partial, res)
			}
			if got := only(); got != tc.only {
				t.Fatalf("running state only = %v, want %v: %q", got, tc.only, res.Detail)
			}
			if got := restoration.KeptOutputsOnly(ctx); got != tc.kept {
				t.Fatalf("kept outputs only = %v, want %v: %q", got, tc.kept, res.Detail)
			}
			if tc.kept && !strings.Contains(res.Detail, "kept as they are now: /etc/audit/audit.rules sha256 ") {
				t.Fatalf("a partial an operator may accept does not name the outputs: %q", res.Detail)
			}
		})
	}
}
