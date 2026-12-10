package engine

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/restoration"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
)

// refusedPartial is a stand-in rollback handler. Its calls are marked as
// listed (ack or refused); it then says only running state is left, or,
// with kept, that it kept the audit outputs, and returns a partial,
// whatever reached the host. Once healed, it acknowledges one call and
// restores.
type refusedPartial struct {
	*FakeHandler
	calls  []string
	kept   bool
	healed bool
}

func (h *refusedPartial) Rollback(ctx context.Context, _ api.Transport, _ *api.PreState) (*api.RollbackResult, error) {
	h.mu.Lock()
	h.RollbackCalls++
	h.mu.Unlock()
	if h.healed {
		completion.Acknowledge(ctx)
		return &api.RollbackResult{Success: true}, nil
	}
	for _, c := range h.calls {
		switch c {
		case "ack":
			completion.Acknowledge(ctx)
		case "refused":
			completion.NotSent(ctx, errors.New("ssh: transport is closed"))
		}
	}
	if h.kept {
		restoration.OutputsKept(ctx)
		return &api.RollbackResult{Success: false, PartialRestore: true, Detail: "drop-in restored; kept as they are now: /etc/audit/audit.rules sha256 aa"}, nil
	}
	restoration.RunningStateOnly(ctx)
	return &api.RollbackResult{Success: false, PartialRestore: true, Detail: "persist file restored; running value not set"}, nil
}

// A partial returned after a rollback call was refused before it was sent
// is not a partial: what the handler says it restored may never have
// reached the host. With every call refused the step is not sent; with a
// call that ran, before or after the refused one, it is failed. Either way the rollback is not
// reported partial, no runtime-residue or kept-outputs outcome is recorded
// and no acceptance is offered, a rollback of an older transaction still
// waits for it, and a retry of it is not refused.
//
// @spec engine-transaction
// @ac AC-58
func TestAPartialAfterARefusedCallIsNotRuntimeResidue(t *testing.T) {
	t.Run("engine-transaction/AC-58", func(t *testing.T) {})
	for _, tc := range []struct {
		name      string
		mechanism string
		kept      bool
		calls     []string
		want      rollbackoutcome.Class
	}{
		{"running state only, every call refused", "sysctl_set", false, []string{"refused"}, rollbackoutcome.NotSent},
		{"running state only, a call ran, a later one refused", "sysctl_set", false, []string{"ack", "refused"}, rollbackoutcome.Failed},
		{"running state only, a call refused, a later one ran", "sysctl_set", false, []string{"refused", "ack"}, rollbackoutcome.Failed},
		{"outputs kept, every call refused", "audit_rule_set", true, []string{"refused"}, rollbackoutcome.NotSent},
		{"outputs kept, a call ran, a later one refused", "audit_rule_set", true, []string{"ack", "refused"}, rollbackoutcome.Failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGateFixture(t, "fake_cap")
			h := &refusedPartial{FakeHandler: &FakeHandler{HandlerName: tc.mechanism, IsCapturable: true}, calls: tc.calls, kept: tc.kept}
			f.e.registry.Register(h)
			older := f.commit(t, "web1", "fake_cap")
			newer := f.commit(t, "web1", tc.mechanism)
			tr := observing{NewFakeTransport()}

			ctx, report := rollbackoutcome.Begin(f.ctx)
			res, err := f.e.RollbackTransaction(ctx, tr, newer)
			if err != nil {
				t.Fatal(err)
			}
			steps := report.Steps()
			if len(steps) != 1 || steps[0].Class != tc.want {
				t.Fatalf("steps %+v, want one %s", steps, tc.want)
			}
			if res.Success || res.PartialRestore {
				t.Errorf("the rollback reads success %v, partial %v: %+v", res.Success, res.PartialRestore, res)
			}
			if standing, err := f.s.RuntimeResidueStanding(f.ctx, newer.ID); err != nil || standing {
				t.Errorf("runtime residue recorded = %v (%v), want none", standing, err)
			}
			if n := f.eventCount(t, newer.ID, "kept_outputs"); n != 0 || strings.Contains(res.Detail, "--accept-kept-outputs") {
				t.Errorf("kept outputs recorded (%d rows) or an acceptance offered: %q", n, res.Detail)
			}

			calls := f.handlers["fake_cap"].RollbackCalls
			_, err = f.e.RollbackTransaction(f.ctx, tr, older)
			var ne *NewerTransactionError
			if !errors.As(err, &ne) || f.handlers["fake_cap"].RollbackCalls != calls {
				t.Errorf("the older rollback did not wait for the newer one: %v", err)
			}

			h.healed = true
			before := h.RollbackCalls
			res, err = f.e.RollbackTransaction(f.ctx, tr, newer)
			if err != nil || !res.Success || h.RollbackCalls != before+1 {
				t.Errorf("a retry of the newer rollback was refused or did not run: %+v, %v", res, err)
			}
		})
	}
}

// A rollback with a refused call names what its handler reported. A
// restoration it reported, whole or partial, is named as the handler's
// report and as not confirmed; a failure it reported is kept with the
// refusal after it.
//
// @spec engine-transaction
// @ac AC-58
func TestARefusedRollbackNamesItsHandlersReportAsNotConfirmed(t *testing.T) {
	t.Run("engine-transaction/AC-58", func(t *testing.T) {})
	const note = "a command of this rollback was refused before it was sent"
	for _, tc := range []struct {
		name   string
		result *api.RollbackResult
		want   string
	}{
		{"a success", &api.RollbackResult{Success: true, Detail: "file restored"}, "the handler reported: file restored; " + note + ", so that report is not confirmed"},
		{"a partial", &api.RollbackResult{PartialRestore: true, Detail: "file restored; running value not set"}, "the handler reported: file restored; running value not set; " + note + ", so that report is not confirmed"},
		{"a success with no detail", &api.RollbackResult{Success: true}, note + ", so the handler's report of a restoration is not confirmed"},
		{"a partial with no detail", &api.RollbackResult{PartialRestore: true}, note + ", so the handler's report of a restoration is not confirmed"},
		{"a failure", &api.RollbackResult{Detail: "restore exited 1"}, "restore exited 1; " + note},
		{"a failure with no detail", &api.RollbackResult{}, note},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGateFixture(t)
			f.e.registry.Register(&scripted{FakeHandler: &FakeHandler{HandlerName: "fake_s", IsCapturable: true}, calls: []string{"ack", "refused"}, result: tc.result})
			rec := f.commit(t, "web1", "fake_s")
			res, err := f.e.RollbackTransaction(f.ctx, observing{NewFakeTransport()}, rec)
			if err != nil {
				t.Fatal(err)
			}
			if res.Detail != tc.want {
				t.Errorf("detail %q, want %q", res.Detail, tc.want)
			}
		})
	}
}
