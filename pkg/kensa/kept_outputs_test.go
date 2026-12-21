package kensa

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/check"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/restoration"
)

// keptOutputsHandler stands in for audit_rule_set: its Apply converges the
// check, and its rollback ends in a partial that kept the audit outputs.
type keptOutputsHandler struct {
	results   map[string]api.CommandResult
	rollbacks int
}

func (*keptOutputsHandler) Name() string     { return "audit_rule_set" }
func (*keptOutputsHandler) Capturable() bool { return true }
func (h *keptOutputsHandler) Capture(context.Context, api.Transport, api.Params) (*api.PreState, error) {
	return &api.PreState{
		Mechanism:  h.Name(),
		Capturable: true,
		Data: map[string]any{
			"path":          "/etc/audit/rules.d/test.rules",
			"file_existed":  true,
			"prior_content": "# original\n",
		},
	}, nil
}
func (h *keptOutputsHandler) Apply(context.Context, api.Transport, api.Params, *api.PreState) (*api.StepResult, error) {
	h.results[check.SysctlReadCommand("net.ipv4.ip_forward")] = api.CommandResult{Stdout: "0"}
	return &api.StepResult{Success: true}, nil
}
func (h *keptOutputsHandler) Rollback(ctx context.Context, _ api.Transport, _ *api.PreState) (*api.RollbackResult, error) {
	h.rollbacks++
	restoration.OutputsKept(ctx)
	return &api.RollbackResult{Success: false, PartialRestore: true, Detail: "drop-in restored; but kept as they are now: /etc/audit/audit.rules sha256 ab"}, nil
}

// A library caller cannot accept a partial that kept the audit outputs: its
// rollbacks of the transaction each end in that partial, none is recorded
// as accepted, and a rollback of an older transaction on the host stays
// refused. Only the CLI's flag can accept it.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestALibraryCallerCannotAcceptKeptOutputs(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	ctx := context.Background()
	results := map[string]api.CommandResult{check.SysctlReadCommand("net.ipv4.ip_forward"): {Stdout: "1"}}
	h := &keptOutputsHandler{results: results}
	reg := handler.NewRegistry()
	reg.Register(h)
	svc, err := DefaultWithTransportFactory(ctx, filepath.Join(t.TempDir(), "s.db"), &fakeFactory{results: results}, engine.WithRegistry(reg))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	host := api.HostConfig{Hostname: "lib-target"}
	remediate := func(id string) uuid.UUID {
		t.Helper()
		results[check.SysctlReadCommand("net.ipv4.ip_forward")] = api.CommandResult{Stdout: "1"}
		rule := &api.Rule{ID: id, Transactional: true, Implementations: []api.Implementation{{Default: true, Check: api.Check{Method: "sysctl_value", Params: api.Params{"key": "net.ipv4.ip_forward", "expected": "0"}}, Remediation: api.Remediation{Mechanism: h.Name()}}}}
		r, err := svc.Remediate(ctx, host, []*api.Rule{rule})
		if err != nil || r == nil || len(r.Transactions) != 1 || r.Transactions[0].Status != api.StatusCommitted {
			t.Fatalf("remediate %s did not commit: %+v, %v", id, r, err)
		}
		return r.Transactions[0].TransactionID
	}
	older := remediate("older")
	newer := remediate("newer")
	for i := 0; i < 2; i++ {
		res, err := svc.Rollback(ctx, host, newer)
		if err != nil || res == nil || !res.PartialRestore || strings.Contains(res.Detail, "accepted with") {
			t.Fatalf("library rollback %d: %+v, %v", i+1, res, err)
		}
		if _, ok, err := svc.KeptOutputsAccepted(ctx, newer); err != nil || ok {
			t.Fatalf("a library rollback recorded an acceptance (%v, %v)", ok, err)
		}
	}
	if _, err := svc.Rollback(ctx, host, older); err == nil || !strings.Contains(err.Error(), newer.String()) {
		t.Fatalf("the older rollback was not refused under the kept partial: %v", err)
	}
}

// A session member whose kept-outputs partial the operator accepted is not
// named as possibly not restored: the acceptance records its rollback as
// final, as a runtime-residue outcome does, and --start lists it as
// accepted. Before the acceptance the same member is named.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestAnAcceptedMemberIsNotNamedAsNotRestored(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	ctx := context.Background()
	results := map[string]api.CommandResult{check.SysctlReadCommand("net.ipv4.ip_forward"): {Stdout: "1"}}
	h := &keptOutputsHandler{results: results}
	reg := handler.NewRegistry()
	reg.Register(h)
	svc, err := DefaultWithTransportFactory(ctx, filepath.Join(t.TempDir(), "s.db"), &fakeFactory{results: results}, engine.WithRegistry(reg))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	host := api.HostConfig{Hostname: "lib-target"}
	rule := &api.Rule{ID: "accepted", Transactional: true, Implementations: []api.Implementation{{Default: true, Check: api.Check{Method: "sysctl_value", Params: api.Params{"key": "net.ipv4.ip_forward", "expected": "0"}}, Remediation: api.Remediation{Mechanism: h.Name()}}}}
	r, err := svc.Remediate(ctx, host, []*api.Rule{rule})
	if err != nil || r == nil || len(r.Transactions) != 1 || r.Transactions[0].Status != api.StatusCommitted {
		t.Fatalf("remediate did not commit: %+v, %v", r, err)
	}
	id := r.Transactions[0].TransactionID
	sid, err := svc.RecordRemediateSession(ctx, host.Hostname, r)
	if err != nil {
		t.Fatal(err)
	}
	named := func() []MemberNotRestored {
		t.Helper()
		out, err := svc.MembersNotRestored(ctx, sid, nil)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if before := named(); len(before) != 1 || before[0].Ref.TxnID != id || !strings.Contains(strings.Join(before[0].Lines, "; "), "was applied and is not known to be restored") {
		t.Fatalf("before the acceptance the member is not named as not known to be restored, so this case tests nothing: %+v", before)
	}
	rb := []api.RollbackResult{{StepIndex: 0, Mechanism: "audit_rule_set", PartialRestore: true, Detail: "drop-in restored; but kept as they are now: /etc/audit/audit.rules sha256 ab"}}
	if err := svc.store.PersistKeptOutputs(ctx, id, rb, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := svc.store.PersistAcceptedPartial(ctx, id, rb, time.Now()); err != nil {
		t.Fatal(err)
	}
	if after := named(); len(after) != 0 {
		t.Errorf("the accepted member is named as not known to be restored: %+v", after)
	}
}
