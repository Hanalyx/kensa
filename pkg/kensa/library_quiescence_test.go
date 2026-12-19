package kensa

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/check"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
)

type libraryCanceledFile struct {
	path      string
	cancel    context.CancelFunc
	rollbacks int
}

func (*libraryCanceledFile) Name() string     { return "library_canceled_file" }
func (*libraryCanceledFile) Capturable() bool { return true }
func (h *libraryCanceledFile) Capture(context.Context, api.Transport, api.Params) (*api.PreState, error) {
	b, e := os.ReadFile(h.path)
	return &api.PreState{Data: map[string]interface{}{"content": string(b), "path": h.path}}, e
}
func (h *libraryCanceledFile) Apply(ctx context.Context, _ api.Transport, _ api.Params, _ *api.PreState) (*api.StepResult, error) {
	if err := os.WriteFile(h.path, []byte("changed\n"), 0600); err != nil {
		return nil, err
	}
	h.cancel()
	<-ctx.Done()
	return nil, ctx.Err()
}
func (h *libraryCanceledFile) Rollback(context.Context, api.Transport, *api.PreState) (*api.RollbackResult, error) {
	h.rollbacks++
	return &api.RollbackResult{Success: true}, os.WriteFile(h.path, []byte("before\n"), 0600)
}

// @spec recovery-replay
// @ac AC-18
func TestLibraryRemediateUnknownClearsByID(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-18")
	caller, cancel := context.WithCancel(context.Background())
	defer cancel()
	root := t.TempDir()
	path := filepath.Join(root, "target")
	if err := os.WriteFile(path, []byte("before\n"), 0600); err != nil {
		t.Fatal(err)
	}
	h := &libraryCanceledFile{path: path, cancel: cancel}
	reg := handler.NewRegistry()
	reg.Register(h)
	tf := &fakeFactory{results: map[string]api.CommandResult{check.SysctlReadCommand("net.ipv4.ip_forward"): {Stdout: "1"}}}
	svc, err := DefaultWithTransportFactory(context.Background(), filepath.Join(root, "s.db"), tf, engine.WithRegistry(reg))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	rule := &api.Rule{ID: "library-canceled", Transactional: true, Implementations: []api.Implementation{{Default: true, Check: api.Check{Method: "sysctl_value", Params: api.Params{"key": "net.ipv4.ip_forward", "expected": "0"}}, Remediation: api.Remediation{Mechanism: h.Name()}}}}
	started := time.Now()
	r, err := svc.Remediate(caller, api.HostConfig{Hostname: "caller-target"}, []*api.Rule{rule})
	// The caller's context ended during the only rule, which did not
	// commit, so the call returns the context's error with the result.
	if !errors.Is(err, context.Canceled) || r == nil || len(r.Transactions) != 1 {
		t.Fatalf("real library path not reached: %+v %v", r, err)
	}
	tx := r.Transactions[0]
	m, err := svc.store.LoadResolution(context.Background(), tx.TransactionID)
	if err != nil || m == nil || !m.QuiescenceUnknown {
		t.Fatalf("not an unknown transaction: %+v %v", tx, err)
	}
	record, err := svc.store.Get(context.Background(), tx.TransactionID)
	if err != nil || record.HostID != "caller-target" {
		t.Fatalf("host wiring changed: %+v %v", record, err)
	}
	_, err = svc.Rollback(context.Background(), api.HostConfig{Hostname: "caller-target"}, tx.TransactionID)
	if err == nil || strings.Contains(err.Error(), "--host  ") {
		t.Errorf("manual refusal has unusable empty host: %v", err)
	}
	before, _ := os.ReadFile(path)
	report, err := svc.eng.(*engine.Engine).RecoverAcknowledged(context.Background(), nil, "", tx.TransactionID)
	if err != nil {
		t.Fatalf("library transaction cannot be cleared by UUID: %v", err)
	}
	if len(report.Acknowledged) != 1 || len(report.Results) != 0 {
		t.Fatalf("terminal acknowledgment dispatched work: %+v", report)
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(before) || h.rollbacks != 0 {
		t.Fatal("terminal clearance changed fixture")
	}
	m, err = svc.store.LoadResolution(context.Background(), tx.TransactionID)
	if err != nil || m.QuiescenceUnknown || m.Resolved {
		t.Fatalf("wrong cleared state: %+v %v", m, err)
	}
	t.Logf("real Remediate/runner path retained the connected host; UUID-only clear did no restore; elapsed=%s", time.Since(started))
}
