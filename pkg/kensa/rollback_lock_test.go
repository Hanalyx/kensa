package kensa

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/check"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
)

// lockHolder is a handler whose Apply, when hold is set, waits for release,
// so a remediation keeps its host's lock for as long as a test needs.
type lockHolder struct {
	hold    bool
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (*lockHolder) Name() string     { return "library_lock_holder" }
func (*lockHolder) Capturable() bool { return true }
func (*lockHolder) Capture(context.Context, api.Transport, api.Params) (*api.PreState, error) {
	return &api.PreState{Data: map[string]interface{}{}}, nil
}
func (h *lockHolder) Apply(context.Context, api.Transport, api.Params, *api.PreState) (*api.StepResult, error) {
	if h.hold {
		h.once.Do(func() { close(h.entered) })
		<-h.release
	}
	return &api.StepResult{Success: true}, nil
}
func (*lockHolder) Rollback(context.Context, api.Transport, *api.PreState) (*api.RollbackResult, error) {
	return &api.RollbackResult{Success: true}, nil
}

// The library's unchecked Rollback waits for the host's lock while a
// remediation by the same service holds it, and the wait ends with the
// caller's context: it returns the context's error once the context ends,
// and at once for a context that has already ended.
//
// @spec target-identity
// @ac AC-19
func TestLibraryRollbackLockWaitEndsWithTheContext(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-19")
	h := &lockHolder{entered: make(chan struct{}), release: make(chan struct{})}
	reg := handler.NewRegistry()
	reg.Register(h)
	tf := &fakeFactory{results: map[string]api.CommandResult{check.SysctlReadCommand("net.ipv4.ip_forward"): {Stdout: "1"}}}
	svc, err := DefaultWithTransportFactory(context.Background(), filepath.Join(t.TempDir(), "s.db"), tf, engine.WithRegistry(reg))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	host := api.HostConfig{Hostname: "busy-host"}
	rule := &api.Rule{ID: "library-lock", Implementations: []api.Implementation{{Default: true, Check: api.Check{Method: "sysctl_value", Params: api.Params{"key": "net.ipv4.ip_forward", "expected": "0"}}, Remediation: api.Remediation{Mechanism: h.Name()}}}}
	// A finished transaction on the host to roll back.
	r, err := svc.Remediate(context.Background(), host, []*api.Rule{rule})
	if err != nil || r == nil || len(r.Transactions) != 1 {
		t.Fatalf("no transaction to roll back: %+v %v", r, err)
	}
	txnID := r.Transactions[0].TransactionID
	if _, err := svc.store.Get(context.Background(), txnID); err != nil {
		t.Fatalf("the transaction has no record: %v", err)
	}

	// A second remediation holds the host's lock.
	h.hold = true
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(h.release) }) }
	t.Cleanup(release)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = svc.Remediate(context.Background(), host, []*api.Rule{rule})
	}()
	select {
	case <-h.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the holding remediation never applied")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	start := time.Now()
	got := make(chan error, 1)
	go func() { _, err := svc.Rollback(ctx, host, txnID); got <- err }()
	select {
	case err = <-got:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("rollback still waiting 5s after its 50ms context ended")
	}
	cancel()
	if elapsed := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || elapsed < 40*time.Millisecond {
		t.Fatalf("rollback returned %v after %v, want the context's error after waiting for the lock", err, elapsed)
	}

	ended, endNow := context.WithCancel(context.Background())
	endNow()
	start = time.Now()
	if _, err := svc.Rollback(ended, host, txnID); !errors.Is(err, context.Canceled) || time.Since(start) > time.Second {
		t.Fatalf("rollback with an ended context returned %v after %v", err, time.Since(start))
	}

	release()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the holding remediation did not finish")
	}
}
