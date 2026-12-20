package kensa

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/check"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
)

// callerKeyed is a handler whose apply commits and whose rollbacks are
// counted, so a test sees whether a refused rollback reached the host. Its
// apply makes the rule's check pass. When hold is set its Rollback closes
// entered and waits for release.
type callerKeyed struct {
	results   map[string]api.CommandResult
	mu        sync.Mutex
	rollbacks int
	hold      bool
	entered   chan struct{}
	release   chan struct{}
	// holdApply, when set, makes Apply close applyEntered and wait for
	// applyRelease.
	holdApply    bool
	applyEntered chan struct{}
	applyRelease chan struct{}
}

func (*callerKeyed) Name() string     { return "library_caller_keyed" }
func (*callerKeyed) Capturable() bool { return true }
func (*callerKeyed) Capture(context.Context, api.Transport, api.Params) (*api.PreState, error) {
	return &api.PreState{Data: map[string]interface{}{}}, nil
}
func (h *callerKeyed) Apply(context.Context, api.Transport, api.Params, *api.PreState) (*api.StepResult, error) {
	h.results[forwardCheck] = api.CommandResult{Stdout: "0"}
	if h.holdApply {
		close(h.applyEntered)
		<-h.applyRelease
	}
	return &api.StepResult{Success: true}, nil
}
func (h *callerKeyed) Rollback(context.Context, api.Transport, *api.PreState) (*api.RollbackResult, error) {
	h.mu.Lock()
	h.rollbacks++
	hold := h.hold
	h.mu.Unlock()
	if hold {
		close(h.entered)
		<-h.release
	}
	return &api.RollbackResult{Success: true}, nil
}

var forwardCheck = check.SysctlReadCommand("net.ipv4.ip_forward")

// callerFixture is a library service with a committing handler and one that
// leaves its transaction unfinished, over a transport that reports no host
// name, so the hold keys come only from the records and the caller.
type callerFixture struct {
	t        *testing.T
	svc      *Service
	keyed    *callerKeyed
	canceled *libraryCanceledFile
	results  map[string]api.CommandResult
}

func newCallerFixture(t *testing.T) *callerFixture {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "target")
	if err := os.WriteFile(path, []byte("before\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tf := &fakeFactory{results: map[string]api.CommandResult{forwardCheck: {Stdout: "1"}}}
	f := &callerFixture{t: t, keyed: &callerKeyed{results: tf.results}, canceled: &libraryCanceledFile{path: path}, results: tf.results}
	reg := handler.NewRegistry()
	reg.Register(f.keyed)
	reg.Register(f.canceled)
	svc, err := DefaultWithTransportFactory(context.Background(), filepath.Join(root, "s.db"), tf, engine.WithRegistry(reg))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	f.svc = svc
	return f
}

func callerRule(mechanism string) *api.Rule {
	return &api.Rule{ID: "library-" + mechanism, Transactional: true, Implementations: []api.Implementation{{Default: true,
		Check: api.Check{Method: "sysctl_value", Params: api.Params{"key": "net.ipv4.ip_forward", "expected": "0"}}, Remediation: api.Remediation{Mechanism: mechanism}}}}
}

// committed remediates host to a committed transaction and returns its id.
func (f *callerFixture) committed(host api.HostConfig) uuid.UUID {
	f.t.Helper()
	f.results[forwardCheck] = api.CommandResult{Stdout: "1"}
	r, err := f.svc.Remediate(context.Background(), host, []*api.Rule{callerRule(f.keyed.Name())})
	if err != nil || r == nil || len(r.Transactions) != 1 || r.Transactions[0].Status != api.StatusCommitted {
		f.t.Fatalf("remediate %s did not commit: %+v, %v", host.Hostname, r, err)
	}
	return r.Transactions[0].TransactionID
}

// unfinished remediates host, canceling it mid-apply, and returns the
// transaction it leaves unfinished.
func (f *callerFixture) unfinished(host api.HostConfig) uuid.UUID {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.canceled.cancel = cancel
	f.results[forwardCheck] = api.CommandResult{Stdout: "1"}
	r, err := f.svc.Remediate(ctx, host, []*api.Rule{callerRule(f.canceled.Name())})
	// The context ended during the only rule, which did not commit, so the
	// call returns the context's error with the result.
	if !errors.Is(err, context.Canceled) || r == nil || len(r.Transactions) != 1 {
		f.t.Fatalf("remediate %s: %+v, %v", host.Hostname, r, err)
	}
	id := r.Transactions[0].TransactionID
	if _, err := f.svc.store.LoadJournalEntry(context.Background(), id); err != nil {
		f.t.Fatalf("the canceled run left no journal entry: %v", err)
	}
	return id
}

// A library rollback's hold checks also match the HostUUID and host name in
// the caller's HostConfig, not only those recorded on the transaction it
// rolls back: an unfinished transaction recorded with the caller's HostUUID,
// or under the caller's host name, refuses it before any host work, naming
// that holder, whatever the target recorded. A caller whose HostUUID and
// name match nothing unfinished rolls back as before.
//
// @spec pkg-held-host-integration
// @ac AC-27
func TestALibraryRollbackIsHeldByTheCallersHostUUIDAndName(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-27")
	for _, c := range []struct {
		name           string
		target, holder api.HostConfig
		caller         api.HostConfig
	}{
		{"the caller's HostUUID, the target recorded none", api.HostConfig{Hostname: "10.0.0.2"}, api.HostConfig{Hostname: "10.0.0.1", HostUUID: "U1"}, api.HostConfig{Hostname: "10.0.0.2", HostUUID: "U1"}},
		{"the caller's HostUUID, the target recorded another", api.HostConfig{Hostname: "10.0.0.2", HostUUID: "U2"}, api.HostConfig{Hostname: "10.0.0.1", HostUUID: "U1"}, api.HostConfig{Hostname: "10.0.0.2", HostUUID: "U1"}},
		{"the caller's host name, the target recorded another", api.HostConfig{Hostname: "10.0.0.3"}, api.HostConfig{Hostname: "10.0.0.1"}, api.HostConfig{Hostname: "10.0.0.1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newCallerFixture(t)
			target := f.committed(c.target)
			holder := f.unfinished(c.holder)
			for _, entry := range []string{"Rollback", "RollbackCheckedTarget"} {
				var err error
				if entry == "Rollback" {
					_, err = f.svc.Rollback(context.Background(), c.caller, target)
				} else {
					// The fake transport has no identity to read, so the
					// checked rollback must refuse on identity first. Its
					// hold refusal by the caller's keys is locked in the
					// engine by TestACheckedRollbackIsHeldByTheCallersKeys.
					_, err = f.svc.RollbackCheckedTarget(context.Background(), c.caller, target, api.RollbackTargetOptions{})
					var idErr *api.TargetIdentityError
					if !errors.As(err, &idErr) {
						t.Fatalf("RollbackCheckedTarget over a transport with no identity: %v, want a target identity refusal", err)
					}
					continue
				}
				var held *api.HostHeldError
				if !errors.As(err, &held) || held.Kind != api.HoldUnfinished || len(held.Holders) != 1 ||
					held.Holders[0] != (api.HostHolder{TransactionID: holder, Host: c.holder.Hostname, HostUUID: c.holder.HostUUID}) {
					t.Fatalf("%s was not refused by the holder %s: %v", entry, holder, err)
				}
			}
			if f.keyed.rollbacks != 0 {
				t.Fatalf("a refused rollback reached the host %d times", f.keyed.rollbacks)
			}
			if record, err := f.svc.store.Get(context.Background(), target); err != nil || record.Status != api.StatusCommitted {
				t.Fatalf("a refused rollback changed the target's record: %+v, %v", record, err)
			}
		})
	}
	t.Run("a caller that matches nothing unfinished", func(t *testing.T) {
		f := newCallerFixture(t)
		target := f.committed(api.HostConfig{Hostname: "10.0.0.2"})
		f.unfinished(api.HostConfig{Hostname: "10.0.0.1", HostUUID: "U1"})
		res, err := f.svc.Rollback(context.Background(), api.HostConfig{Hostname: "10.0.0.2", HostUUID: "U9"}, target)
		if err != nil || res == nil || !res.Success || f.keyed.rollbacks != 1 {
			t.Fatalf("the rollback was refused or did not run: %+v, %v (rollbacks %d)", res, err, f.keyed.rollbacks)
		}
	})
}

// A manual rollback and a run that share a HostUUID under two host names do
// not interleave. A library rollback whose caller names the HostUUID of a
// running remediation on another name waits for it, even when the
// transaction it rolls back recorded no HostUUID, and the wait ends with
// the caller's context; once the remediation finishes it runs. While a
// rollback is restoring, a non-blocking run under another name with the
// same HostUUID is busy.
//
// @spec engine-transaction
// @ac AC-60
func TestALibraryRollbackAndARunWithOneHostUUIDDoNotInterleave(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-60")
	t.Run("the rollback waits for the run", func(t *testing.T) {
		f := newCallerFixture(t)
		txnID := f.committed(api.HostConfig{Hostname: "10.0.0.2"})
		f.keyed.holdApply, f.keyed.applyEntered, f.keyed.applyRelease = true, make(chan struct{}), make(chan struct{})
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(f.keyed.applyRelease) }) }
		t.Cleanup(release)
		runner := api.HostConfig{Hostname: "10.0.0.1", HostUUID: "U"}
		done := make(chan struct{})
		var newer *api.RemediationResult
		go func() {
			defer close(done)
			f.results[forwardCheck] = api.CommandResult{Stdout: "1"}
			newer, _ = f.svc.Remediate(context.Background(), runner, []*api.Rule{callerRule(f.keyed.Name())})
		}()
		select {
		case <-f.keyed.applyEntered:
		case <-time.After(10 * time.Second):
			t.Fatal("the holding remediation never applied")
		}
		svc := f.svc

		caller := api.HostConfig{Hostname: "10.0.0.2", HostUUID: "U"}
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		if res, err := svc.Rollback(ctx, caller, txnID); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) < 80*time.Millisecond {
			t.Fatalf("rollback returned %+v, %v after %v, want the context's error after waiting for the lock", res, err, time.Since(start))
		}

		release()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the holding remediation did not finish")
		}
		// The finished remediation is newer on the caller's HostUUID: the
		// rollback is refused, naming it, until it is rolled back first.
		f.keyed.holdApply = false
		if newer == nil || len(newer.Transactions) != 1 || newer.Transactions[0].Status != api.StatusCommitted {
			t.Fatalf("the holding remediation: %+v", newer)
		}
		if _, err := svc.Rollback(context.Background(), caller, txnID); err == nil || !strings.Contains(err.Error(), newer.Transactions[0].TransactionID.String()) {
			t.Fatalf("the rollback was not refused by the newer remediation on its HostUUID: %v", err)
		}
		for _, c := range []struct {
			host api.HostConfig
			id   uuid.UUID
		}{{runner, newer.Transactions[0].TransactionID}, {caller, txnID}} {
			if res, err := svc.Rollback(context.Background(), c.host, c.id); err != nil || res == nil || !res.Success {
				t.Fatalf("rollback of %s did not run once the remediation finished: %+v, %v", c.id, res, err)
			}
		}
	})
	t.Run("a run waits for the rollback", func(t *testing.T) {
		f := newCallerFixture(t)
		target := f.committed(api.HostConfig{Hostname: "10.0.0.2", HostUUID: "U"})
		f.keyed.hold, f.keyed.entered, f.keyed.release = true, make(chan struct{}), make(chan struct{})
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(f.keyed.release) }) }
		t.Cleanup(release)
		rolled := make(chan error, 1)
		go func() {
			_, err := f.svc.Rollback(context.Background(), api.HostConfig{Hostname: "10.0.0.2", HostUUID: "U"}, target)
			rolled <- err
		}()
		select {
		case <-f.keyed.entered:
		case <-time.After(10 * time.Second):
			t.Fatal("the rollback never reached the host")
		}
		txn := &api.Transaction{ID: uuid.New(), RuleID: "library-run", Transactional: true, Steps: []api.Step{{Index: 0, Mechanism: f.keyed.Name()}}}
		if _, err := f.svc.Transact(context.Background(), api.HostConfig{Hostname: "10.0.0.1", HostUUID: "U"}, txn, api.WithNonBlocking()); !errors.Is(err, api.ErrHostBusy) {
			t.Fatalf("a run under another name with the rollback's HostUUID got %v, want ErrHostBusy", err)
		}
		release()
		if err := <-rolled; err != nil {
			t.Fatalf("the rollback: %v", err)
		}
	})
}
