package engine_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
)

// Runs under two host names with one HostUUID share the per-host lock: while
// one is inside Apply, a non-blocking run under the other name is busy.
// Runs that share neither a name nor a HostUUID, or that have no HostUUID,
// still proceed in parallel.
//
// @spec engine-transaction
// @ac AC-60
func TestRunsWithOneHostUUIDShareTheHostLock(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-60")
	entered := make(chan struct{})
	exit := make(chan struct{})
	reg := handler.NewRegistry()
	reg.Register(&blockingHandler{name: "blocker", entered: entered, exit: exit})
	reg.Register(&engine.FakeHandler{HandlerName: "quick", IsCapturable: true})
	e := engine.New(engine.WithRegistry(reg))
	txn := func(host, hostUUID, mechanism string) *api.Transaction {
		return &api.Transaction{ID: uuid.New(), RuleID: "r", HostID: host, HostUUID: hostUUID, Transactional: true,
			Steps: []api.Step{{Index: 0, Mechanism: mechanism}}}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = e.Run(context.Background(), engine.NewFakeTransport(), txn("10.0.0.1", "U", "blocker"), false)
	}()
	<-entered
	defer func() { close(exit); <-done }()

	if _, err := e.Run(context.Background(), engine.NewFakeTransport(), txn("10.0.0.2", "U", "quick"), true); !errors.Is(err, api.ErrHostBusy) {
		t.Fatalf("a run under another name with the same HostUUID got %v, want ErrHostBusy", err)
	}
	for _, other := range []struct{ host, hostUUID string }{{"10.0.0.2", "V"}, {"10.0.0.3", ""}} {
		r, err := e.Run(context.Background(), engine.NewFakeTransport(), txn(other.host, other.hostUUID, "quick"), true)
		if err != nil || r == nil || r.Status != api.StatusCommitted {
			t.Fatalf("a run on %s with HostUUID %q did not proceed in parallel: %+v, %v", other.host, other.hostUUID, r, err)
		}
	}
}
