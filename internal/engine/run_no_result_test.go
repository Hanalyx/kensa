package engine_test

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// countingTransport counts every call that could reach the host.
type countingTransport struct {
	*engine.FakeTransport
	calls int
}

func (c *countingTransport) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	c.calls++
	return c.FakeTransport.Run(ctx, cmd)
}

func (c *countingTransport) Put(ctx context.Context, local, remote string, mode fs.FileMode) error {
	c.calls++
	return c.FakeTransport.Put(ctx, local, remote, mode)
}

func (c *countingTransport) Get(ctx context.Context, remote, local string) error {
	c.calls++
	return c.FakeTransport.Get(ctx, remote, local)
}

// Run returns an error with no result only before it sends anything to the
// host: for a nil transaction, and for a recover lock it cannot take, whether
// the lock cannot be opened or a recover holds it. remediate relies on this
// to treat such a rule's record as leaving the host unchanged.
//
// @spec cli-remediate-exit-code
// @ac AC-03
func TestRunWithoutAResultSendsNothingToTheHost(t *testing.T) {
	h := &engine.FakeHandler{HandlerName: "owned", IsCapturable: true}
	reg := handler.NewRegistry()
	reg.Register(h)
	txn := func() *api.Transaction {
		return &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "r", Transactional: true,
			Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
	}
	held := filepath.Join(t.TempDir(), "recover.lock")
	lock, err := store.AcquireRecoverLock(held, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Release() }()
	cases := []struct {
		name string
		eng  *engine.Engine
		txn  *api.Transaction
		is   error
	}{
		{"nil-transaction", engine.New(engine.WithRegistry(reg)), nil, nil},
		{"recover-lock-cannot-be-opened", engine.New(engine.WithRegistry(reg), engine.WithRecoverLock(filepath.Join(t.TempDir(), "missing", "recover.lock"))), txn(), nil},
		{"recover-lock-held", engine.New(engine.WithRegistry(reg), engine.WithRecoverLock(held)), txn(), api.ErrRecoverActive},
	}
	for _, tc := range cases {
		t.Run("cli-remediate-exit-code/AC-03/"+tc.name, func(t *testing.T) {
			tr := &countingTransport{FakeTransport: engine.NewFakeTransport()}
			res, err := tc.eng.Run(context.Background(), tr, tc.txn, false)
			if res != nil || err == nil {
				t.Fatalf("want an error and no result, got %+v, %v", res, err)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Errorf("error %v, want %v", err, tc.is)
			}
			if tr.calls != 0 || len(tr.ProbeRuns) != 0 || len(tr.BootRuns) != 0 {
				t.Errorf("the engine reached the host: %d calls, probes %v, boot reads %v", tr.calls, tr.ProbeRuns, tr.BootRuns)
			}
		})
	}
}
