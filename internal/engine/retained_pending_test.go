package engine

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// A retained timer marks pending only the steps whose Apply was dispatched.
// An arm whose cleanup cannot be confirmed retains its timer before any
// Apply runs, so no step is pending.
//
// @spec engine-transaction
// @ac AC-47
func TestARetainedTimerBeforeAnyApplyLeavesNoStepPending(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-47")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := &FakeHandler{HandlerName: "owned", IsCapturable: true}
	reg := handler.NewRegistry()
	reg.Register(h)
	e := New(WithStore(s), WithRegistry(reg), WithDeadman(failedArmTimer{nearExpiryTimer: &nearExpiryTimer{}, unsafe: true}))
	txn := &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "arm", Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}, {Index: 1, Mechanism: h.Name()}}}
	pre := []api.PreState{
		{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}},
		{StepIndex: 1, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}},
	}
	if err := e.prepare(ctx, txn, pre, store.HostKeys{}, nil); err != nil {
		t.Fatal(err)
	}
	e.executePrepared(e.withExecution(ctx, txn), NewFakeTransport(), txn, txn.StartedAt, pre, true, nil)
	m, err := s.LoadResolution(ctx, txn.ID)
	if err != nil || m == nil {
		t.Fatalf("resolution: %+v, %v", m, err)
	}
	if h.ApplyCalls != 0 {
		t.Fatalf("Apply ran %d times despite the arm failure", h.ApplyCalls)
	}
	if !m.QuiescenceUnknown {
		t.Fatalf("the retained timer was dropped: %+v", m)
	}
	if len(m.Pending) != 0 {
		t.Fatalf("steps %v are pending although no Apply was dispatched", m.Pending)
	}
}
