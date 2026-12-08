package engine

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
)

type panelSlowUndo struct {
	t     *testing.T
	calls int
}

func (*panelSlowUndo) Name() string     { return "panel_slow" }
func (*panelSlowUndo) Capturable() bool { return true }
func (*panelSlowUndo) Apply(context.Context, api.Transport, api.Params, *api.PreState) (*api.StepResult, error) {
	return &api.StepResult{Success: true}, nil
}
func (h *panelSlowUndo) Rollback(ctx context.Context, _ api.Transport, _ *api.PreState) (*api.RollbackResult, error) {
	h.calls++
	if deadline, ok := ctx.Deadline(); ok {
		h.t.Errorf("background compensation got new deadline: %v", deadline)
	}
	select {
	case <-time.After(15 * time.Millisecond):
		return &api.RollbackResult{Success: true}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// @spec engine-transaction
// @ac AC-43
func TestUncanceledRollbackKeepsBaseTiming(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-43")
	h := &panelSlowUndo{t: t}
	reg := handler.NewRegistry()
	reg.Register(h)
	e := New(WithRegistry(reg))
	ctx := e.withExecution(context.Background(), &api.Transaction{ID: uuid.New()})
	executionOf(ctx).limits[rollbackBudget] = 20 * time.Millisecond
	results := e.rollback(ctx, NewFakeTransport(), []api.StepResult{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Success: true}, {StepIndex: 1, Mechanism: h.Name(), Capturable: true, Success: true}}, []api.PreState{{StepIndex: 0, Capturable: true}, {StepIndex: 1, Capturable: true}}, "inline")
	if h.calls != 2 || len(results) != 2 || !results[0].Success || !results[1].Success {
		t.Fatalf("base-completable reverse loop cut off: %+v", results)
	}
}

type panelBoundedUndo struct{ calls int }

func (*panelBoundedUndo) Name() string     { return "panel_bounded" }
func (*panelBoundedUndo) Capturable() bool { return true }
func (*panelBoundedUndo) Apply(context.Context, api.Transport, api.Params, *api.PreState) (*api.StepResult, error) {
	return &api.StepResult{Success: true}, nil
}
func (h *panelBoundedUndo) Rollback(ctx context.Context, _ api.Transport, _ *api.PreState) (*api.RollbackResult, error) {
	h.calls++
	select {
	case <-time.After(20 * time.Millisecond):
		return &api.RollbackResult{Success: true}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// @spec engine-transaction
// @ac AC-43
func TestCancelledRollbackHasIndependentStepBudgets(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-43")
	h := &panelBoundedUndo{}
	reg := handler.NewRegistry()
	reg.Register(h)
	e := New(WithRegistry(reg))
	caller, cancel := context.WithCancel(context.Background())
	cancel()
	ctx := e.withExecution(caller, &api.Transaction{ID: uuid.New()})
	executionOf(ctx).limits[rollbackBudget] = 35 * time.Millisecond
	results := e.rollback(ctx, NewFakeTransport(), []api.StepResult{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Success: true}, {StepIndex: 1, Mechanism: h.Name(), Capturable: true, Success: true}}, []api.PreState{{StepIndex: 0, Capturable: true}, {StepIndex: 1, Capturable: true}}, "inline")
	if h.calls != 2 || len(results) != 2 || !results[0].Success || !results[1].Success {
		t.Fatalf("canceled step budgets were shared: %+v", results)
	}
}

type panelImmediateTimer struct{}

func (panelImmediateTimer) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	return "short-window", time.Now().Add(3 * time.Second).Unix(), nil
}
func (panelImmediateTimer) Cancel(context.Context, api.Transport, uuid.UUID) error { return nil }

// @spec engine-transaction
// @ac AC-44
func TestSuccessfulTimerCancelClearsFireWindow(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-44")
	reg := handler.NewRegistry()
	reg.Register(&FakeHandler{HandlerName: "fake", IsCapturable: false})
	e := New(WithRegistry(reg), WithDeadman(panelImmediateTimer{}))
	txn := &api.Transaction{ID: uuid.New(), HostID: "h", Transactional: false, StartedAt: time.Now().UTC(), Steps: []api.Step{{Index: 0, Mechanism: "fake"}}}
	ctx := e.withExecution(context.Background(), txn)
	r := e.executePrepared(ctx, NewFakeTransport(), txn, txn.StartedAt, []api.PreState{{StepIndex: 0, Mechanism: "fake", Capturable: false}}, true, nil)
	x := executionOf(ctx)
	if !x.firesAt.IsZero() || r.Status != api.StatusCommitted || r.Error != nil {
		t.Fatalf("canceled timer still constrains recording: fire=%v result=%+v", x.firesAt, r)
	}
}
