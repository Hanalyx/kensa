package engine_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
)

type cancelAfterArm struct {
	cancel      context.CancelFunc
	cancelCalls int
}

func (d *cancelAfterArm) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	d.cancel()
	return "fixture-deadman", time.Now().Add(120 * time.Second).Unix(), nil
}
func (d *cancelAfterArm) Cancel(ctx context.Context, _ api.Transport, _ uuid.UUID) error {
	d.cancelCalls++
	return ctx.Err()
}

// @spec engine-transaction
// @ac AC-27
func TestCancellationAfterArmBeforeFirstApply(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-27")
	f := newCancellationFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	timer := &cancelAfterArm{cancel: cancel}
	reg := handler.NewRegistry()
	reg.Register(filecontent.New())
	e := engine.New(engine.WithRegistry(reg), engine.WithStore(f.store), engine.WithDeadman(timer))
	rule := multiStepRule([]api.RemediationStep{{Mechanism: "file_content", Params: f.txn.Steps[0].Params}})
	plan, err := e.PlanTransaction(context.Background(), f.transport, rule)
	if err != nil {
		t.Fatal(err)
	}
	plan.ControlChannelSensitive = true
	plan.HostID = f.txn.HostID
	result, err := e.ExecutePlan(ctx, f.transport, plan)
	if err != nil || result == nil || result.Status != api.StatusErrored || !result.HostUnchanged || len(result.Steps) != 0 || !errors.Is(result.Error, context.Canceled) || timer.cancelCalls != 1 {
		t.Fatalf("pre-Apply cancellation misreported: result=%+v error=%v cancelCalls=%d", result, err, timer.cancelCalls)
	}
	for i := range f.files {
		f.expectFile(t, i, true)
	}
}
