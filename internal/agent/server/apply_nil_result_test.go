package server

import (
	"context"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
)

// nilResultApply is an Apply handler that returns no result and no error.
type nilResultApply struct{ applyCalled bool }

func (*nilResultApply) Name() string     { return "nil_result_apply_fixture" }
func (*nilResultApply) Capturable() bool { return true }
func (h *nilResultApply) Apply(context.Context, api.Transport, api.Params, *api.PreState) (*api.StepResult, error) {
	h.applyCalled = true
	return nil, nil
}

// The agent answers an Apply whose handler returned no result and no error
// with a handler error and no step result, which the client returns as an
// error, so the step fails as it does without the agent.
//
// @spec engine-transaction
// @ac AC-59
func TestDispatchApply_NoResultAndNoErrorIsAHandlerError(t *testing.T) {
	t.Run("engine-transaction/AC-59", func(t *testing.T) {})
	h := &nilResultApply{}
	handler.Default().Register(h)

	resp := applyWithPreState(t, h.Name())
	if !h.applyCalled {
		t.Fatal("the handler's Apply was not called")
	}
	if e := resp.GetError(); e == nil || e.GetCode() != "handler_error" {
		t.Fatalf("want a handler_error, got %+v", resp)
	}
	if resp.GetApplyResp() != nil {
		t.Errorf("a step result was sent with the error: %+v", resp.GetApplyResp())
	}
}
