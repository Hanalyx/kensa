package server

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/client"
	"github.com/Hanalyx/kensa/internal/handler"
)

// refusingWireHandler refuses before any change.
type refusingWireHandler struct{ name, reason string }

func (h refusingWireHandler) Name() string     { return h.name }
func (h refusingWireHandler) Capturable() bool { return false }
func (h refusingWireHandler) Apply(context.Context, api.Transport, api.Params, *api.PreState) (*api.StepResult, error) {
	return nil, fmt.Errorf("%s: %w", h.reason, api.ErrRefused)
}

// A handler's refusal crosses the wire as the refused code with the bare
// reason, and the controller's error for it is a refusal whose text gives
// the engine the same step Detail as in shell mode.
//
// @spec engine-transaction
// @ac AC-64
func TestDispatchApply_RefusalCrossesAsRefused(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-64")
	const reason = "wire_refuser: refusing: /etc/wire.conf carries extended attributes (user.x)"
	h := refusingWireHandler{name: "wire_refuser", reason: reason}
	handler.Default().Register(h)

	resp := applyWithPreState(t, h.name)
	e := resp.GetError()
	if resp.GetApplyResp().GetStepResult() != nil || e.GetCode() != client.CodeRefused || e.GetDetail() != reason {
		t.Fatalf("response %+v; want code %q with the bare reason", resp, client.CodeRefused)
	}
	agentErr := &client.AgentError{Code: e.GetCode(), Detail: e.GetDetail(), Retryable: e.GetRetryable()}
	shellErr := fmt.Errorf("%s: %w", reason, api.ErrRefused)
	if !errors.Is(agentErr, api.ErrRefused) || !errors.Is(agentErr, client.ErrAgent) || agentErr.Error() != shellErr.Error() {
		t.Errorf("agent error %q (refusal=%v), want %q", agentErr.Error(), errors.Is(agentErr, api.ErrRefused), shellErr.Error())
	}
}
