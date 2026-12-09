package server

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/wirev1"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/restoration"
)

// partialRestorer reports a partial restore and marks the restoration
// record as its marks say.
type partialRestorer struct {
	name  string
	marks []func(context.Context)
}

func (h *partialRestorer) Name() string     { return h.name }
func (h *partialRestorer) Capturable() bool { return true }
func (h *partialRestorer) Capture(context.Context, api.Transport, api.Params) (*api.PreState, error) {
	return &api.PreState{Mechanism: h.name, Capturable: true, CapturedAt: time.Now().UTC()}, nil
}
func (h *partialRestorer) Apply(context.Context, api.Transport, api.Params, *api.PreState) (*api.StepResult, error) {
	return &api.StepResult{Success: true}, nil
}
func (h *partialRestorer) Rollback(ctx context.Context, _ api.Transport, _ *api.PreState) (*api.RollbackResult, error) {
	for _, m := range h.marks {
		m(ctx)
	}
	return &api.RollbackResult{PartialRestore: true, Detail: "partial", ExecutedAt: time.Now().UTC()}, nil
}

// The agent sends running_state_only exactly when the handler's record
// says only running state is left: set after RunningStateOnly, and not
// after no mark or after DiskNotRestored.
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestTheAgentSendsRunningStateOnlyAsItsHandlerSaid(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	for _, tc := range []struct {
		name  string
		marks []func(context.Context)
		want  bool
	}{
		{"running_state_only_no_mark", nil, false},
		{"running_state_only_running", []func(context.Context){restoration.RunningStateOnly}, true},
		{"running_state_only_kept", []func(context.Context){restoration.RunningStateOnly, restoration.DiskNotRestored}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler.Default().Register(&partialRestorer{name: tc.name, marks: tc.marks})
			pre, err := wirev1.APIPreStateToWire(api.PreState{Mechanism: tc.name, Capturable: true, CapturedAt: time.Now().UTC()})
			if err != nil {
				t.Fatal(err)
			}
			resp := Handle(&wirev1.Request{SchemaVersion: 1, Payload: &wirev1.Request_Rollback{Rollback: &wirev1.RollbackRequest{PreState: pre}}})
			rr := resp.GetRollbackResp().GetRollbackResult()
			if rr == nil || !rr.GetPartialRestore() {
				t.Fatalf("no partial rollback result: %+v", resp)
			}
			if got := rr.GetRunningStateOnly(); got != tc.want {
				t.Fatalf("running_state_only = %v, want %v", got, tc.want)
			}
		})
	}
}
