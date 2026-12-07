package engine

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// ExecutePlan refuses a missing host when either the plan's control-channel
// flag, which decides the arm, or the static mechanism set says arm. Both
// are refused before any arm or Apply.
//
// @spec engine-transaction
// @ac AC-49
func TestExecutePlanRefusesAMissingHostWhenEitherFlagSaysArm(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49")
	for _, c := range []struct {
		name      string
		mechanism string
		arms      bool
	}{
		{"a plan that arms although its mechanism is not in the static set", "owned", true},
		{"a plan that does not arm although its mechanism is in the static set", "command_exec", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			h := &FakeHandler{HandlerName: c.mechanism, IsCapturable: true}
			reg := handler.NewRegistry()
			reg.Register(h)
			timer := &retainedFailureTimer{}
			e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer))
			rule := &api.Rule{ID: "plan-arm", Transactional: true, Implementations: []api.Implementation{{
				Default: true, Remediation: api.Remediation{Steps: []api.RemediationStep{{Mechanism: h.Name()}}},
			}}}
			plan, err := e.PlanTransaction(ctx, NewFakeTransport(), rule)
			if err != nil || plan.HostID != "" {
				t.Fatalf("anonymous plan fixture: plan=%+v error=%v", plan, err)
			}
			plan.ControlChannelSensitive = c.arms
			result, runErr := e.ExecutePlan(ctx, NewFakeTransport(), plan)
			if runErr != nil || result == nil {
				t.Fatalf("ExecutePlan: result=%+v error=%v", result, runErr)
			}
			refused := result.Error != nil && strings.Contains(result.Error.Error(), "host identity")
			if !refused || result.Status != api.StatusErrored || !result.HostUnchanged || timer.arms != 0 || h.ApplyCalls != 0 {
				t.Fatalf("a host-less plan was not refused before Arm and Apply: result=%+v arms=%d applies=%d", result, timer.arms, h.ApplyCalls)
			}
		})
	}
}
