package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/selinuxbooleanset"
	"github.com/Hanalyx/kensa/internal/store"
)

// TestSELinuxBooleanRollbackReadbackRejectsLingeringLocalRecord exercises the
// real handler through the engine's prepared transaction path. The handler's
// own readback observes an exact restore, then the transport simulates a
// same-target local record appearing before the engine recaptures post-state.
// Equal runtime alone must not let that divergent persistent state pass.
// @spec handler-selinux-boolean-set
// @ac AC-10
func TestSELinuxBooleanRollbackReadbackRejectsLingeringLocalRecord(t *testing.T) {
	t.Log("// @spec handler-selinux-boolean-set\n// @ac AC-10")
	for _, tc := range []struct {
		name                string
		lingerOnRecapture   bool
		wantStatus          api.TransactionStatus
		wantHostUnchanged   bool
		wantMarkerResolved  bool
		wantTimerCancelCall int
	}{
		{"lingering local record stays pending", true, api.StatusRollbackFailed, false, false, 0},
		{"exact two-axis restoration resolves", false, api.StatusRolledBack, true, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })

			tp := newSELinuxReadbackTransport(tc.lingerOnRecapture)
			h := selinuxbooleanset.New()
			reg := handler.NewRegistry()
			reg.Register(h)
			timer := &retainedFailureTimer{}
			e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer), WithForceValidateFail())
			txn := &api.Transaction{
				ID:            uuid.New(),
				HostID:        "selinux-fixture",
				RuleID:        "selinux-boolean-fixture",
				Transactional: true,
				StartedAt:     time.Now().UTC(),
				Steps: []api.Step{{
					Index:     0,
					Mechanism: h.Name(),
					Params: api.Params{
						"boolean": "httpd_can_network_connect",
						"value":   "on",
					},
				}},
			}
			pre := []api.PreState{{
				StepIndex:  0,
				Mechanism:  h.Name(),
				Capturable: true,
				Data: map[string]interface{}{
					"boolean":                "httpd_can_network_connect",
					"prior_value":            "off",
					"prior_local_customized": false,
					"prior_local_value":      "",
					"applied_value":          "on",
					"seobject_python":        "/usr/bin/python3",
				},
			}}
			if err := e.prepare(ctx, txn, pre, store.HostKeys{}, nil); err != nil {
				t.Fatal(err)
			}

			result := e.executePrepared(e.withExecution(ctx, txn), tp, txn, txn.StartedAt, pre, true, nil)
			marker, err := s.LoadResolution(ctx, txn.ID)
			if err != nil || marker == nil {
				t.Fatalf("resolution marker: %+v %v", marker, err)
			}
			if result.Status != tc.wantStatus || result.HostUnchanged != tc.wantHostUnchanged {
				t.Fatalf("status=%s HostUnchanged=%t, want %s/%t; rollbacks=%+v post=%+v",
					result.Status, result.HostUnchanged, tc.wantStatus, tc.wantHostUnchanged,
					result.RollbackResults, result.Envelope.PostStateBundle)
			}
			if marker.Resolved != tc.wantMarkerResolved {
				t.Fatalf("marker.Resolved=%t, want %t: %+v", marker.Resolved, tc.wantMarkerResolved, marker)
			}
			if timer.cancels != tc.wantTimerCancelCall {
				t.Fatalf("timer cancels=%d, want %d", timer.cancels, tc.wantTimerCancelCall)
			}
			if tc.lingerOnRecapture {
				if len(result.RollbackResults) != 1 || result.RollbackResults[0].Success ||
					!strings.Contains(result.RollbackResults[0].Detail, "DIVERGES from pre-state") {
					t.Fatalf("lingering target record was not rejected by engine readback: %+v", result.RollbackResults)
				}
				if len(result.Envelope.PostStateBundle) != 1 ||
					result.Envelope.PostStateBundle[0].Data["prior_local_customized"] != true {
					t.Fatalf("post-state did not retain the lingering local record: %+v", result.Envelope.PostStateBundle)
				}
			}
		})
	}
}

func newSELinuxReadbackTransport(lingerOnRecapture bool) *FakeTransport {
	tp := NewFakeTransport()
	localPresent := false
	localValue := ""
	runtimeValue := "off"
	localReads := 0
	tp.Respond = func(cmd string) (*api.CommandResult, bool) {
		switch {
		case cmd == "setsebool -P 'httpd_can_network_connect' on":
			localPresent, localValue, runtimeValue = true, "on", "on"
			return &api.CommandResult{}, true
		case cmd == "setsebool 'httpd_can_network_connect' off":
			runtimeValue = "off"
			return &api.CommandResult{}, true
		case cmd == "getsebool 'httpd_can_network_connect'":
			return &api.CommandResult{Stdout: fmt.Sprintf("httpd_can_network_connect --> %s\n", runtimeValue)}, true
		case cmd == "LC_ALL=C semanage boolean -l -C -n":
			localReads++
			if lingerOnRecapture && localReads >= 4 {
				localPresent, localValue = true, "on"
			}
			if !localPresent {
				return &api.CommandResult{}, true
			}
			return &api.CommandResult{Stdout: fmt.Sprintf("httpd_can_network_connect (%s, %s) fixture\n", runtimeValue, localValue)}, true
		case strings.Contains(cmd, "r.delete(sys.argv[1])"):
			localPresent, localValue = false, ""
			// Some binding versions reload/reset active policy on commit and
			// others do not. The handler cannot assume either behavior and always
			// follows target deletion with a non-persistent runtime restore.
			runtimeValue = "off"
			return &api.CommandResult{}, true
		case cmd == "LC_ALL=C '/usr/bin/python3' -I -c 'import seobject'":
			return &api.CommandResult{}, true
		default:
			return nil, false
		}
	}
	return tp
}
