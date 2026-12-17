package deadman_test

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/engine/deadman"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// restoringHandler is a capturable service_enabled stand-in whose rollback is
// one shell command, so the real deadman schedules a script that runs it.
type restoringHandler struct{ engine.FakeHandler }

const restoreCmd = "printf restored > /tmp/kensa-recheck-lost-leg"

func (h *restoringHandler) Rollback(ctx context.Context, tr api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	if _, err := tr.Run(ctx, restoreCmd); err != nil {
		return nil, err
	}
	return h.FakeHandler.Rollback(ctx, tr, pre)
}

// lostRecheck answers like its host, except that the post-apply re-check gets
// no answer.
type lostRecheck struct{ *substringFakeTransport }

func (t lostRecheck) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if strings.Contains(cmd, "kensa-recheck-cmd") {
		t.Runs = append(t.Runs, cmd)
		return nil, fmt.Errorf("run %q: %w", cmd, completion.ErrConnectionLost)
	}
	return t.substringFakeTransport.Run(ctx, cmd)
}

// A post-apply re-check that gets no answer keeps the real deadman's durable
// leg whichever scheduler the host offers: an at(1) leg on a host with at
// only, and a systemd-run leg on a host with systemd-run only. The leg is
// never canceled, the inline rollback runs, nothing is committed, and the
// outcome is rollback_failed with completion unknown and the leg recorded.
//
// @spec no-answer
// @ac AC-10
func TestALostRecheckKeepsTheDurableLegOfEitherScheduler(t *testing.T) {
	t.Log("// @spec no-answer\n// @ac AC-10")
	for _, c := range []struct {
		scheduler string
		host      func() *substringFakeTransport
		cancel    string
	}{
		{"at", atHostTP, "atrm"},
		{"systemd-run", sdrHostTP, "systemctl stop"},
	} {
		t.Run(c.scheduler, func(t *testing.T) {
			ctx := context.Background()
			s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			h := &restoringHandler{engine.FakeHandler{HandlerName: "service_enabled", IsCapturable: true, RollbackResult: &api.RollbackResult{Success: true}}}
			h.CapturePreState = &api.PreState{Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"before": true}}
			reg := handler.NewRegistry()
			reg.Register(h)
			e := engine.New(engine.WithStore(s), engine.WithRegistry(reg), engine.WithDeadman(deadman.New(0, reg)))
			host := c.host()
			tr := lostRecheck{host}
			txn := &api.Transaction{
				ID: uuid.New(), HostID: "fixture", RuleID: "recheck-lost-leg", Transactional: true, StartedAt: time.Now().UTC(),
				Steps: []api.Step{{Index: 0, Mechanism: h.Name()}},
				Check: api.Check{Method: "command", Params: api.Params{"cmd": "kensa-recheck-cmd"}},
			}
			r, err := e.Run(ctx, tr, txn, false)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("status=%s error=%v", r.Status, r.Error)
			if r.Status != api.StatusRollbackFailed || r.CommittedAt != nil {
				t.Fatalf("status=%s committed=%v, want rollback_failed and no commit", r.Status, r.CommittedAt)
			}
			m, err := s.LoadResolution(ctx, txn.ID)
			if err != nil {
				t.Fatal(err)
			}
			if m == nil || !m.QuiescenceUnknown || m.Resolved || len(m.DeadmanLegs) != 1 || m.DeadmanLegs[0].Scheduler != c.scheduler {
				t.Fatalf("resolution %+v, want completion unknown and one %s leg kept", m, c.scheduler)
			}
			var armed, canceled, restored bool
			for _, cmd := range host.Runs {
				switch {
				case strings.Contains(cmd, "| at now +"), strings.Contains(cmd, "systemd-run --unit="):
					armed = true
				case strings.Contains(cmd, c.cancel):
					canceled = true
				case cmd == restoreCmd:
					restored = true
				}
			}
			if !armed || canceled || !restored {
				t.Errorf("leg armed=%v canceled=%v, inline rollback ran=%v; want true, false, true:\n%s", armed, canceled, restored, strings.Join(host.Runs, "\n"))
			}
			if c.scheduler == "at" && (!host.atQueued || host.atRemoved) {
				t.Errorf("at job queued=%v removed=%v, want it still queued", host.atQueued, host.atRemoved)
			}
		})
	}
}
