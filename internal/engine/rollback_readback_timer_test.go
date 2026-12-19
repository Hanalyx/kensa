package engine

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// modeFixture holds one file mode in memory. Apply changes it, and Rollback
// restores the captured mode, or leaves 0644 while reporting success when
// wrong is set.
type modeFixture struct {
	mu    sync.Mutex
	mode  string
	wrong bool
}

func (*modeFixture) Name() string     { return "mode_fixture" }
func (*modeFixture) Capturable() bool { return true }

func (h *modeFixture) Capture(context.Context, api.Transport, api.Params) (*api.PreState, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return &api.PreState{Data: map[string]interface{}{"mode": h.mode}}, nil
}

func (h *modeFixture) Apply(context.Context, api.Transport, api.Params, *api.PreState) (*api.StepResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.mode = "0640"
	return &api.StepResult{Success: true}, nil
}

func (h *modeFixture) Rollback(_ context.Context, _ api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.mode, _ = pre.Data["mode"].(string)
	if h.wrong {
		h.mode = "0644"
	}
	return &api.RollbackResult{Success: true}, nil
}

// armedReadBack runs one mode_fixture step with an armed deadman that keeps
// a durable leg, and a forced validation failure that drives the inline
// rollback.
func armedReadBack(t *testing.T, wrong bool) (*api.TransactionResult, *store.Resolution, *retainedFailureTimer, *modeFixture) {
	t.Helper()
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	h := &modeFixture{mode: "0600", wrong: wrong}
	reg := handler.NewRegistry()
	reg.Register(h)
	timer := &retainedFailureTimer{}
	e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer), WithForceValidateFail())
	txn := &api.Transaction{
		ID: uuid.New(), HostID: "fixture", RuleID: "mode-fixture", Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}},
	}
	pre := []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"mode": "0600"}}}
	if err := e.prepare(ctx, txn, pre, store.HostKeys{}, nil); err != nil {
		t.Fatal(err)
	}
	r := e.executePrepared(e.withExecution(ctx, txn), NewFakeTransport(), txn, txn.StartedAt, pre, true, nil)
	m, err := s.LoadResolution(ctx, txn.ID)
	if err != nil || m == nil {
		t.Fatalf("resolution marker: %+v %v", m, err)
	}
	return r, m, timer, h
}

// @spec engine-transaction
// @ac AC-69
func TestDivergentRestorationKeepsTheTimer(t *testing.T) {
	t.Run("engine-transaction/AC-69/a diverging restoration keeps the leg armed", func(t *testing.T) {
		r, m, timer, h := armedReadBack(t, true)
		if h.mode != "0644" || timer.arms != 1 {
			t.Fatalf("set-up: mode=%s arms=%d, want 0644 and 1", h.mode, timer.arms)
		}
		if timer.cancels != 0 {
			t.Fatalf("the timer was canceled %d times over a diverging restoration", timer.cancels)
		}
		if r.Status != api.StatusRollbackFailed || r.HostUnchanged {
			t.Fatalf("status=%s unchanged=%v, want rollback_failed and false", r.Status, r.HostUnchanged)
		}
		if m.Resolved || !m.QuiescenceUnknown || len(m.DeadmanLegs) != 1 {
			t.Fatalf("marker: %+v, want the leg kept with quiescence unknown", m)
		}
	})
	t.Run("engine-transaction/AC-69/a restoration that reads back equal cancels the timer", func(t *testing.T) {
		r, m, timer, h := armedReadBack(t, false)
		if h.mode != "0600" || timer.arms != 1 {
			t.Fatalf("set-up: mode=%s arms=%d, want 0600 and 1", h.mode, timer.arms)
		}
		if timer.cancels != 1 || r.Status != api.StatusRolledBack || !r.HostUnchanged {
			t.Fatalf("cancels=%d status=%s unchanged=%v, want 1, rolled_back and true", timer.cancels, r.Status, r.HostUnchanged)
		}
		if !m.Resolved || len(m.DeadmanLegs) != 0 {
			t.Fatalf("marker: %+v, want resolved with no leg", m)
		}
	})
}
