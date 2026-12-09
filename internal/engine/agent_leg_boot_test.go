package engine

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// bootAgentClient is an agent client that applies and captures successfully.
type bootAgentClient struct{ applies int }

func (c *bootAgentClient) Apply(_ context.Context, m string, _ api.Params, _ *api.PreState) (*api.StepResult, error) {
	c.applies++
	return &api.StepResult{Mechanism: m, Success: true}, nil
}

func (c *bootAgentClient) Capture(_ context.Context, m string, _ api.Params) (*api.PreState, error) {
	return &api.PreState{Mechanism: m, Capturable: true, Data: map[string]any{"v": m}, CapturedAt: time.Now().UTC()}, nil
}

func (c *bootAgentClient) Rollback(_ context.Context, pre api.PreState) (*api.RollbackResult, error) {
	return &api.RollbackResult{Mechanism: pre.Mechanism, Success: true, Source: "agent"}, nil
}

func (c *bootAgentClient) ArmDeadman(context.Context, string, int64, []string) (int64, error) {
	return 0, nil
}

func (c *bootAgentClient) CancelDeadman(context.Context, string) (bool, error) { return true, nil }

// agentLegTimer arms one agent leg, as the deadman armer does in agent
// mode, and at the commit's cancel reads the legs the store recorded.
type agentLegTimer struct {
	store    *store.SQLite
	arms     int
	bootRead bool
	tr       *FakeTransport
	recorded []store.DeadmanLeg
	// sentinel is what the store held when the arm was asked for.
	sentinel []store.DeadmanLeg
}

func (d *agentLegTimer) Arm(ctx context.Context, _ api.Transport, id uuid.UUID, _ []api.PreState) (string, int64, error) {
	d.arms++
	d.bootRead = len(d.tr.BootRuns) > 0
	if m, err := d.store.LoadResolution(ctx, id); err == nil && m != nil {
		d.sentinel = append([]store.DeadmanLeg(nil), m.DeadmanLegs...)
	}
	return "agent", time.Now().Add(time.Hour).Unix(), nil
}

func (d *agentLegTimer) Cancel(ctx context.Context, _ api.Transport, id uuid.UUID) error {
	if m, err := d.store.LoadResolution(ctx, id); err == nil && m != nil {
		d.recorded = append([]store.DeadmanLeg(nil), m.DeadmanLegs...)
	}
	return nil
}

// UseAgentClient makes agentLegTimer an agent-aware armer, as the deadman
// armer is.
func (d *agentLegTimer) UseAgentClient(DeadmanAgentClient) {}

// shellOnlyTimer is an armer that was not handed the agent client: it arms
// over the shell even when the engine has one.
type shellOnlyTimer struct{ inner *agentLegTimer }

func (d shellOnlyTimer) Arm(ctx context.Context, tr api.Transport, id uuid.UUID, pre []api.PreState) (string, int64, error) {
	return d.inner.Arm(ctx, tr, id, pre)
}
func (d shellOnlyTimer) Cancel(ctx context.Context, tr api.Transport, id uuid.UUID) error {
	return d.inner.Cancel(ctx, tr, id)
}

func (d *agentLegTimer) DeadmanState(id uuid.UUID) (store.RetainedDeadman, bool) {
	return store.RetainedDeadman{TransactionID: id, Legs: []store.DeadmanLeg{{Scheduler: "agent", JobID: id.String()}}}, true
}

// An agent-mode arm records the target's boot id on its agent leg, read
// before the arm; a boot id that cannot be read refuses the run before
// anything is armed or applied.
//
// @spec target-identity
// @ac AC-32
func TestAgentModeArmRecordsTheBootID(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-32")
	ctx := context.Background()
	run := func(t *testing.T, bootID string, agent bool) (*api.TransactionResult, *agentLegTimer, *bootAgentClient, *store.SQLite, uuid.UUID) {
		t.Helper()
		s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		h := &FakeHandler{HandlerName: "command_exec", IsCapturable: true}
		reg := handler.NewRegistry()
		reg.Register(h)
		tr := NewFakeTransport()
		tr.BootID = bootID
		timer := &agentLegTimer{store: s, tr: tr}
		client := &bootAgentClient{}
		opts := []Option{WithStore(s), WithRegistry(reg), WithDeadman(timer)}
		if agent {
			opts = append(opts, WithAgentClient(client))
		}
		txn := &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "agent-arm", Transactional: true,
			Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
		result, err := New(opts...).Run(ctx, tr, txn, false)
		if err != nil {
			t.Fatal(err)
		}
		return result, timer, client, s, txn.ID
	}
	t.Run("the agent leg carries the boot id read before the arm", func(t *testing.T) {
		result, timer, client, _, _ := run(t, FakeBootID, true)
		if result.Status != api.StatusCommitted || timer.arms != 1 || !timer.bootRead || client.applies != 1 {
			t.Fatalf("agent-mode run did not arm after reading the boot id: status=%s arms=%d bootRead=%v applies=%d err=%v", result.Status, timer.arms, timer.bootRead, client.applies, result.Error)
		}
		if len(timer.recorded) != 1 || timer.recorded[0].Scheduler != "agent" || timer.recorded[0].BootID != FakeBootID {
			t.Fatalf("the agent leg was recorded without the boot id: %+v", timer.recorded)
		}
	})
	t.Run("an armer not handed the agent client keeps the shell sentinel", func(t *testing.T) {
		s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		h := &FakeHandler{HandlerName: "command_exec", IsCapturable: true}
		reg := handler.NewRegistry()
		reg.Register(h)
		tr := NewFakeTransport()
		timer := &agentLegTimer{store: s, tr: tr}
		txn := &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "shell-arm", Transactional: true,
			Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
		if _, err := New(WithStore(s), WithRegistry(reg), WithDeadman(shellOnlyTimer{timer}), WithAgentClient(&bootAgentClient{})).Run(ctx, tr, txn, false); err != nil {
			t.Fatal(err)
		}
		if timer.arms != 1 || len(timer.sentinel) != 1 || timer.sentinel[0].Scheduler != "arming" || store.IsAgentHeld(timer.sentinel[0]) {
			t.Fatalf("an arm over the shell recorded an agent sentinel: arms=%d %+v", timer.arms, timer.sentinel)
		}
	})
	t.Run("the arm's sentinel is held like an agent leg, with the boot id", func(t *testing.T) {
		_, timer, _, _, id := run(t, FakeBootID, true)
		want := store.DeadmanLeg{Scheduler: store.AgentArmingScheduler, JobID: id.String(), BootID: FakeBootID}
		if len(timer.sentinel) != 1 || timer.sentinel[0] != want || !store.IsAgentHeld(timer.sentinel[0]) {
			t.Fatalf("an agent arm's sentinel was not recorded as an agent-held leg with the boot id before the arm: %+v", timer.sentinel)
		}
	})
	t.Run("an unreadable boot id refuses before the arm", func(t *testing.T) {
		result, timer, client, s, id := run(t, "", true)
		if result.Status != api.StatusErrored || !result.HostUnchanged || result.Error == nil || !strings.Contains(result.Error.Error(), "boot_id") {
			t.Fatalf("an unreadable boot id was not refused cleanly: status=%s unchanged=%v err=%v", result.Status, result.HostUnchanged, result.Error)
		}
		if timer.arms != 0 || client.applies != 0 {
			t.Fatalf("the run armed or applied after the boot id read failed: arms=%d applies=%d", timer.arms, client.applies)
		}
		if m, _ := s.LoadResolution(ctx, id); m != nil && len(m.DeadmanLegs) != 0 {
			t.Fatalf("a refused run left legs recorded: %+v", m.DeadmanLegs)
		}
	})
	t.Run("direct SSH reads no boot id", func(t *testing.T) {
		result, timer, _, _, _ := run(t, "", false)
		if result.Status != api.StatusCommitted || timer.bootRead || len(timer.tr.BootRuns) != 0 {
			t.Fatalf("a direct-SSH arm read the boot id or failed for it: status=%s reads=%d err=%v", result.Status, len(timer.tr.BootRuns), result.Error)
		}
		if len(timer.sentinel) != 1 || timer.sentinel[0].Scheduler != "arming" || store.IsAgentHeld(timer.sentinel[0]) {
			t.Fatalf("a direct-SSH arm's sentinel is not the shell arming leg: %+v", timer.sentinel)
		}
	})
}
