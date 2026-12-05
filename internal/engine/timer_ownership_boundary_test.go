package engine

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

type nearExpiryTimer struct {
	cancelCalls int
	arm         func()
}

func (d *nearExpiryTimer) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	if d.arm != nil {
		d.arm()
	}
	return "armed", time.Now().Add(time.Second).Unix(), nil
}
func (d *nearExpiryTimer) Cancel(context.Context, api.Transport, uuid.UUID) error {
	d.cancelCalls++
	return nil
}

type cancelOnApply struct {
	*FakeHandler
	cancel context.CancelFunc
}

func (h *cancelOnApply) Apply(context.Context, api.Transport, api.Params, *api.PreState) (*api.StepResult, error) {
	h.cancel()
	return &api.StepResult{Success: true}, nil
}

// @spec engine-transaction
// @ac AC-46
func TestNearExpiryKeepsRestorerAndMarker(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-46")
	s, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	caller, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := &cancelOnApply{FakeHandler: &FakeHandler{HandlerName: "cancel-owned", IsCapturable: true}, cancel: cancel}
	reg := handler.NewRegistry()
	reg.Register(h)
	timer := &nearExpiryTimer{}
	e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer))
	txn := &api.Transaction{ID: uuid.New(), HostID: "fixture", RuleID: "near-expiry", Transactional: true, StartedAt: time.Now().UTC(), Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
	pre := []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}}}
	if err := e.prepare(caller, txn, pre); err != nil {
		t.Fatal(err)
	}
	r := e.executePrepared(e.withExecution(caller, txn), NewFakeTransport(), txn, txn.StartedAt, pre, true)
	m, err := s.LoadResolution(context.Background(), txn.ID)
	if timer.cancelCalls != 0 {
		t.Errorf("last restorer canceled %d times: %+v", timer.cancelCalls, r)
	}
	if err != nil || m == nil || !m.QuiescenceUnknown || m.Resolved {
		t.Errorf("unknown marker lost at expired fire clamp: %+v %v", m, err)
	}
	if r.HostUnchanged || r.Status != api.StatusRollbackFailed || r.Error == nil {
		t.Fatalf("unrestored host misreported: %+v", r)
	}
}

type unsafeArmFailure struct{}

func (unsafeArmFailure) Error() string            { return "arm cleanup unconfirmed" }
func (unsafeArmFailure) UnconfirmedDeadman() bool { return true }

type failedArmTimer struct {
	*nearExpiryTimer
	unsafe bool
}

func (d failedArmTimer) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	if d.unsafe {
		return "", 0, unsafeArmFailure{}
	}
	return "", 0, errors.New("scheduler unavailable before scheduling")
}

// @spec engine-transaction
// @ac AC-47
func TestUnconfirmedArmIsNotClean(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-47")
	for _, unsafe := range []bool{false, true} {
		t.Run(map[bool]string{false: "confirmed-no-arm", true: "unconfirmed-cleanup"}[unsafe], func(t *testing.T) {
			s, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "s.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			h := &FakeHandler{HandlerName: "owned", IsCapturable: true}
			reg := handler.NewRegistry()
			reg.Register(h)
			timer := failedArmTimer{nearExpiryTimer: &nearExpiryTimer{}, unsafe: unsafe}
			e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer))
			txn := &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "arm", Transactional: true, StartedAt: time.Now().UTC(), Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
			pre := []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}}}
			if err := e.prepare(context.Background(), txn, pre); err != nil {
				t.Fatal(err)
			}
			r := e.executePrepared(e.withExecution(context.Background(), txn), NewFakeTransport(), txn, txn.StartedAt, pre, true)
			m, err := s.LoadResolution(context.Background(), txn.ID)
			if err != nil || m == nil {
				t.Fatal(err)
			}
			if unsafe && (m.Resolved || !m.QuiescenceUnknown || r.HostUnchanged) {
				t.Fatalf("orphan timer called clean: %+v marker=%+v", r, m)
			}
			if !unsafe && (!m.Resolved || m.QuiescenceUnknown || !r.HostUnchanged) {
				t.Fatalf("confirmed-no-arm control changed: %+v marker=%+v", r, m)
			}
			if h.ApplyCalls != 0 {
				t.Fatal("Apply ran despite arm failure")
			}
		})
	}
}

// @spec engine-transaction
// @ac AC-46
func TestDetectionMarkerHasIndependentBudget(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-46")
	st, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	caller, cancel := context.WithCancel(context.Background())
	defer cancel()
	reg := handler.NewRegistry()
	h := &FakeHandler{HandlerName: "owned", IsCapturable: true}
	reg.Register(h)
	e := New(WithStore(st), WithRegistry(reg))
	txn := &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "record-before-finalize"}
	pre := []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}}}
	if err := e.prepare(caller, txn, pre); err != nil {
		t.Fatal(err)
	}
	ctx := e.withExecution(caller, txn)
	x := executionOf(ctx)
	x.firesAt = time.Now().Add(time.Second)
	x.steps[0] = &attemptedStep{result: api.StepResult{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Success: true}}
	cancel()
	x.detect(0, errors.New("completion lost"))
	m, err := st.LoadResolution(context.Background(), txn.ID)
	if err != nil || m == nil || !m.QuiescenceUnknown || len(m.Pending) != 1 {
		t.Fatalf("immediate safety write lost to clamp: %+v %v", m, err)
	}
}

// @spec engine-transaction
// @ac AC-44
func TestUncanceledCommitDoesNotWarnAboutClamps(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-44")
	reg := handler.NewRegistry()
	reg.Register(&FakeHandler{HandlerName: "fake", IsCapturable: false})
	e := New(WithRegistry(reg), WithDeadman(panelImmediateTimer{}))
	txn := &api.Transaction{ID: uuid.New(), RuleID: "quiet-commit", StartedAt: time.Now(), Steps: []api.Step{{Index: 0, Mechanism: "fake"}}}
	ctx := e.withExecution(context.Background(), txn)
	r := e.executePrepared(ctx, NewFakeTransport(), txn, txn.StartedAt, []api.PreState{{StepIndex: 0, Mechanism: "fake"}}, true)
	if executionOf(ctx).shortfall || r.Status != api.StatusCommitted || r.Error != nil {
		t.Fatalf("uncanceled commit warned about an unused clamp: %+v", r)
	}
}

// @spec engine-transaction
// @ac AC-38
func TestCanceledBudgetWarningNamesPhase(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-38")
	var out bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&out, nil)))
	defer slog.SetDefault(old)
	caller, cancel := context.WithCancel(context.Background())
	cancel()
	ctx := New().withExecution(caller, &api.Transaction{ID: uuid.New()})
	x := executionOf(ctx)
	x.firesAt = time.Now().Add(time.Second)
	x.rollbackLeft = 1
	x.budget(rollbackBudget)
	if !strings.Contains(out.String(), "\"phase\":\"restoration\"") {
		t.Fatalf("numeric or missing phase: %s", out.String())
	}
}

type ownedArmProbe struct {
	cancel  context.CancelFunc
	active  bool
	cancels int
}

func (d *ownedArmProbe) Arm(ctx context.Context, _ api.Transport, _ uuid.UUID, _ []api.PreState) (string, int64, error) {
	d.cancel()
	d.active = ctx.Err() == nil
	if !d.active {
		return "", 0, ctx.Err()
	}
	return "armed", time.Now().Add(120 * time.Second).Unix(), nil
}
func (d *ownedArmProbe) Cancel(context.Context, api.Transport, uuid.UUID) error {
	d.cancels++
	return nil
}

// @spec engine-transaction
// @ac AC-47
func TestEngineArmingOwnsContext(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-47")
	caller, cancel := context.WithCancel(context.Background())
	defer cancel()
	timer := &ownedArmProbe{cancel: cancel}
	reg := handler.NewRegistry()
	h := &FakeHandler{HandlerName: "owned-arm", IsCapturable: true}
	reg.Register(h)
	e := New(WithRegistry(reg), WithDeadman(timer))
	txn := &api.Transaction{ID: uuid.New(), RuleID: "arm", StartedAt: time.Now(), Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
	ctx := e.withExecution(caller, txn)
	r := e.executePrepared(ctx, NewFakeTransport(), txn, txn.StartedAt, []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}}}, true)
	if !timer.active || timer.cancels != 1 || h.ApplyCalls != 0 || !r.HostUnchanged {
		t.Fatalf("arm ownership or cleanup lost: arm_active=%v cancels=%d apply=%d result=%+v", timer.active, timer.cancels, h.ApplyCalls, r)
	}
}
