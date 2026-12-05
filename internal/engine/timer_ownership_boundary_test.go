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

type retainedFailureTimer struct {
	arms      int
	cancels   int
	firesAt   time.Time
	cancelErr error
}

func (d *retainedFailureTimer) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	d.arms++
	if d.firesAt.IsZero() {
		d.firesAt = time.Now().Add(2 * time.Minute)
	}
	return "retained", d.firesAt.Unix(), nil
}

func (d *retainedFailureTimer) Cancel(context.Context, api.Transport, uuid.UUID) error {
	d.cancels++
	return d.cancelErr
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

// @spec engine-transaction
// @ac AC-49
func TestRetainedUnexpiredTimerBlocksLaterHostMutation(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := &FakeHandler{HandlerName: "retained-failure", IsCapturable: true, ApplyErr: errors.New("ordinary Apply failure")}
	reg := handler.NewRegistry()
	reg.Register(h)
	timer := &retainedFailureTimer{}
	e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer))
	first := &api.Transaction{
		ID: uuid.New(), HostID: "shared-host", RuleID: "retained-first",
		Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}},
	}
	pre := []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"before": true}}}
	if err := e.prepare(ctx, first, pre); err != nil {
		t.Fatal(err)
	}
	failed := e.executePrepared(e.withExecution(ctx, first), NewFakeTransport(), first, first.StartedAt, pre, true)
	if failed.Status != api.StatusRollbackFailed || timer.arms != 1 || timer.cancels != 0 {
		t.Fatalf("fixture did not retain its timer: result=%+v arms=%d cancels=%d", failed, timer.arms, timer.cancels)
	}
	capturesBeforeSecond := h.CaptureCalls

	h.ApplyErr = nil
	second := &api.Transaction{
		ID: uuid.New(), HostID: first.HostID, RuleID: "retained-second",
		Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}},
	}
	refused, err := e.Run(ctx, NewFakeTransport(), second, false)
	if err != nil || refused == nil || refused.Status != api.StatusErrored || !refused.HostUnchanged ||
		refused.Error == nil || !strings.Contains(refused.Error.Error(), first.ID.String()) ||
		h.ApplyCalls != 1 || h.CaptureCalls != capturesBeforeSecond || timer.arms != 1 {
		t.Fatalf("later mutation was not refused before host work: result=%+v error=%v apply=%d capture=%d arms=%d",
			refused, err, h.ApplyCalls, h.CaptureCalls, timer.arms)
	}

	if err := s.AcknowledgeQuiescence(ctx, first.ID, first.HostID); err != nil {
		t.Fatal(err)
	}
	third := &api.Transaction{
		ID: uuid.New(), HostID: first.HostID, RuleID: "retained-third",
		Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}},
	}
	admitted, err := e.Run(ctx, NewFakeTransport(), third, false)
	if err != nil || admitted == nil || admitted.Status != api.StatusCommitted || h.ApplyCalls != 2 {
		t.Fatalf("explicit timer clearance did not release the host gate: result=%+v error=%v apply=%d", admitted, err, h.ApplyCalls)
	}
}

// @spec engine-transaction
// @ac AC-50
func TestTimerCancelFailureRetainsUnresolvedIntent(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-50")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := &FakeHandler{HandlerName: "cancel-255", IsCapturable: true}
	reg := handler.NewRegistry()
	reg.Register(h)
	timer := &retainedFailureTimer{cancelErr: errors.New("SSH completion unknown: exit 255")}
	e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer))
	txn := &api.Transaction{
		ID: uuid.New(), HostID: "fixture", RuleID: "cancel-255",
		Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}},
	}
	pre := []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"before": true}}}
	if err := e.prepare(ctx, txn, pre); err != nil {
		t.Fatal(err)
	}
	result := e.executePrepared(e.withExecution(ctx, txn), NewFakeTransport(), txn, txn.StartedAt, pre, true)
	marker, err := s.LoadResolution(ctx, txn.ID)
	if err != nil || marker == nil || marker.Resolved || !marker.QuiescenceUnknown || len(marker.Pending) != 1 ||
		result.HostUnchanged || result.Error == nil || !strings.Contains(result.Error.Error(), "exit 255") ||
		timer.arms != 1 || timer.cancels != 1 {
		t.Fatalf("failed timer cancellation was resolved: result=%+v marker=%+v error=%v arms=%d cancels=%d",
			result, marker, err, timer.arms, timer.cancels)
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
