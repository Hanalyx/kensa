package engine

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

type concurrentArmTimer struct {
	mu      sync.Mutex
	arrived int
	callers map[uuid.UUID]bool
	release chan struct{}
}

type inspectArmTimer struct {
	store *store.SQLite
	txnID uuid.UUID
	saw   bool
}

type inertStateTimer struct{}

func (inertStateTimer) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	return "", 0, nil
}
func (inertStateTimer) Cancel(context.Context, api.Transport, uuid.UUID) error { return nil }
func (inertStateTimer) DeadmanState(id uuid.UUID) (store.RetainedDeadman, bool) {
	return store.RetainedDeadman{TransactionID: id}, true
}
func (d *inspectArmTimer) Arm(ctx context.Context, _ api.Transport, _ uuid.UUID, _ []api.PreState) (string, int64, error) {
	marker, err := d.store.LoadResolution(ctx, d.txnID)
	if err != nil {
		return "", 0, err
	}
	d.saw = marker != nil && len(marker.DeadmanLegs) == 1 && marker.DeadmanLegs[0].Scheduler == "arming"
	return "armed", time.Now().Add(time.Hour).Unix(), nil
}

func (*inspectArmTimer) Cancel(context.Context, api.Transport, uuid.UUID) error { return nil }

// arrive counts one run at the barrier, or one run that ended without
// arming. A run can see the other's durable arming record and be refused
// before it reaches Arm; it must still release the run waiting there.
func (d *concurrentArmTimer) arrive() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.arrived++
	if d.arrived == 2 {
		close(d.release)
	}
}

func (d *concurrentArmTimer) armed(id uuid.UUID) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.callers[id]
}

func newConcurrentArmTimer() *concurrentArmTimer {
	return &concurrentArmTimer{callers: map[uuid.UUID]bool{}, release: make(chan struct{})}
}

func (d *concurrentArmTimer) Arm(_ context.Context, _ api.Transport, id uuid.UUID, _ []api.PreState) (string, int64, error) {
	d.mu.Lock()
	d.callers[id] = true
	d.mu.Unlock()
	d.arrive()
	<-d.release
	return "cross-process", time.Now().Add(time.Hour).Unix(), nil
}

func (*concurrentArmTimer) Cancel(context.Context, api.Transport, uuid.UUID) error {
	return errors.New("retain for admission test")
}

type concurrentApplyHandler struct {
	count atomic.Int32
}

type identifiedFakeTransport struct {
	*FakeTransport
	host string
}

func (t identifiedFakeTransport) HostID() string { return t.host }

func (*concurrentApplyHandler) Name() string     { return "command_exec" }
func (*concurrentApplyHandler) Capturable() bool { return true }
func (*concurrentApplyHandler) Capture(context.Context, api.Transport, api.Params) (*api.PreState, error) {
	return &api.PreState{Capturable: true, Data: map[string]interface{}{"before": true}}, nil
}
func (h *concurrentApplyHandler) Apply(context.Context, api.Transport, api.Params, *api.PreState) (*api.StepResult, error) {
	h.count.Add(1)
	return &api.StepResult{Success: true}, nil
}
func (*concurrentApplyHandler) Rollback(context.Context, api.Transport, *api.PreState) (*api.RollbackResult, error) {
	return &api.RollbackResult{Success: true}, nil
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
	if err := e.prepare(caller, txn, pre, store.HostKeys{}, nil); err != nil {
		t.Fatal(err)
	}
	r := e.executePrepared(e.withExecution(caller, txn), NewFakeTransport(), txn, txn.StartedAt, pre, true, nil)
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
	h := &FakeHandler{HandlerName: "retained-failure", IsCapturable: true, ApplyErr: errors.New("ordinary Apply failure"),
		CapturePreState: &api.PreState{Data: map[string]interface{}{"before": true}}}
	reg := handler.NewRegistry()
	reg.Register(h)
	timer := &retainedFailureTimer{}
	e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer))
	first := &api.Transaction{
		ID: uuid.New(), HostID: "shared-host", RuleID: "retained-first",
		Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: h.Name(), Params: api.Params{"name": "x"}}},
	}
	pre := []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"before": true}}}
	if err := e.prepare(ctx, first, pre, store.HostKeys{}, nil); err != nil {
		t.Fatal(err)
	}
	failed := e.executePrepared(e.withExecution(ctx, first), NewFakeTransport(), first, first.StartedAt, pre, true, nil)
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
	// Clearing the timer does not finish the first transaction: its own
	// rollback left a step to restore, so the host stays gated and the
	// refusal names the manual rollback that finishes it.
	still, err := e.Run(ctx, NewFakeTransport(), &api.Transaction{
		ID: uuid.New(), HostID: first.HostID, RuleID: "retained-still",
		Transactional: true, Steps: []api.Step{{Index: 0, Mechanism: h.Name()}},
	}, false)
	route := "kensa rollback --host " + first.HostID + " --txn " + first.ID.String()
	if err != nil || still.Status != api.StatusErrored || !still.HostUnchanged || still.Error == nil ||
		!strings.Contains(still.Error.Error(), route) || h.ApplyCalls != 1 {
		t.Fatalf("a run beside the unfinished rollback was not refused with its route: %+v %v", still, err)
	}
	record, err := s.Get(ctx, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rr, err := e.RollbackTransaction(ctx, NewFakeTransport(), record); err != nil || rr == nil || !rr.Success {
		t.Fatalf("the printed rollback did not finish the first transaction: %+v %v", rr, err)
	}
	third := &api.Transaction{
		ID: uuid.New(), HostID: first.HostID, RuleID: "retained-third",
		Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}},
	}
	admitted, err := e.Run(ctx, NewFakeTransport(), third, false)
	if err != nil || admitted == nil || admitted.Status != api.StatusCommitted || h.ApplyCalls != 2 {
		t.Fatalf("finishing the first transaction did not release the host gate: result=%+v error=%v apply=%d", admitted, err, h.ApplyCalls)
	}
}

// @spec engine-transaction
// @ac AC-49
func TestRetainedTimerGateDoesNotExpireByClock(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := &FakeHandler{HandlerName: "late-retained-failure", IsCapturable: true, ApplyErr: errors.New("ordinary Apply failure")}
	reg := handler.NewRegistry()
	reg.Register(h)
	// A scheduler can run after its computed fire time (at(1) minute
	// granularity, reboot-overdue delivery). A clock must never clear the gate.
	timer := &retainedFailureTimer{firesAt: time.Now().Add(-time.Minute)}
	e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer))
	first := &api.Transaction{
		ID: uuid.New(), HostID: "clock-independent-host", RuleID: "retained-first",
		Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}},
	}
	pre := []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"before": true}}}
	if err := e.prepare(ctx, first, pre, store.HostKeys{}, nil); err != nil {
		t.Fatal(err)
	}
	failed := e.executePrepared(e.withExecution(ctx, first), NewFakeTransport(), first, first.StartedAt, pre, true, nil)
	if failed.Status != api.StatusRollbackFailed {
		t.Fatalf("fixture did not retain the timer: %+v", failed)
	}

	h.ApplyErr = nil
	second := &api.Transaction{
		ID: uuid.New(), HostID: first.HostID, RuleID: "retained-second",
		Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}},
	}
	refused, err := e.Run(ctx, NewFakeTransport(), second, false)
	if err != nil || refused == nil || refused.Status != api.StatusErrored || !refused.HostUnchanged ||
		refused.Error == nil || h.ApplyCalls != 1 {
		t.Fatalf("clock cleared a retained timer gate: result=%+v error=%v apply=%d", refused, err, h.ApplyCalls)
	}
}

// @spec engine-transaction
// @ac AC-47
func TestUnconfirmedArmBlocksSameHost(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-47")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := &FakeHandler{HandlerName: "unconfirmed-arm-gate", IsCapturable: true}
	reg := handler.NewRegistry()
	reg.Register(h)
	firstEngine := New(WithStore(s), WithRegistry(reg), WithDeadman(failedArmTimer{nearExpiryTimer: &nearExpiryTimer{}, unsafe: true}))
	first := &api.Transaction{ID: uuid.New(), HostID: "unconfirmed-host", RuleID: "arm", Transactional: true, StartedAt: time.Now().UTC(), Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
	pre := []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}}}
	if err := firstEngine.prepare(ctx, first, pre, store.HostKeys{}, nil); err != nil {
		t.Fatal(err)
	}
	unsafe := firstEngine.executePrepared(firstEngine.withExecution(ctx, first), NewFakeTransport(), first, first.StartedAt, pre, true, nil)
	if unsafe.Error == nil || unsafe.HostUnchanged {
		t.Fatalf("fixture did not record an unconfirmed arm: %+v", unsafe)
	}

	// A new process has no in-memory armer state. The durable record must be
	// enough to refuse before capture or Apply.
	secondEngine := New(WithStore(s), WithRegistry(reg))
	second := &api.Transaction{ID: uuid.New(), HostID: first.HostID, RuleID: "later", Transactional: true, Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
	refused, err := secondEngine.Run(ctx, NewFakeTransport(), second, false)
	if err != nil || refused == nil || refused.Status != api.StatusErrored || !refused.HostUnchanged || h.CaptureCalls != 0 || h.ApplyCalls != 0 {
		t.Fatalf("unconfirmed arm did not gate the host: result=%+v error=%v capture=%d apply=%d", refused, err, h.CaptureCalls, h.ApplyCalls)
	}
}

// @spec engine-transaction
// @ac AC-49
func TestControlChannelTransactionRequiresHostBeforeArm(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := &FakeHandler{HandlerName: "command_exec", IsCapturable: true}
	reg := handler.NewRegistry()
	reg.Register(h)
	timer := &retainedFailureTimer{}
	e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer))
	txn := &api.Transaction{
		ID: uuid.New(), RuleID: "missing-host", Transactional: true,
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}},
	}
	result, runErr := e.Run(ctx, NewFakeTransport(), txn, false)
	if runErr != nil || result == nil || result.Status != api.StatusErrored || !result.HostUnchanged ||
		result.Error == nil || !strings.Contains(result.Error.Error(), "host identity") {
		t.Fatalf("missing host was not refused cleanly: result=%+v error=%v", result, runErr)
	}
	if timer.arms != 0 || h.CaptureCalls != 0 || h.ApplyCalls != 0 {
		t.Fatalf("missing host reached host work: arms=%d capture=%d apply=%d", timer.arms, h.CaptureCalls, h.ApplyCalls)
	}

	rule := &api.Rule{ID: "missing-plan-host", Transactional: true, Implementations: []api.Implementation{{
		Default: true, Remediation: api.Remediation{Steps: []api.RemediationStep{{Mechanism: h.Name()}}},
	}}}
	plan, err := e.PlanTransaction(ctx, NewFakeTransport(), rule)
	if err != nil || plan.HostID != "" {
		t.Fatalf("anonymous plan fixture: plan=%+v error=%v", plan, err)
	}
	h.CaptureCalls = 0
	result, runErr = e.ExecutePlan(ctx, NewFakeTransport(), plan)
	if runErr != nil || result == nil || result.Status != api.StatusErrored || !result.HostUnchanged ||
		result.Error == nil || !strings.Contains(result.Error.Error(), "host identity") {
		t.Fatalf("anonymous ExecutePlan was not refused cleanly: result=%+v error=%v", result, runErr)
	}
	if timer.arms != 0 || h.CaptureCalls != 0 || h.ApplyCalls != 0 {
		t.Fatalf("anonymous ExecutePlan reached host work: arms=%d capture=%d apply=%d", timer.arms, h.CaptureCalls, h.ApplyCalls)
	}
}

// @spec engine-transaction
// @ac AC-49
func TestEmptyHostAdmissionRefusesAnyRetainedDeadman(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	blocker := uuid.New()
	if err := s.PrepareTransaction(ctx, api.JournalEntry{
		TxnID: blocker, HostID: "known-host", RuleID: "blocker", Phase: "prepared", Cursor: -1, CreatedAt: time.Now().UTC(),
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordDeadman(ctx, blocker, []store.DeadmanLeg{{Scheduler: "opaque", JobID: "known-host-leg"}}, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	h := &FakeHandler{HandlerName: "plain-empty-host", IsCapturable: true}
	reg := handler.NewRegistry()
	reg.Register(h)
	e := New(WithStore(s), WithRegistry(reg))
	txn := &api.Transaction{
		ID: uuid.New(), RuleID: "empty-host", Transactional: true,
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}},
	}
	result, runErr := e.Run(ctx, NewFakeTransport(), txn, false)
	if runErr != nil || result == nil || result.Status != api.StatusErrored || !result.HostUnchanged ||
		result.Error == nil || !strings.Contains(result.Error.Error(), blocker.String()) {
		t.Fatalf("empty host did not fail closed across retained hosts: result=%+v error=%v", result, runErr)
	}
	if h.CaptureCalls != 0 || h.ApplyCalls != 0 {
		t.Fatalf("empty-host refusal followed host work: capture=%d apply=%d", h.CaptureCalls, h.ApplyCalls)
	}
}

// @spec deadman-timer
// @ac AC-21
// @spec engine-transaction
// @ac AC-49
func TestRetainedDeadmanRefusalListsEveryLegIdentity(t *testing.T) {
	t.Log("// @spec deadman-timer\n// @ac AC-21\n// @spec engine-transaction\n// @ac AC-49")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id := uuid.New()
	host := "identity-host"
	marker := "/var/lib/kensa/deadman/recorded.marker"
	if err := s.PrepareTransaction(ctx, api.JournalEntry{
		TxnID: id, HostID: host, RuleID: "identity", Phase: "prepared", Cursor: -1, CreatedAt: time.Now().UTC(),
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordDeadman(ctx, id, []store.DeadmanLeg{
		{Scheduler: "systemd-run", JobID: "kensa-rollback-recorded"},
		{Scheduler: "at", JobID: "73", Marker: marker},
	}, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	h := &FakeHandler{HandlerName: "identity-refusal", IsCapturable: true}
	reg := handler.NewRegistry()
	reg.Register(h)
	result, runErr := New(WithStore(s), WithRegistry(reg)).Run(ctx, NewFakeTransport(), &api.Transaction{
		ID: uuid.New(), HostID: host, RuleID: "later", Transactional: true,
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}},
	}, false)
	if runErr != nil || result == nil || result.Error == nil {
		t.Fatalf("retained record was not refused: result=%+v error=%v", result, runErr)
	}
	message := result.Error.Error()
	for _, want := range []string{
		host, "kensa-rollback-recorded.timer", "kensa-rollback-recorded.service",
		"at job 73", marker, "/var/lib/kensa/deadman/kensa-rollback-" + id.String() + ".sh",
		"remote work has stopped", "completed its rollback", "gone without running",
	} {
		if !strings.Contains(message, want) {
			t.Errorf("refusal omits %q: %s", want, message)
		}
	}
}

// @spec engine-transaction
// @ac AC-49
func TestConcurrentArmsCannotBothReachApply(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := &concurrentApplyHandler{}
	reg := handler.NewRegistry()
	reg.Register(h)
	timer := newConcurrentArmTimer()
	engines := []*Engine{
		New(WithStore(s), WithRegistry(reg), WithDeadman(timer)),
		New(WithStore(s), WithRegistry(reg), WithDeadman(timer)),
	}
	results := make(chan *api.TransactionResult, 2)
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			txn := &api.Transaction{ID: uuid.New(), HostID: "shared-process-host", RuleID: "concurrent", Transactional: true, Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
			r, runErr := engines[i].Run(ctx, NewFakeTransport(), txn, false)
			if !timer.armed(txn.ID) {
				timer.arrive()
			}
			if runErr != nil {
				t.Errorf("run %d: %v", i, runErr)
				return
			}
			results <- r
		}(i)
	}
	wg.Wait()
	close(results)
	if got := h.count.Load(); got > 1 {
		t.Fatalf("check-then-write race admitted %d Apply calls", got)
	}
	var refused int
	for r := range results {
		// The admission gate refuses one at PREPARE; the post-arm check
		// remains as a defense.
		if r != nil && r.Error != nil && (strings.Contains(r.Error.Error(), "retained deadman") || strings.Contains(r.Error.Error(), "unfinished transaction")) {
			refused++
		}
	}
	if refused == 0 {
		t.Fatal("neither concurrent transaction was refused by the other's durable record")
	}
}

type recordBeforeApplyHandler struct {
	*FakeHandler
	store *store.SQLite
	txnID uuid.UUID
	saw   bool
	seen  *store.Resolution
}

func (h *recordBeforeApplyHandler) Apply(ctx context.Context, tr api.Transport, p api.Params, pre *api.PreState) (*api.StepResult, error) {
	marker, err := h.store.LoadResolution(ctx, h.txnID)
	if err != nil {
		return nil, err
	}
	h.saw = marker != nil && len(marker.DeadmanLegs) > 0
	h.seen = marker
	return h.FakeHandler.Apply(ctx, tr, p, pre)
}

// @spec engine-transaction
// @ac AC-49
func TestDeadmanRecordIsDurableBeforeFirstApply(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	txn := &api.Transaction{ID: uuid.New(), HostID: "durable-before-apply", RuleID: "durable", Transactional: true}
	h := &recordBeforeApplyHandler{FakeHandler: &FakeHandler{HandlerName: "command_exec", IsCapturable: true}, store: s, txnID: txn.ID}
	txn.Steps = []api.Step{{Index: 0, Mechanism: h.Name()}}
	reg := handler.NewRegistry()
	reg.Register(h)
	timer := &retainedFailureTimer{}
	e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer))
	r, err := e.Run(ctx, NewFakeTransport(), txn, false)
	if err != nil || r == nil {
		t.Fatalf("run: %+v %v", r, err)
	}
	if !h.saw {
		t.Fatalf("first Apply ran before the deadman record was durable: %+v", h.seen)
	}
}

// @spec engine-transaction
// @ac AC-49
func TestDeadmanArmingSentinelIsDurableBeforeRemoteArm(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	txn := &api.Transaction{ID: uuid.New(), HostID: "before-arm", RuleID: "before-arm", Transactional: true}
	h := &FakeHandler{HandlerName: "command_exec", IsCapturable: true}
	txn.Steps = []api.Step{{Index: 0, Mechanism: h.Name()}}
	reg := handler.NewRegistry()
	reg.Register(h)
	timer := &inspectArmTimer{store: s, txnID: txn.ID}
	e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer))
	result, err := e.Run(ctx, NewFakeTransport(), txn, false)
	if err != nil || result == nil || result.Status != api.StatusCommitted {
		t.Fatalf("run: %+v %v", result, err)
	}
	if !timer.saw {
		t.Fatal("remote Arm ran before a durable arming sentinel existed")
	}
}

// @spec engine-transaction
// @ac AC-49
func TestInertArmLeavesNoAdmissionGate(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := &FakeHandler{HandlerName: "command_exec", IsCapturable: true, ApplyErr: errors.New("fixture failure")}
	reg := handler.NewRegistry()
	reg.Register(h)
	e := New(WithStore(s), WithRegistry(reg), WithDeadman(inertStateTimer{}))
	txn := &api.Transaction{ID: uuid.New(), HostID: "inert-host", RuleID: "inert", Transactional: true, Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
	result, err := e.Run(ctx, NewFakeTransport(), txn, false)
	if err != nil || result == nil || result.Error == nil {
		t.Fatalf("run: %+v %v", result, err)
	}
	if strings.Contains(result.Error.Error(), "deadman remains armed") {
		t.Fatalf("inert arm was reported as a live restorer: %v", result.Error)
	}
	if retained, err := s.RetainedDeadmen(ctx, store.HostNames(txn.HostID), uuid.Nil); err != nil || len(retained) != 0 {
		t.Fatalf("inert arm left an admission gate: %+v %v", retained, err)
	}
}

// @spec engine-transaction
// @ac AC-49
func TestRetainedDeadmanGatesExecutePlanByTransportHost(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := &FakeHandler{HandlerName: "manual", IsCapturable: true}
	reg := handler.NewRegistry()
	reg.Register(h)
	e := New(WithStore(s), WithRegistry(reg))
	tr := identifiedFakeTransport{FakeTransport: NewFakeTransport(), host: "execute-host"}
	rule := &api.Rule{ID: "execute-gate", Transactional: true, Implementations: []api.Implementation{{Default: true, Remediation: api.Remediation{Steps: []api.RemediationStep{{Mechanism: h.Name()}}}}}}
	plan, err := e.PlanTransaction(ctx, tr, rule)
	if err != nil || plan.HostID != "" {
		t.Fatalf("plan fixture: %+v %v", plan, err)
	}
	blocker := uuid.New()
	if err := s.PrepareTransaction(ctx, api.JournalEntry{TxnID: blocker, HostID: tr.host, RuleID: "blocker", Phase: "prepared", Cursor: -1, CreatedAt: time.Now().UTC()}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordDeadman(ctx, blocker, []store.DeadmanLeg{{Scheduler: "opaque", JobID: "blocker"}}, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	result, err := e.ExecutePlan(ctx, tr, plan)
	if err != nil || result == nil || result.Status != api.StatusErrored || !result.HostUnchanged || result.Envelope == nil || result.Envelope.HostID != tr.host || h.ApplyCalls != 0 {
		t.Fatalf("ExecutePlan crossed same-host timer gate: result=%+v error=%v apply=%d", result, err, h.ApplyCalls)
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
	if err := e.prepare(ctx, txn, pre, store.HostKeys{}, nil); err != nil {
		t.Fatal(err)
	}
	result := e.executePrepared(e.withExecution(ctx, txn), NewFakeTransport(), txn, txn.StartedAt, pre, true, nil)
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
			if err := e.prepare(context.Background(), txn, pre, store.HostKeys{}, nil); err != nil {
				t.Fatal(err)
			}
			r := e.executePrepared(e.withExecution(context.Background(), txn), NewFakeTransport(), txn, txn.StartedAt, pre, true, nil)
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
	if err := e.prepare(caller, txn, pre, store.HostKeys{}, nil); err != nil {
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
	txn := &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "quiet-commit", StartedAt: time.Now(), Steps: []api.Step{{Index: 0, Mechanism: "fake"}}}
	ctx := e.withExecution(context.Background(), txn)
	r := e.executePrepared(ctx, NewFakeTransport(), txn, txn.StartedAt, []api.PreState{{StepIndex: 0, Mechanism: "fake"}}, true, nil)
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
	txn := &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "arm", StartedAt: time.Now(), Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
	ctx := e.withExecution(caller, txn)
	r := e.executePrepared(ctx, NewFakeTransport(), txn, txn.StartedAt, []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}}}, true, nil)
	if !timer.active || timer.cancels != 1 || h.ApplyCalls != 0 || !r.HostUnchanged {
		t.Fatalf("arm ownership or cleanup lost: arm_active=%v cancels=%d apply=%d result=%+v", timer.active, timer.cancels, h.ApplyCalls, r)
	}
}
