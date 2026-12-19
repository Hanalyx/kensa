package engine

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// recheckFailing answers every command, except that the post-apply re-check
// command fails with err.
type recheckFailing struct {
	*FakeTransport
	err error
}

func (t *recheckFailing) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if cmd == "recheck-cmd" {
		return nil, t.err
	}
	return t.FakeTransport.Run(ctx, cmd)
}

// recheckFixture applies one capturable step whose post-apply re-check fails
// with recheckErr, armed with a deadman or not, and returns the result, the
// stored resolution, the deadman and the handler.
func recheckFixture(t *testing.T, recheckErr error, arm bool) (*api.TransactionResult, *store.Resolution, *retainedFailureTimer, *FakeHandler) {
	t.Helper()
	timer := &retainedFailureTimer{}
	r, m, h := recheckFixtureWith(t, recheckErr, arm, timer)
	return r, m, timer, h
}

// inertTimer arms with no durable leg, as an inert arm does, and counts its
// calls.
type inertTimer struct{ arms, cancels int }

func (d *inertTimer) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	d.arms++
	return "", 0, nil
}
func (d *inertTimer) Cancel(context.Context, api.Transport, uuid.UUID) error {
	d.cancels++
	return nil
}
func (*inertTimer) DeadmanState(id uuid.UUID) (store.RetainedDeadman, bool) {
	return store.RetainedDeadman{TransactionID: id}, true
}

// recheckFixtureWith is recheckFixture with the deadman given.
func recheckFixtureWith(t *testing.T, recheckErr error, arm bool, timer DeadmanArmer) (*api.TransactionResult, *store.Resolution, *FakeHandler) {
	t.Helper()
	return recheckFixtureStep(t, recheckErr, arm, timer, true)
}

// recheckFixtureStep is recheckFixtureWith with the step capturable or not.
// A step that cannot be captured stands for command_exec: the real deadman
// arms inertly over it, because it has no inverse to schedule.
func recheckFixtureStep(t *testing.T, recheckErr error, arm bool, timer DeadmanArmer, capturable bool, opts ...func(*FakeHandler)) (*api.TransactionResult, *store.Resolution, *FakeHandler) {
	t.Helper()
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	h := &FakeHandler{HandlerName: "recheck-lost", IsCapturable: capturable, RollbackResult: &api.RollbackResult{Success: true}}
	if capturable {
		// The step's state reads back as its pre-state, so a rollback that
		// reports success is a verified restoration.
		h.CapturePreState = &api.PreState{Data: map[string]interface{}{"before": true}}
	}
	for _, opt := range opts {
		opt(h)
	}
	reg := handler.NewRegistry()
	reg.Register(h)
	e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer))
	txn := &api.Transaction{
		ID: uuid.New(), HostID: "fixture", RuleID: "recheck-lost", Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}},
		Check: api.Check{Method: "command", Params: api.Params{"cmd": "recheck-cmd"}},
	}
	pre := []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: capturable}}
	if capturable {
		pre[0].Data = map[string]interface{}{"before": true}
	}
	if err := e.prepare(ctx, txn, pre, store.HostKeys{}, nil); err != nil {
		t.Fatal(err)
	}
	tr := &recheckFailing{FakeTransport: NewFakeTransport(), err: recheckErr}
	r := e.executePrepared(e.withExecution(ctx, txn), tr, txn, txn.StartedAt, pre, arm, nil)
	m, err := s.LoadResolution(ctx, txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	return r, m, h
}

// recheckDetail returns the post-apply re-check's detail in r's envelope.
func recheckDetail(r *api.TransactionResult) string {
	if r.Envelope == nil {
		return ""
	}
	for _, v := range r.Envelope.ValidatorResults {
		if v.Name == "post-apply-recheck" {
			return v.Detail
		}
	}
	return ""
}

// checkNeutralDetail fails unless detail says the re-check got no answer and
// the change is not committed, without claiming what the rollback did or
// that the deadman stays armed: the detail is written before either is known.
func checkNeutralDetail(t *testing.T, detail string) {
	t.Helper()
	const want = "unverified: the post-apply re-check got no answer, so whether it ran, and what it returned, is unknown; the change is not committed ("
	if !strings.HasPrefix(detail, want) || !strings.Contains(detail, completion.ErrConnectionLost.Error()) {
		t.Errorf("re-check detail = %q, want it to begin %q and name the no-answer error", detail, want)
	}
	for _, claim := range []string{"rolled back", "restored", "stays armed", "remains armed"} {
		if strings.Contains(detail, claim) {
			t.Errorf("re-check detail claims an outcome (%q) before the rollback ran: %q", claim, detail)
		}
	}
}

// A post-apply re-check that got no answer over a lost or refused connection
// is not a pass: nothing shows the change left the host reachable and
// correct. The engine does not commit and runs the inline rollback. Armed, it
// never cancels the deadman and records completion unknown with the leg
// kept. A re-check that failed for another reason is rolled back too, and
// the deadman is canceled only once the restore is confirmed.
//
// @spec no-answer
// @ac AC-10
func TestRecheckOverALostConnectionIsNotAPass(t *testing.T) {
	lost := fmt.Errorf("run %q: %w", "recheck-cmd", completion.ErrConnectionLost)

	t.Run("no-answer/AC-10/armed", func(t *testing.T) {
		r, m, timer, h := recheckFixture(t, lost, true)
		t.Logf("status=%s error=%v resolution=%+v", r.Status, r.Error, m)
		// With completion recorded unknown, the entry ends rollback_failed
		// until recovery resolves it, even though the inline rollback ran.
		if r.Status != api.StatusRollbackFailed || r.CommittedAt != nil {
			t.Fatalf("status=%s committed=%v over a re-check that got no answer, want rollback_failed and no commit", r.Status, r.CommittedAt)
		}
		if timer.arms != 1 || timer.cancels != 0 {
			t.Errorf("deadman arms=%d cancels=%d, want armed once and never canceled", timer.arms, timer.cancels)
		}
		if m == nil || !m.QuiescenceUnknown || m.Resolved || len(m.DeadmanLegs) != 1 {
			t.Errorf("completion unknown not recorded with the leg kept: %+v", m)
		}
		if h.RollbackCalls != 1 {
			t.Errorf("inline rollback calls = %d, want 1", h.RollbackCalls)
		}
		checkNeutralDetail(t, recheckDetail(r))
	})
	t.Run("no-answer/AC-10/unarmed", func(t *testing.T) {
		r, m, timer, h := recheckFixture(t, lost, false)
		t.Logf("status=%s error=%v resolution=%+v", r.Status, r.Error, m)
		if timer.arms != 0 || h.RollbackCalls != 1 || r.Status != api.StatusRolledBack {
			t.Errorf("status=%s arms=%d rollbacks=%d, want rolled_back, 0 and 1", r.Status, timer.arms, h.RollbackCalls)
		}
		if m != nil && m.QuiescenceUnknown {
			t.Errorf("completion recorded unknown with no deadman to keep: %+v", m)
		}
		checkNeutralDetail(t, recheckDetail(r))
	})
	// A re-check command that got neither a result nor an error got no
	// answer too: armed, the deadman is kept and nothing is committed.
	t.Run("no-answer/AC-10/armed, neither a result nor an error", func(t *testing.T) {
		var (
			r     *api.TransactionResult
			m     *store.Resolution
			timer *retainedFailureTimer
			h     *FakeHandler
		)
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("the re-check panicked on a command with no result: %v", p)
				}
			}()
			r, m, timer, h = recheckFixture(t, nil, true)
		}()
		if r.Status != api.StatusRollbackFailed || r.CommittedAt != nil {
			t.Fatalf("status=%s committed=%v, want rollback_failed and no commit", r.Status, r.CommittedAt)
		}
		if timer.arms != 1 || timer.cancels != 0 || h.RollbackCalls != 1 {
			t.Errorf("arms=%d cancels=%d rollbacks=%d, want 1, 0 and 1", timer.arms, timer.cancels, h.RollbackCalls)
		}
		if m == nil || !m.QuiescenceUnknown || len(m.DeadmanLegs) != 1 {
			t.Errorf("completion unknown not recorded with the leg kept: %+v", m)
		}
		checkNeutralDetail(t, recheckDetail(r))
	})
	// An inert arm has no durable leg to keep, so nothing is retained: the
	// arm's in-memory job is canceled and nothing is committed; the status
	// follows the inline rollback. This subtest is a fixture shape the real
	// deadman does not produce (it arms inertly only over a step with no
	// inverse): a capturable step whose rollback is clean, with an inert
	// timer. It pins the cancel and the rolled_back status for a clean
	// rollback; the realistic shape is the next subtest.
	t.Run("no-answer/AC-10/inert arm (fixture shape, capturable step)", func(t *testing.T) {
		timer := &inertTimer{}
		r, m, h := recheckFixtureWith(t, lost, true, timer)
		t.Logf("status=%s error=%v resolution=%+v", r.Status, r.Error, m)
		if r.Status != api.StatusRolledBack || r.CommittedAt != nil {
			t.Fatalf("status=%s committed=%v, want rolled_back and no commit", r.Status, r.CommittedAt)
		}
		if timer.arms != 1 || timer.cancels != 1 || h.RollbackCalls != 1 {
			t.Errorf("arms=%d cancels=%d rollbacks=%d, want 1, 1 and 1", timer.arms, timer.cancels, h.RollbackCalls)
		}
		// The clean rollback resolves the record: nothing is pending and
		// completion is not left unknown.
		if m == nil || !m.Resolved || m.QuiescenceUnknown || len(m.Pending) != 0 {
			t.Errorf("resolution = %+v, want resolved, completion known and nothing pending", m)
		}
		checkNeutralDetail(t, recheckDetail(r))
	})
	// The realistic inert arm: the step cannot be captured (command_exec),
	// so there is no inverse to run. The arm is canceled, nothing is
	// committed, and the step stays applied: partially_applied, no rollback.
	t.Run("no-answer/AC-10/inert arm over a step that cannot be captured", func(t *testing.T) {
		timer := &inertTimer{}
		r, m, h := recheckFixtureStep(t, lost, true, timer, false)
		t.Logf("status=%s error=%v resolution=%+v", r.Status, r.Error, m)
		if r.Status != api.StatusPartiallyApplied || r.CommittedAt != nil {
			t.Fatalf("status=%s committed=%v, want partially_applied and no commit", r.Status, r.CommittedAt)
		}
		if timer.arms != 1 || timer.cancels != 1 || h.RollbackCalls != 0 {
			t.Errorf("arms=%d cancels=%d rollbacks=%d, want 1, 1 and 0", timer.arms, timer.cancels, h.RollbackCalls)
		}
		// The applied step has no inverse, so the record says the change
		// cannot be restored and stays partially applied; completion is not
		// left unknown.
		if m == nil || !m.Unrestorable || m.Residual != api.StatusPartiallyApplied || m.QuiescenceUnknown {
			t.Errorf("resolution = %+v, want unrestorable, residual partially_applied and completion known", m)
		}
		checkNeutralDetail(t, recheckDetail(r))
	})
	// An inert arm whose inline rollback fails (fixture shape, as above):
	// the arm is still canceled and nothing is committed, and the status is
	// rollback_failed.
	t.Run("no-answer/AC-10/inert arm, rollback fails (fixture shape)", func(t *testing.T) {
		timer := &inertTimer{}
		r, _, h := recheckFixtureStep(t, lost, true, timer, true, func(h *FakeHandler) {
			h.RollbackResult = &api.RollbackResult{Success: false}
		})
		if r.Status != api.StatusRollbackFailed || r.CommittedAt != nil {
			t.Fatalf("status=%s committed=%v, want rollback_failed and no commit", r.Status, r.CommittedAt)
		}
		if timer.arms != 1 || timer.cancels != 1 || h.RollbackCalls != 1 {
			t.Errorf("arms=%d cancels=%d rollbacks=%d, want 1, 1 and 1", timer.arms, timer.cancels, h.RollbackCalls)
		}
	})
	t.Run("no-answer/AC-10/other error rolls back, and the deadman is canceled once restored", func(t *testing.T) {
		r, m, timer, h := recheckFixture(t, errors.New("induced tool failure"), true)
		if r.Status != api.StatusRolledBack || r.CommittedAt != nil || !r.HostUnchanged || h.RollbackCalls != 1 || timer.cancels != 1 {
			t.Fatalf("status=%s committed=%v unchanged=%v rollbacks=%d cancels=%d, want rolled_back, no commit, unchanged, 1 and 1",
				r.Status, r.CommittedAt, r.HostUnchanged, h.RollbackCalls, timer.cancels)
		}
		if m != nil && m.QuiescenceUnknown {
			t.Errorf("completion recorded unknown for an ordinary error: %+v", m)
		}
		if d := recheckDetail(r); !strings.HasPrefix(d, "unverified:") || strings.Contains(d, "got no answer") {
			t.Errorf("re-check detail: %q", d)
		}
	})
	t.Run("no-answer/AC-10/other error, rollback fails: the deadman stays armed", func(t *testing.T) {
		timer := &retainedFailureTimer{}
		r, _, h := recheckFixtureStep(t, errors.New("induced tool failure"), true, timer, true, func(h *FakeHandler) {
			h.RollbackResult = &api.RollbackResult{Success: false}
		})
		if r.Status != api.StatusRollbackFailed || r.CommittedAt != nil || r.HostUnchanged || h.RollbackCalls != 1 {
			t.Fatalf("status=%s committed=%v unchanged=%v rollbacks=%d, want rollback_failed, no commit, changed, 1",
				r.Status, r.CommittedAt, r.HostUnchanged, h.RollbackCalls)
		}
		if timer.arms != 1 || timer.cancels != 0 {
			t.Errorf("deadman arms=%d cancels=%d, want armed once and kept", timer.arms, timer.cancels)
		}
	})
}
