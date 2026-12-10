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
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// admissionFixture is an engine over a fresh store whose one handler would
// refuse if its Apply ran, so a refusal decided before any step cannot be
// mistaken for one a handler made.
type admissionFixture struct {
	ctx    context.Context
	s      *store.SQLite
	e      *Engine
	h      *FakeHandler
	events <-chan api.Event
	stop   context.CancelFunc
}

func newAdmissionFixture(t *testing.T, mechanism string, wrap func(*store.SQLite) Store, opts ...Option) *admissionFixture {
	t.Helper()
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	h := &FakeHandler{HandlerName: mechanism, IsCapturable: true,
		CapturePreState: &api.PreState{Mechanism: mechanism, Capturable: true, Data: map[string]any{"fake": true}},
		ApplyErr:        fmt.Errorf("%s: refusing: fixture: %w", mechanism, api.ErrRefused)}
	reg := handler.NewRegistry()
	reg.Register(h)
	var st Store = s
	if wrap != nil {
		st = wrap(s)
	}
	bus := NewInMemoryEventBus()
	subCtx, cancel := context.WithCancel(ctx)
	ch, err := bus.Subscribe(subCtx, api.EventFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return &admissionFixture{ctx: ctx, s: s, e: New(append([]Option{WithStore(st), WithRegistry(reg), WithEvents(bus)}, opts...)...), h: h, events: ch, stop: cancel}
}

func (f *admissionFixture) txn(host string) *api.Transaction {
	return &api.Transaction{ID: uuid.New(), HostID: host, RuleID: "admission", Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: f.h.Name()}}}
}

// unfinishedOn leaves a prepared, unfinished transaction on host.
func (f *admissionFixture) unfinishedOn(t *testing.T, host string) {
	t.Helper()
	txn := f.txn(host)
	if err := f.e.prepare(f.ctx, txn, []api.PreState{{StepIndex: 0, Mechanism: f.h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}}}, store.HostKeys{}, FakeObservedIdentity(FakeTargetIdentity)); err != nil {
		t.Fatal(err)
	}
}

// requireStaysErrored checks a refusal decided before any step: errored,
// with no step, an unsigned envelope, the host unchanged as before refusals
// were reported, no handler Apply and no Refused event.
func (f *admissionFixture) requireStaysErrored(t *testing.T, r *api.TransactionResult, err error, target any) {
	t.Helper()
	f.stop()
	refusedEvents := 0
	for ev := range f.events {
		if ev.Kind == api.Refused {
			refusedEvents++
		}
	}
	if err != nil || r == nil {
		t.Fatalf("result %+v, err %v", r, err)
	}
	if r.Status != api.StatusErrored || !errors.As(r.Error, target) {
		t.Fatalf("status %s, error %v; want errored with %T", r.Status, r.Error, target)
	}
	if len(r.Steps) != 0 || !r.HostUnchanged || f.h.ApplyCalls != 0 || refusedEvents != 0 {
		t.Errorf("steps=%d HostUnchanged=%v applies=%d refused events=%d", len(r.Steps), r.HostUnchanged, f.h.ApplyCalls, refusedEvents)
	}
	if r.Envelope != nil && (len(r.Envelope.Signature) != 0 || r.Envelope.Decision != api.StatusErrored) {
		t.Errorf("envelope decision %s, signature %d bytes; want an unsigned errored record", r.Envelope.Decision, len(r.Envelope.Signature))
	}
}

func (f *admissionFixture) plan(t *testing.T, host string) *api.Plan {
	t.Helper()
	rule := &api.Rule{ID: "admission", Severity: "medium", Transactional: true, Implementations: []api.Implementation{{
		Default: true, Remediation: api.Remediation{Mechanism: f.h.Name()},
	}}}
	p, err := f.e.PlanTransaction(f.ctx, NewFakeTransport(), rule)
	if err != nil {
		t.Fatal(err)
	}
	p.HostID = host
	return p
}

// Refusals decided before capture, through Engine.errored, stay errored and
// never become refused, through Run and, for the unfinished-transaction and
// retained-deadman gates, through ExecutePlan.
//
// @spec engine-transaction
// @ac AC-65
func TestRefused_AdmissionRefusalsStayErrored(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-65")
	t.Run("another transaction unfinished on the host", func(t *testing.T) {
		f := newAdmissionFixture(t, "owned", nil)
		f.unfinishedOn(t, "h")
		r, err := f.e.Run(f.ctx, NewFakeTransport(), f.txn("h"), false)
		var ue *UnfinishedTransactionError
		f.requireStaysErrored(t, r, err, &ue)
	})
	t.Run("another transaction unfinished on the host, by plan", func(t *testing.T) {
		f := newAdmissionFixture(t, "owned", nil)
		p := f.plan(t, "h")
		f.unfinishedOn(t, "h")
		r, err := f.e.ExecutePlan(f.ctx, NewFakeTransport(), p)
		var ue *UnfinishedTransactionError
		f.requireStaysErrored(t, r, err, &ue)
	})
	unreadable := func(s *store.SQLite) Store { return unreadableGateStore{s} }
	t.Run("the retained-deadman gate could not check", func(t *testing.T) {
		f := newAdmissionFixture(t, "owned", unreadable)
		r, err := f.e.Run(f.ctx, NewFakeTransport(), f.txn("h"), false)
		var ge *RetainedDeadmanError
		f.requireStaysErrored(t, r, err, &ge)
	})
	t.Run("the retained-deadman gate could not check, by plan", func(t *testing.T) {
		f := newAdmissionFixture(t, "owned", unreadable)
		r, err := f.e.ExecutePlan(f.ctx, NewFakeTransport(), f.plan(t, "h"))
		var ge *RetainedDeadmanError
		f.requireStaysErrored(t, r, err, &ge)
	})
	t.Run("a control-channel transaction with no host to arm", func(t *testing.T) {
		f := newAdmissionFixture(t, "service_enabled", nil)
		r, err := f.e.Run(f.ctx, NewFakeTransport(), f.txn(""), false)
		f.requireStaysErrored(t, r, err, new(error))
		if !errors.Is(r.Error, errMissingArmHost) {
			t.Errorf("error %v, want the missing-arm-host refusal", r.Error)
		}
	})
	t.Run("errored never reports refused, even for a refusal error", func(t *testing.T) {
		f := newAdmissionFixture(t, "owned", nil)
		r := f.e.errored(f.ctx, f.txn("h"), time.Now().UTC(), api.PhaseApply, fmt.Errorf("guard: %w", api.ErrRefused))
		f.requireStaysErrored(t, r, nil, new(error))
		if !errors.Is(r.Error, api.ErrRefused) {
			t.Errorf("error %v lost its cause", r.Error)
		}
	})
}

// unconfirmedCancelTimer arms, but its cancel is never confirmed.
type unconfirmedCancelTimer struct{ recordedTimer }

func (*unconfirmedCancelTimer) Cancel(context.Context, api.Transport, uuid.UUID) error {
	return errors.New("induced: the timer cancel was not confirmed")
}

// unclearableStore cannot clear a deadman record after its cancel.
type unclearableStore struct{ *store.SQLite }

func (unclearableStore) ClearDeadman(context.Context, uuid.UUID) error {
	return errors.New("induced: the deadman record could not be cleared")
}

// A refusal on a control-channel step cancels the deadman timer, since
// nothing needs restoring. When that cancel is not confirmed, the timer is
// kept and the refusal is withdrawn: refused never reports a timer in doubt.
//
// @spec engine-transaction
// @ac AC-63
func TestRefused_TimerInDoubtWithdrawsTheRefusal(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-63")
	for _, tc := range []struct {
		name  string
		timer DeadmanArmer
		wrap  func(*store.SQLite) Store
		want  api.TransactionStatus
		cause string
	}{
		{"cancel confirmed", &recordedTimer{confirm: true}, nil, api.StatusRefused, ""},
		{"cancel not confirmed", &unconfirmedCancelTimer{}, nil, api.StatusRollbackFailed, "not confirmed"},
		{"cancel confirmed, record not cleared", &recordedTimer{confirm: true},
			func(s *store.SQLite) Store { return unclearableStore{s} }, api.StatusRollbackFailed, "could not be cleared"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAdmissionFixture(t, "service_enabled", tc.wrap, WithDeadman(tc.timer))
			r, err := f.e.Run(f.ctx, NewFakeTransport(), f.txn("h"), false)
			f.stop()
			if err != nil || r == nil {
				t.Fatalf("result %+v, err %v", r, err)
			}
			if r.Status != tc.want || f.h.ApplyCalls != 1 {
				t.Fatalf("status %s (error %v), applies %d; want %s", r.Status, r.Error, f.h.ApplyCalls, tc.want)
			}
			if tc.want == api.StatusRefused && (r.Error != nil || !r.HostUnchanged) {
				t.Errorf("refused with error %v, HostUnchanged %v", r.Error, r.HostUnchanged)
			}
			if tc.want == api.StatusRollbackFailed && (r.Error == nil || r.HostUnchanged || !strings.Contains(r.Error.Error(), tc.cause)) {
				t.Errorf("fallback error %v, HostUnchanged %v; want %q reported", r.Error, r.HostUnchanged, tc.cause)
			}
		})
	}
}
