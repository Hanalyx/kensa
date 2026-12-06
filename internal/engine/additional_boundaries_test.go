package engine_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
)

type unqualifiedContent struct {
	*filecontent.Handler
	target string
	cause  error
}

func (h *unqualifiedContent) RestoresFailedApply() bool { return false }
func (h *unqualifiedContent) Apply(ctx context.Context, tr api.Transport, p api.Params, pre *api.PreState) (*api.StepResult, error) {
	result, err := h.Handler.Apply(ctx, tr, p, pre)
	if err == nil && p["path"] == h.target && h.cause != nil {
		return nil, h.cause
	}
	return result, err
}

// @spec engine-transaction
// @ac AC-31
func TestUnqualifiedFailureKeepsBaseSkipAndStopsRecurringRecovery(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-31")
	for _, shape := range []string{"returned-error", "success-false"} {
		t.Run(shape, func(t *testing.T) {
			f := newCancellationFixture(t)
			h := &unqualifiedContent{Handler: filecontent.New(), target: f.files[1]}
			cause := errors.New("acknowledged Apply failure")
			if shape == "returned-error" {
				h.cause = cause
			} else {
				f.transport.target = f.files[1]
				f.transport.mode = "partial"
			}
			reg := handler.NewRegistry()
			reg.Register(h)
			f.engine = engine.New(engine.WithStore(f.store), engine.WithRegistry(reg))
			result := f.run(context.Background(), t, f.transport)
			f.expectFile(t, 0, true)
			f.expectFile(t, 1, false)
			f.expectFile(t, 2, true)
			if result.Status != api.StatusRollbackFailed || result.HostUnchanged || len(result.RollbackResults) != 1 || result.RollbackResults[0].StepIndex != 0 {
				t.Fatalf("unqualified semantics=%+v", result)
			}
			if shape == "returned-error" && !errors.Is(result.Error, cause) {
				t.Fatalf("original Apply cause hidden: %+v", result)
			}
			f.expectMarker(t, false, false)
			for range 2 {
				report, err := f.engine.Recover(context.Background(), f.transport, f.txn.HostID)
				if err != nil || len(report) != 0 {
					t.Fatalf("unfixable effect became recurring recovery: %+v %v", report, err)
				}
			}
		})
	}
}

type cancelOnRollbackTransport struct {
	*cancellationTransport
	cancel context.CancelFunc
	called bool
}

func (tr *cancelOnRollbackTransport) Run(ctx context.Context, command string) (*api.CommandResult, error) {
	r, err := tr.cancellationTransport.Run(ctx, command)
	if err == nil && !tr.called && strings.HasPrefix(command, "printf '%s' ") && strings.Contains(command, "before-gamma") {
		tr.called = true
		tr.cancel()
	}
	return r, err
}

// @spec engine-transaction
// @ac AC-28
func TestCancellationDuringInlineCompensation(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-28")
	f := newCancellationFixture(t, engine.WithForceValidateFail())
	caller, cancel := context.WithCancel(context.Background())
	defer cancel()
	tr := &cancelOnRollbackTransport{cancellationTransport: f.transport, cancel: cancel}
	result := f.run(caller, t, tr)
	if !tr.called || caller.Err() == nil || result.Status != api.StatusRolledBack || !result.HostUnchanged || result.Error != nil {
		t.Fatalf("compensation lost its context: %+v hook=%v", result, tr.called)
	}
	for i := range f.files {
		f.expectFile(t, i, true)
	}
	f.expectMarker(t, true, false)
}

type failedRestoreReadback struct {
	*qualifiedFixture
	target   string
	captures int
}

func (h *failedRestoreReadback) Capture(ctx context.Context, tr api.Transport, p api.Params) (*api.PreState, error) {
	h.captures++
	if h.captures > 3 && p["path"] == h.target {
		return nil, errors.New("read-back unavailable")
	}
	return h.qualifiedFixture.Capture(ctx, tr, p)
}

// @spec engine-transaction
// @ac AC-30
func TestQualifiedFailedRestorationRequiresReadback(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-30")
	f := newQualifiedCancellationFixture(t)
	f.transport.target = f.files[1]
	f.transport.mode = "partial"
	h := &failedRestoreReadback{qualifiedFixture: &qualifiedFixture{filecontent.New()}, target: f.files[1]}
	reg := handler.NewRegistry()
	reg.Register(h)
	f.engine = engine.New(engine.WithStore(f.store), engine.WithRegistry(reg))
	result := f.run(context.Background(), t, f.transport)
	for i := range f.files {
		f.expectFile(t, i, true)
	}
	if result.Status != api.StatusRollbackFailed || result.HostUnchanged || result.Error == nil || !strings.Contains(result.Error.Error(), "could not be verified") {
		t.Fatalf("failed-step promise without read-back: %+v", result)
	}
	f.expectMarker(t, false, false)
	marker, err := f.store.LoadResolution(context.Background(), f.txn.ID)
	if err != nil || len(marker.Pending) != 1 || marker.Pending[0] != 1 {
		t.Fatalf("unverified effect lost: %+v %v", marker, err)
	}
}
