package engine_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/handlers/servicedisabled"
)

// @spec handler-interface
// @ac AC-21
func TestFailedApplyQualificationIsSeparateFromCapturable(t *testing.T) {
	t.Log("// @spec handler-interface\n// @ac AC-21")
	for _, qualified := range []bool{true, false} {
		t.Run(map[bool]string{true: "qualified", false: "unqualified"}[qualified], func(t *testing.T) {
			f := newQualifiedCancellationFixture(t)
			reg := handler.NewRegistry()
			var h api.Handler = &qualifiedFixture{filecontent.New()}
			if !qualified {
				h = filecontent.New()
				for i := range f.txn.Steps {
					f.txn.Steps[i].Mechanism = "file_content"
				}
			}
			reg.Register(h)
			if !h.Capturable() {
				t.Fatal("public capturability changed")
			}
			f.engine = engine.New(engine.WithRegistry(reg), engine.WithStore(f.store))
			f.transport.target = f.files[1]
			f.transport.mode = "partial"
			result := f.run(context.Background(), t, f.transport)
			if len(result.Steps) != 2 || result.Steps[1].Success {
				t.Fatalf("Apply refused or rewritten: %+v", result)
			}
			want := api.StatusRollbackFailed
			if qualified {
				want = api.StatusRolledBack
			}
			if result.Status != want {
				t.Fatalf("qualification result=%+v", result)
			}
			f.expectFile(t, 0, true)
			f.expectFile(t, 1, qualified)
			f.expectFile(t, 2, true)
			f.expectMarker(t, qualified, false)
		})
	}
}

// @spec handler-interface
// @ac AC-22
func TestQualifiedFixtureRestoreIsIdempotent(t *testing.T) {
	t.Log("// @spec handler-interface\n// @ac AC-22")
	f := newQualifiedCancellationFixture(t)
	f.transport.target = f.files[1]
	f.transport.mode = "partial"
	result := f.run(context.Background(), t, f.transport)
	if result.Status != api.StatusRolledBack {
		t.Fatalf("partial result=%+v", result)
	}
	h := &qualifiedFixture{filecontent.New()}
	for range 2 {
		restored, err := h.Rollback(context.Background(), f.transport, &result.PreStates[1])
		if err != nil || restored == nil || !restored.Success || restored.PartialRestore {
			t.Fatalf("repeated restore=%+v %v", restored, err)
		}
		measured, err := h.Capture(context.Background(), f.transport, f.txn.Steps[1].Params)
		if err != nil || measured == nil || !reflect.DeepEqual(measured.Data, result.PreStates[1].Data) {
			t.Fatalf("footprint mismatch: %+v %v", measured, err)
		}
	}
	if handler.CanRestoreFailedApply(servicedisabled.New()) {
		t.Fatal("service_disabled was qualified without its own proof")
	}
}

// @spec handler-interface
// @ac AC-23
func TestNeverStartedStepHasNoRestoration(t *testing.T) {
	t.Log("// @spec handler-interface\n// @ac AC-23")
	f := newQualifiedCancellationFixture(t)
	caller, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.transport.target = f.files[1]
	f.transport.mode = "cancel-partial"
	f.transport.cancel = cancel
	result := f.run(caller, t, f.transport)
	if len(result.Steps) != 2 || len(result.RollbackResults) != 2 || result.RollbackResults[0].StepIndex != 1 || result.RollbackResults[1].StepIndex != 0 {
		t.Fatalf("attempted prefix changed: %+v", result)
	}
	f.expectFile(t, 2, true)
	if result.Steps[1].Success {
		t.Fatal("failed Apply outcome rewritten")
	}
}
