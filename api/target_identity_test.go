package api_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// countingRollbackEngine is a fake engine without TargetCheckedRollbacker
// that records whether an unchecked rollback ran.
type countingRollbackEngine struct {
	fakeEngine
	rollbacks int
}

func (f *countingRollbackEngine) RollbackTransaction(context.Context, api.Transport, *api.TransactionRecord) (*api.RollbackResult, error) {
	f.rollbacks++
	return &api.RollbackResult{Success: true}, nil
}

type checkedEngine struct {
	countingRollbackEngine
	got api.RollbackTargetOptions
}

func (f *checkedEngine) RollbackTransactionChecked(_ context.Context, _ api.Transport, _ *api.TransactionRecord, opts api.RollbackTargetOptions) (*api.RollbackResult, error) {
	f.got = opts
	return &api.RollbackResult{Success: true}, nil
}

// @spec target-identity
// @ac AC-17
func TestRollbackCheckedTargetFailsClosedWithoutInterface(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-17")
	eng := &countingRollbackEngine{}
	factory := &fakeFactory{}
	k, _ := api.New(api.Config{Engine: eng, Log: fakeLog{}, TransportFactory: factory})
	_, err := k.RollbackCheckedTarget(context.Background(), api.HostConfig{Hostname: "h"}, uuid.New(), api.RollbackTargetOptions{})
	if !errors.Is(err, api.ErrTargetUnverified) {
		t.Fatalf("got %v, want ErrTargetUnverified", err)
	}
	if eng.rollbacks != 0 || factory.closeCalled != 0 {
		t.Fatalf("fell back to an unchecked rollback or connected: rollbacks=%d closes=%d", eng.rollbacks, factory.closeCalled)
	}

	checked := &checkedEngine{}
	k, _ = api.New(api.Config{Engine: checked, Log: fakeLog{}, TransportFactory: &fakeFactory{}})
	if _, err := k.RollbackCheckedTarget(context.Background(), api.HostConfig{Hostname: "h"}, uuid.New(), api.RollbackTargetOptions{AcceptTarget: "kt1-a"}); err != nil {
		t.Fatal(err)
	}
	if checked.got.AcceptTarget != "kt1-a" || checked.rollbacks != 0 {
		t.Fatalf("checked engine not used with the caller's options: %+v rollbacks=%d", checked.got, checked.rollbacks)
	}
}

// @spec target-identity
// @ac AC-18
func TestTargetIdentityErrorMatchesByClass(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-18")
	for class, want := range map[api.TargetIdentityClass]error{
		api.TargetMismatch:     api.ErrTargetMismatch,
		api.TargetUnverified:   api.ErrTargetUnverified,
		api.TargetProbeUnknown: api.ErrTargetUnverified,
	} {
		var err error = &api.TargetIdentityError{Class: class}
		if !errors.Is(err, want) {
			t.Errorf("%s does not match %v", class, want)
		}
		other := api.ErrTargetMismatch
		if want == api.ErrTargetMismatch {
			other = api.ErrTargetUnverified
		}
		if errors.Is(err, other) {
			t.Errorf("%s also matches %v", class, other)
		}
	}
}
