package api_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/hostident"
)

// callerEngine records the caller identity each rollback entry point gives
// the engine.
type callerEngine struct {
	api.Engine
	unchecked, checked hostident.Caller
}

func (e *callerEngine) RollbackTransaction(ctx context.Context, _ api.Transport, _ *api.TransactionRecord) (*api.RollbackResult, error) {
	e.unchecked = hostident.From(ctx)
	return &api.RollbackResult{Success: true}, nil
}

func (e *callerEngine) RollbackTransactionChecked(ctx context.Context, _ api.Transport, _ *api.TransactionRecord, _ api.RollbackTargetOptions) (*api.RollbackResult, error) {
	e.checked = hostident.From(ctx)
	return &api.RollbackResult{Success: true}, nil
}

// Rollback and RollbackCheckedTarget give the engine the caller's host name
// and HostUUID, which a manual rollback adds to its hold keys and locks.
//
// @spec pkg-held-host-integration
// @ac AC-27
func TestBothRollbackEntryPointsGiveTheEngineTheCaller(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-27")
	eng := &callerEngine{}
	k, err := api.New(api.Config{Engine: eng, Log: remediationRollbackLog{record: &api.TransactionRecord{HostID: "recorded"}}, TransportFactory: &remediationFactory{transport: &remediationTransport{}}})
	if err != nil {
		t.Fatal(err)
	}
	host := api.HostConfig{Hostname: "10.0.0.9", HostUUID: "U1"}
	want := hostident.Caller{Hostname: "10.0.0.9", HostUUID: "U1"}
	if _, err := k.Rollback(context.Background(), host, uuid.New()); err != nil || eng.unchecked != want {
		t.Fatalf("Rollback gave the engine %+v (%v), want %+v", eng.unchecked, err, want)
	}
	if _, err := k.RollbackCheckedTarget(context.Background(), host, uuid.New(), api.RollbackTargetOptions{}); err != nil || eng.checked != want {
		t.Fatalf("RollbackCheckedTarget gave the engine %+v (%v), want %+v", eng.checked, err, want)
	}
}
