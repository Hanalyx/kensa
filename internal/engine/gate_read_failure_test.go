package engine

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

type unreadableGateStore struct{ *store.SQLite }

func (unreadableGateStore) RetainedDeadmen(context.Context, store.HostKeys, uuid.UUID) ([]store.RetainedDeadman, error) {
	return nil, errors.New("database is locked")
}

// A gate that cannot read the store refuses the work as a gate refusal,
// so callers that report gate refusals report this one too.
//
// @spec engine-transaction
// @ac AC-49
func TestAGateThatCannotReadTheStoreIsAGateRefusal(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := &FakeHandler{HandlerName: "owned", IsCapturable: true}
	reg := handler.NewRegistry()
	reg.Register(h)
	e := New(WithStore(unreadableGateStore{s}), WithRegistry(reg))
	r, _ := e.Run(ctx, NewFakeTransport(), &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "r", Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}, false)
	var gate *RetainedDeadmanError
	if r == nil || r.Status != api.StatusErrored || !errors.As(r.Error, &gate) || !strings.Contains(r.Error.Error(), "database is locked") {
		t.Fatalf("an unreadable gate is not a gate refusal: %+v", r)
	}
	if h.ApplyCalls != 0 || h.CaptureCalls != 0 {
		t.Fatal("work ran past an unreadable gate")
	}
}
