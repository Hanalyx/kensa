package engine_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/server"
	"github.com/Hanalyx/kensa/internal/agent/wirev1"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
	"github.com/Hanalyx/kensa/internal/store"
)

// A rollback request the agent refuses before any handler runs (here, a
// mechanism the agent has no handler for) was sent and answered: the
// client wrote its frame and read the refusal. So the step reads failed,
// not not sent, though no inverse ran on the host.
//
// @spec engine-transaction
// @ac AC-58
func TestAnAgentRefusalBeforeItsHandlerRunsReadsFailed(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-58")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	const mechanism = "controller_only_fixture"
	reg := handler.NewRegistry()
	reg.Register(&engine.FakeHandler{HandlerName: mechanism, IsCapturable: true})
	answers := partialAgent(t, nil)
	c := agentOver(t, func(req *wirev1.Request) *wirev1.Response {
		if _, rollback := req.GetPayload().(*wirev1.Request_Rollback); rollback {
			return server.Handle(req) // the real agent's dispatch
		}
		return answers(req)
	})
	e := engine.New(engine.WithStore(s), engine.WithRegistry(reg), engine.WithAgentClient(c))
	txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: "agent-refusal", Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: mechanism}}}
	res, err := e.Run(ctx, engine.NewFakeTransport(), txn, false)
	if err != nil || res.Status != api.StatusCommitted {
		t.Fatalf("fixture transaction did not commit: %+v, %v", res, err)
	}
	rec, err := s.Get(ctx, txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	rctx, report := rollbackoutcome.Begin(ctx)
	rb, err := e.RollbackTransaction(rctx, engine.NewFakeTransport(), rec)
	if err != nil || rb == nil || rb.Success {
		t.Fatalf("the refused rollback was not reported as a failed step: %+v, %v", rb, err)
	}
	steps := report.Steps()
	if len(steps) != 1 || !strings.Contains(steps[0].Detail, "unknown_mechanism") {
		t.Fatalf("fixture: the agent did not refuse the mechanism: %+v", steps)
	}
	if steps[0].Class != rollbackoutcome.Failed {
		t.Errorf("an agent refusal before its handler ran reads %q, want failed", steps[0].Class)
	}
}
