package engine_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// When agent mode was asked for and no agent started, recovery refuses to
// restore an entry through the shell handlers, which are not the agent's
// exact inverse for every mechanism: nothing is restored, canceled,
// acknowledged or recorded, and the entry stays open.
//
// @spec target-identity
// @ac AC-31
func TestRecoveryRefusesWhenTheRequiredAgentDidNotStart(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-31")
	rig := newIdentityRig(t)
	id := rig.crash("h", []api.Step{step(0, "cap_a")}, []api.PreState{pre(0, "cap_a", true)})
	e := engine.New(engine.WithRegistry(rig.reg), engine.WithStore(rig.st), engine.WithAgentRequired())
	report, err := e.RecoverReport(context.Background(), engine.NewFakeTransport(), "h")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Results) != 0 || len(report.Refusals) != 1 || report.Refusals[0].TransactionID != id ||
		len(report.Refusals[0].Findings) != 1 || report.Refusals[0].Findings[0].Code != engine.FindingAgentNotStarted ||
		!strings.Contains(report.Refusals[0].Findings[0].Detail, "nothing was restored") {
		t.Fatalf("want one agent_not_started refusal for %s: %+v", id, report)
	}
	if calls := rig.log.snapshot(); len(calls) != 0 {
		t.Fatalf("a shell handler restored in place of the agent: %v", calls)
	}
	if !rig.isOpen(id) || rig.hasTerminal(id) {
		t.Fatal("the refused entry was not left open without a terminal record")
	}
	// Without the requirement the same entry is restored through the
	// handlers, so the refusal above is the requirement's doing.
	if res, _, err := recoverSafely(engine.New(engine.WithRegistry(rig.reg), engine.WithStore(rig.st)), "h"); err != nil || len(res) != 1 {
		t.Fatalf("the control recovery did not restore the entry: %v %v", res, err)
	}
}

// A manual rollback refuses the same way, before the store is read for the
// transaction's state or any inverse runs.
//
// @spec target-identity
// @ac AC-31
func TestManualRollbackRefusesWhenTheRequiredAgentDidNotStart(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-31")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := &engine.FakeHandler{HandlerName: "fake_mech", IsCapturable: true}
	reg := handler.NewRegistry()
	reg.Register(h)
	txn := &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "r", Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
	if res, err := engine.New(engine.WithStore(s), engine.WithRegistry(reg)).Run(ctx, engine.NewFakeTransport(), txn, false); err != nil || res.Status != api.StatusCommitted {
		t.Fatalf("setup run: %+v %v", res, err)
	}
	rec, err := s.Get(ctx, txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	required := engine.New(engine.WithStore(s), engine.WithRegistry(reg), engine.WithAgentRequired())
	for name, rollback := range map[string]func() (*api.RollbackResult, error){
		"unchecked": func() (*api.RollbackResult, error) {
			return required.RollbackTransaction(ctx, engine.NewFakeTransport(), rec)
		},
		"checked": func() (*api.RollbackResult, error) {
			return required.RollbackTransactionChecked(ctx, engine.NewFakeTransport(), rec, api.RollbackTargetOptions{})
		},
	} {
		res, err := rollback()
		if err == nil || !strings.Contains(err.Error(), "agent mode was requested and the kensa agent was not started") {
			t.Fatalf("%s: the rollback was not refused: %+v %v", name, res, err)
		}
		if h.RollbackCalls != 0 {
			t.Fatalf("%s: a shell handler rolled back in place of the agent (%d calls)", name, h.RollbackCalls)
		}
	}
	if after, err := s.Get(ctx, txn.ID); err != nil || after.Status != api.StatusCommitted {
		t.Fatalf("a refused rollback changed the record: %+v %v", after, err)
	}
}
