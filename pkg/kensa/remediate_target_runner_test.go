package kensa

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/scan"
)

// These tests call the scan runner's RemediateForTarget directly, over the
// real engine and store pkg/kensa wires and the strict fixture host, to cover
// a runner built with a construction-time host. No in-tree caller passes such
// a runner to api.Kensa; the cases pin what the runner does if one does.

func targetRunner(eng api.Engine, construction string) *scan.Runner {
	if construction == "" {
		return scan.New(eng)
	}
	return scan.New(eng, scan.WithHostID(construction))
}

// TestRemediateForTargetHostTable: the stamped host follows the host table
// and the stamped fleet is the target's.
//
// @spec remediation-host-id
// @ac AC-09
func TestRemediateForTargetHostTable(t *testing.T) {
	t.Run("remediation-host-id/AC-09", func(t *testing.T) {
		for _, tc := range []struct {
			name, construction, target, want string
		}{
			{"target-only", "", targetHostA, targetHostA},
			{"equal", targetHostA, targetHostA, targetHostA},
			{"construction-only", targetHostA, "", targetHostA},
			{"neither", "", "", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				host := newTargetHost(t, targetHostA)
				svc := newTargetService(t, newTargetFleet(t, host))
				drain := subscribeAll(t, svc)
				runner := targetRunner(svc.eng, tc.construction)

				target := api.RemediationTarget{HostID: tc.target, FleetID: targetFleetID}
				res, err := runner.RemediateForTarget(context.Background(), host, target, []*api.Rule{targetForwardRule("kn-forward")})
				txn := onlyTransaction(t, res, err)
				requireStamped(t, svc, txn, drain(), tc.want, targetFleetID)
			})
		}
	})
}

// countingEngine counts Run calls and passes them to the real engine.
type countingEngine struct {
	api.Engine
	runs atomic.Int64
}

func (c *countingEngine) Run(ctx context.Context, tr api.Transport, txn *api.Transaction, nonBlocking bool) (*api.TransactionResult, error) {
	c.runs.Add(1)
	return c.Engine.Run(ctx, tr, txn, nonBlocking)
}

// TestRemediateForTargetRefusesMismatch: a construction host that differs
// from the target's host is refused before any command, engine run, record,
// journal entry, event or lock.
//
// @spec remediation-host-id
// @ac AC-10
func TestRemediateForTargetRefusesMismatch(t *testing.T) {
	t.Run("remediation-host-id/AC-10", func(t *testing.T) {
		host := newTargetHost(t, targetHostB)
		svc := newTargetService(t, newTargetFleet(t, host))
		drain := subscribeAll(t, svc)
		eng := &countingEngine{Engine: svc.eng}
		runner := targetRunner(eng, targetHostA)

		target := api.RemediationTarget{HostID: targetHostB, FleetID: targetFleetID}
		res, err := runner.RemediateForTarget(context.Background(), host, target, []*api.Rule{targetForwardRule("kn-forward")})
		if err == nil || res != nil {
			t.Fatalf("result %+v, error %v; want a refusal", res, err)
		}
		if !strings.Contains(err.Error(), targetHostA) || !strings.Contains(err.Error(), targetHostB) {
			t.Errorf("refusal does not name both hosts: %v", err)
		}
		if cmds := host.commandLog(); len(cmds) != 0 {
			t.Errorf("refused run sent %d commands: %q", len(cmds), cmds)
		}
		if n := eng.runs.Load(); n != 0 {
			t.Errorf("refused run reached the engine %d times; the engine takes the host lock in Run", n)
		}
		page, qerr := svc.store.Query(context.Background(), api.LogFilter{}, api.Page{Limit: 10})
		if qerr != nil {
			t.Fatal(qerr)
		}
		if len(page.Transactions) != 0 {
			t.Errorf("refused run wrote %d transaction records", len(page.Transactions))
		}
		open, jerr := svc.store.LoadOpenJournalEntries(context.Background())
		if jerr != nil {
			t.Fatal(jerr)
		}
		if len(open) != 0 {
			t.Errorf("refused run left %d journal entries", len(open))
		}
		if events := drain(); len(events) != 0 {
			t.Errorf("refused run published %d events", len(events))
		}
	})
}
