package kensa

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// These tests cover the two other paths that persist a remediation
// transaction: api.Kensa.Plan then Execute, and
// Service.RemediateWithProgress.
//
// Execute writes no recovery journal entry, takes no per-host lock and no
// recover fence, so an interrupted Execute is not found by recover, whatever
// its host. These tests check only that the host and fleet are recorded on
// the transaction.

func planAndExecute(t *testing.T, svc *Service, host api.HostConfig, adjust func(*api.Plan)) (*api.Plan, api.Plan, *api.TransactionResult) {
	t.Helper()
	plan, err := svc.Plan(context.Background(), host, targetForwardRule("kn-forward"))
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if adjust != nil {
		adjust(plan)
	}
	before := *plan
	res, err := svc.Execute(context.Background(), host, plan)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return plan, before, res
}

// TestExecuteFillsHostAndFleet: a plan from api.Kensa.Plan has no host or
// fleet. Execute fills both from the host it connected, so the stored record
// and the envelope carry both, and the events carry the host.
//
// @spec remediation-host-id
// @ac AC-12
func TestExecuteFillsHostAndFleet(t *testing.T) {
	t.Run("remediation-host-id/AC-12", func(t *testing.T) {
		host := newTargetHost(t, targetHostA)
		svc := newTargetService(t, newTargetFleet(t, host))
		drain := subscribeAll(t, svc)

		_, _, res := planAndExecute(t, svc, targetHostConfig(targetHostA, nil), nil)
		requireStamped(t, svc, *res, drain(), targetHostA, targetFleetID)
	})
}

// TestExecuteKeepsEmbedderHost is a control: a HostID the embedder set on
// the plan is kept, and only the empty fleet is filled, so the record carries
// the embedder's host with the connected host's fleet.
//
// @spec remediation-host-id
// @ac AC-13
func TestExecuteKeepsEmbedderHost(t *testing.T) {
	t.Run("remediation-host-id/AC-13", func(t *testing.T) {
		host := newTargetHost(t, targetHostA)
		svc := newTargetService(t, newTargetFleet(t, host))
		drain := subscribeAll(t, svc)

		const embedder = "kn-embedder-host"
		_, _, res := planAndExecute(t, svc, targetHostConfig(targetHostA, nil), func(p *api.Plan) { p.HostID = embedder })
		requireStamped(t, svc, *res, drain(), embedder, targetFleetID)
	})
}

// TestExecuteLeavesCallerPlan: Execute fills its own copy, so the caller's
// plan comes back unchanged, and a stale plan is still reported under the
// caller's plan ID.
//
// @spec remediation-host-id
// @ac AC-14
func TestExecuteLeavesCallerPlan(t *testing.T) {
	t.Run("remediation-host-id/AC-14", func(t *testing.T) {
		host := newTargetHost(t, targetHostA)
		svc := newTargetService(t, newTargetFleet(t, host))

		plan, before, _ := planAndExecute(t, svc, targetHostConfig(targetHostA, nil), nil)
		if !reflect.DeepEqual(*plan, before) {
			t.Errorf("Execute changed the caller's plan:\n got  %+v\n want %+v", *plan, before)
		}

		stale, err := svc.Plan(context.Background(), targetHostConfig(targetHostA, nil), targetForwardRule("kn-forward"))
		if err != nil {
			t.Fatal(err)
		}
		host.mu.Lock()
		host.sysctl[targetForwardKey] = "1"
		host.mu.Unlock()
		staleBefore := *stale
		_, err = svc.Execute(context.Background(), targetHostConfig(targetHostA, nil), stale)
		var staleErr *api.PlanStaleError
		if !errors.As(err, &staleErr) {
			t.Fatalf("Execute on a changed host: %v, want a PlanStaleError", err)
		}
		if staleErr.PlanID != stale.ID {
			t.Errorf("stale error names plan %s, want the caller's %s", staleErr.PlanID, stale.ID)
		}
		if !reflect.DeepEqual(*stale, staleBefore) {
			t.Errorf("a stale Execute changed the caller's plan")
		}
	})
}

// TestRemediateWithProgressRecordsFleet: RemediateWithProgress records the
// fleet an embedder set on HostConfig, as well as the host, through the real
// SSH transport. The kensa CLI sets no fleet, so its records keep an empty
// one.
//
// @spec remediation-host-id
// @ac AC-15
func TestRemediateWithProgressRecordsFleet(t *testing.T) {
	t.Run("remediation-host-id/AC-15", func(t *testing.T) {
		read := installTargetSSH(t, targetHostA)
		svc, err := DefaultWithEngineOptions(context.Background(), filepath.Join(t.TempDir(), "results.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = svc.Close() })
		drain := subscribeAll(t, svc)

		res, err := svc.RemediateWithProgress(context.Background(), targetHostConfig(targetHostA, nil), []*api.Rule{targetForwardRule("kn-forward")}, nil)
		txn := onlyTransaction(t, res, err)
		requireStamped(t, svc, txn, drain(), targetHostA, targetFleetID)
		if st := read(); st.Sysctl[targetForwardKey] != "0" || st.Files[targetDefaultPath] == "" {
			t.Errorf("fixture host was not remediated: %+v", st)
		}
	})
}
