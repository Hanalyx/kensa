package kensa

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/internal/check"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
)

// requireHostUUID checks that the stored record of one transaction, read
// alone and through the log query, carries hostUUID.
func requireHostUUID(t *testing.T, svc *Service, id uuid.UUID, hostUUID string) {
	t.Helper()
	record, err := svc.store.Get(context.Background(), id)
	if err != nil {
		t.Fatalf("stored record: %v", err)
	}
	if record.HostUUID != hostUUID {
		t.Errorf("stored record host uuid = %q, want %q", record.HostUUID, hostUUID)
	}
	page, err := svc.store.Query(context.Background(), api.LogFilter{}, api.Page{Limit: 100})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	found := false
	for _, r := range page.Transactions {
		if r.ID == id {
			found = true
			if r.HostUUID != hostUUID {
				t.Errorf("queried record host uuid = %q, want %q", r.HostUUID, hostUUID)
			}
		}
	}
	if !found {
		t.Errorf("the log query does not return transaction %s", id)
	}
}

// HostConfig.HostUUID reaches the stored record on every path that runs a
// transaction for a host: Remediate, Plan then Execute, and
// RemediateWithProgress. FleetID is recorded beside it, unchanged.
//
// @spec pkg-held-host-integration
// @ac AC-25
func TestAHostUUIDIsRecordedOnEveryPath(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-25")
	const hostUUID = "kn-host-uuid-a"
	config := targetHostConfig(targetHostA, nil)
	config.HostUUID = hostUUID
	t.Run("Remediate", func(t *testing.T) {
		host := newTargetHost(t, targetHostA)
		svc := newTargetService(t, newTargetFleet(t, host))
		drain := subscribeAll(t, svc)
		res, err := svc.Remediate(context.Background(), config, []*api.Rule{targetForwardRule("kn-forward")})
		txn := onlyTransaction(t, res, err)
		requireStamped(t, svc, txn, drain(), targetHostA, targetFleetID)
		requireHostUUID(t, svc, txn.TransactionID, hostUUID)
	})
	t.Run("Plan then Execute", func(t *testing.T) {
		host := newTargetHost(t, targetHostA)
		svc := newTargetService(t, newTargetFleet(t, host))
		drain := subscribeAll(t, svc)
		_, _, res := planAndExecute(t, svc, config, nil)
		requireStamped(t, svc, *res, drain(), targetHostA, targetFleetID)
		requireHostUUID(t, svc, res.TransactionID, hostUUID)
	})
	t.Run("RemediateWithProgress", func(t *testing.T) {
		installTargetSSH(t, targetHostA)
		svc, err := DefaultWithEngineOptions(context.Background(), filepath.Join(t.TempDir(), "results.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = svc.Close() })
		drain := subscribeAll(t, svc)
		res, err := svc.RemediateWithProgress(context.Background(), config, []*api.Rule{targetForwardRule("kn-forward")}, nil)
		txn := onlyTransaction(t, res, err)
		requireStamped(t, svc, txn, drain(), targetHostA, targetFleetID)
		requireHostUUID(t, svc, txn.TransactionID, hostUUID)
	})
}

// Through the library, as an embedding caller runs it: a run canceled
// mid-apply leaves its transaction unfinished, and its journal entry
// carries the host's HostUUID. New work under another host name with the
// same HostUUID is refused as a hold by host id, naming the holder, the host
// and the HostUUID it recorded, and printing a recover command for the
// recorded host, the name recovery finds the holder under. Work under
// another name that shares only the FleetID, with another HostUUID or none,
// is admitted: FleetID is fleet membership, not a host's identity.
//
// @spec pkg-held-host-integration
// @ac AC-26
func TestAHostUUIDHoldsItsHostUnderAnotherName(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-26")
	root := t.TempDir()
	path := filepath.Join(root, "target")
	if err := os.WriteFile(path, []byte("before\n"), 0600); err != nil {
		t.Fatal(err)
	}
	h := &libraryCanceledFile{path: path}
	reg := handler.NewRegistry()
	reg.Register(h)
	tf := &fakeFactory{results: map[string]api.CommandResult{check.SysctlReadCommand("net.ipv4.ip_forward"): {Stdout: "1"}}}
	svc, err := DefaultWithTransportFactory(context.Background(), filepath.Join(root, "remediation.db"), tf, engine.WithRegistry(reg))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	rule := &api.Rule{ID: "library-canceled", Transactional: true, Implementations: []api.Implementation{{Default: true, Check: api.Check{Method: "sysctl_value", Params: api.Params{"key": "net.ipv4.ip_forward", "expected": "0"}}, Remediation: api.Remediation{Mechanism: h.Name()}}}}
	// run remediates host, canceling its context mid-apply, and returns
	// its one transaction.
	run := func(host api.HostConfig) api.TransactionResult {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		h.cancel = cancel
		res, err := svc.Remediate(ctx, host, []*api.Rule{rule})
		// A run canceled during its only rule returns the context's error
		// with the result; a run the hold refuses keeps a live context and
		// a nil error.
		if err != ctx.Err() || res == nil || len(res.Transactions) != 1 {
			t.Fatalf("run on %s: %+v %v", host.Hostname, res, err)
		}
		return res.Transactions[0]
	}

	holder := run(api.HostConfig{Hostname: "10.0.0.7", FleetID: "kn-fleet", HostUUID: "kn-uuid-7"}).TransactionID
	entry, err := svc.store.LoadJournalEntry(context.Background(), holder)
	if err != nil || entry.HostUUID != "kn-uuid-7" {
		t.Fatalf("the interrupted entry does not carry its HostUUID: %+v, %v", entry, err)
	}

	moved := run(api.HostConfig{Hostname: "10.0.0.8", FleetID: "kn-fleet", HostUUID: "kn-uuid-7"})
	var held *api.HostHeldError
	if moved.Status != api.StatusErrored || !moved.HostUnchanged || !errors.As(moved.Error, &held) {
		t.Fatalf("work under the new name with the same HostUUID was not refused as a hold: %+v", moved)
	}
	if held.Kind != api.HoldUnfinished || len(held.Holders) != 1 || held.Holders[0] != (api.HostHolder{TransactionID: holder, Host: "10.0.0.7", HostUUID: "kn-uuid-7"}) {
		t.Fatalf("hold: %+v", held)
	}
	for _, want := range []string{holder.String(), `held by host id "kn-uuid-7"`, `it recorded host "10.0.0.7"`, "recover --host 10.0.0.7 --txn " + holder.String()} {
		if !strings.Contains(moved.Error.Error(), want) {
			t.Fatalf("the refusal does not say %q: %v", want, moved.Error)
		}
	}
	// The printed recover command names the recorded host, under which
	// recovery finds the holder, not the caller's new name.
	if strings.Contains(moved.Error.Error(), "--host 10.0.0.8") {
		t.Fatalf("the refusal routes recovery to the caller's new name: %v", moved.Error)
	}

	for i, host := range []api.HostConfig{
		{Hostname: "10.0.0.9", FleetID: "kn-fleet", HostUUID: "kn-uuid-9"},
		{Hostname: "10.0.0.10", FleetID: "kn-fleet"},
	} {
		r := run(host)
		if errors.Is(r.Error, api.ErrHostHeld) {
			t.Fatalf("host %d, sharing only the FleetID, was refused as held: %v", i, r.Error)
		}
		got, err := svc.store.LoadJournalEntry(context.Background(), r.TransactionID)
		if err != nil || got.HostID != host.Hostname || got.HostUUID != host.HostUUID {
			t.Fatalf("host %d, sharing only the FleetID, was not admitted to PREPARE: %+v, %v, %+v", i, r, err, got)
		}
	}
}
