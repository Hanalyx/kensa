package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

var (
	clearRecorded = &api.TargetIdentity{InstanceID: "11111111-1111-4111-8111-111111111111", MachineID: "aaaa", HostKeysSHA256: "keys-a"}
	clearOther    = &api.TargetIdentity{InstanceID: "22222222-2222-4222-8222-222222222222", MachineID: "bbbb", HostKeysSHA256: "keys-b"}
	clearThird    = &api.TargetIdentity{InstanceID: "33333333-3333-4333-8333-333333333333", MachineID: "cccc", HostKeysSHA256: "keys-c"}
)

// openRecorded prepares an interrupted entry on host that recorded
// clearRecorded.
func openRecorded(t *testing.T, s *SQLite, host string) uuid.UUID {
	t.Helper()
	entry := admissionEntry(host)
	entry.TargetIdentity = clearRecorded
	if err := s.PrepareTransaction(context.Background(), entry, nil); err != nil {
		t.Fatal(err)
	}
	return entry.TxnID
}

func clearanceColumn(t *testing.T, s *SQLite, id uuid.UUID) *string {
	t.Helper()
	var v *string
	if err := s.db.QueryRow(`SELECT identity_clearance_json FROM transaction_resolution WHERE txn_id=?`, id.String()).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// A clearance is recorded only for an unfinished transaction under its own
// host, and only with an observed identity that carries a marker. It
// admits, under the write lock, a PREPARE that records the cleared machine
// and no other, and an acknowledgment drops it.
//
// @spec target-identity
// @ac AC-22
// @spec transaction-log
// @ac AC-22
func TestGateClearanceAdmitsOnlyTheClearedMachine(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	t.Log("// @spec transaction-log\n// @ac AC-22")
	ctx := context.Background()
	s := admissionStore(t)
	id := openRecorded(t, s, "h")

	// Refusals write nothing.
	finished := admissionOutcome(t, s, "other", api.StatusCommitted, Resolution{Resolved: true, Pending: []int{}})
	for name, call := range map[string]func() error{
		"unknown transaction": func() error { return s.RecordGateClearance(ctx, uuid.New(), "h", clearOther) },
		"finished":            func() error { return s.RecordGateClearance(ctx, finished, "other", clearOther) },
		"another host":        func() error { return s.RecordGateClearance(ctx, id, "elsewhere", clearOther) },
		"no observation":      func() error { return s.RecordGateClearance(ctx, id, "h", nil) },
		"no marker": func() error {
			return s.RecordGateClearance(ctx, id, "h", &api.TargetIdentity{MachineID: "bbbb", HostKeysSHA256: "keys-b"})
		},
	} {
		if err := call(); err == nil {
			t.Fatalf("%s: a clearance was recorded", name)
		}
	}
	if v := clearanceColumn(t, s, id); v != nil {
		t.Fatalf("a refused clearance wrote %q", *v)
	}

	if err := s.RecordGateClearance(ctx, id, "h", clearOther); err != nil {
		t.Fatal(err)
	}
	m, err := s.LoadResolution(ctx, id)
	if err != nil || m == nil || m.GateClearance == nil || *m.GateClearance.Observed != *clearOther || m.GateClearance.At.IsZero() || m.Resolved {
		t.Fatalf("clearance record: %+v %v", m, err)
	}
	found, err := s.UnfinishedOn(ctx, HostNames("h"), uuid.Nil)
	if err != nil || len(found) != 1 || found[0].Clearance == nil || found[0].Recorded == nil || *found[0].Recorded != *clearRecorded {
		t.Fatalf("the cleared transaction is no longer unfinished, or lost its identities: %+v %v", found, err)
	}

	prepare := func(observed *api.TargetIdentity) error {
		entry := admissionEntry("h")
		entry.TargetIdentity = observed
		return s.PrepareAdmitted(ctx, entry, nil, HostNames("h"))
	}
	for name, observed := range map[string]*api.TargetIdentity{"the recorded machine": clearRecorded, "a third machine": clearThird, "no identity": nil} {
		var ue *UnfinishedError
		if err := prepare(observed); !errors.As(err, &ue) || len(ue.Unfinished) != 1 || ue.Unfinished[0].TransactionID != id {
			t.Fatalf("%s was admitted beside the cleared transaction: %v", name, err)
		}
	}
	// The marker is part of the match: the cleared machine-id and host keys
	// with another marker are not the cleared machine. Checked before the
	// cleared machine's own PREPARE, which leaves an entry of its own.
	remarked := *clearOther
	remarked.InstanceID = "44444444-4444-4444-8444-444444444444"
	var ue *UnfinishedError
	if err := prepare(&remarked); !errors.As(err, &ue) || len(ue.Unfinished) != 1 || ue.Unfinished[0].TransactionID != id {
		t.Fatalf("a target with the cleared machine-id and host keys but another marker was not refused by the cleared transaction: %v", err)
	}
	if err := prepare(clearOther); err != nil {
		t.Fatalf("the cleared machine was refused: %v", err)
	}

	// A clearance never admits a machine that cannot be told apart from the
	// recorded one, even when the clearance itself names it.
	twin := openRecorded(t, s, "t")
	twinID := &api.TargetIdentity{InstanceID: "55555555-5555-4555-8555-555555555555", MachineID: clearRecorded.MachineID, HostKeysSHA256: clearRecorded.HostKeysSHA256}
	if err := s.RecordGateClearance(ctx, twin, "t", twinID); err != nil {
		t.Fatal(err)
	}
	entry := admissionEntry("t")
	entry.TargetIdentity = twinID
	if err := s.PrepareAdmitted(ctx, entry, nil, HostNames("t")); err == nil {
		t.Fatal("a clearance admitted a machine that cannot be told apart from the recorded one")
	}

	// An acknowledgment drops the clearance.
	legs := []DeadmanLeg{{Scheduler: "systemd-run", JobID: "kensa-rollback-x"}}
	other := openRecorded(t, s, "g")
	if err := s.RecordDeadman(ctx, other, legs, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordGateClearance(ctx, other, "g", clearOther); err != nil {
		t.Fatal(err)
	}
	if err := s.AcknowledgeQuiescence(ctx, other, "g"); err != nil {
		t.Fatal(err)
	}
	if v := clearanceColumn(t, s, other); v != nil {
		t.Fatalf("the acknowledgment kept the clearance %q", *v)
	}
}

// A damaged clearance never reads as none, nor as one that admits.
//
// @spec target-identity
// @ac AC-22
// @spec transaction-log
// @ac AC-23
func TestGateClearanceUndecodableFailsClosed(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	t.Log("// @spec transaction-log\n// @ac AC-23")
	ctx := context.Background()
	s := admissionStore(t)
	id := openRecorded(t, s, "h")
	for _, raw := range []string{`{`, `{"observed":null,"at":"2026-12-08T00:00:00Z"}`, `{"observed":{"instance_id":"x"}}`} {
		if _, err := s.db.Exec(`UPDATE transaction_resolution SET identity_clearance_json=? WHERE txn_id=?`, raw, id.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := s.UnfinishedOn(ctx, HostNames("h"), uuid.Nil); !errors.Is(err, ErrUndecodable) {
			t.Fatalf("%s: unfinished read: %v", raw, err)
		}
		if _, err := s.LoadResolution(ctx, id); !errors.Is(err, ErrUndecodable) {
			t.Fatalf("%s: resolution read: %v", raw, err)
		}
		entry := admissionEntry("h")
		entry.TargetIdentity = clearOther
		if err := s.PrepareAdmitted(ctx, entry, nil, HostNames("h")); !errors.Is(err, ErrUndecodable) {
			t.Fatalf("%s: a PREPARE beside a damaged clearance: %v", raw, err)
		}
	}
}

// A transaction holds one clearance: recording one on another machine
// replaces the earlier one, which then admits nothing.
//
// @spec target-identity
// @ac AC-22
func TestGateClearanceOnAnotherMachineReplacesTheEarlierOne(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	ctx := context.Background()
	s := admissionStore(t)
	id := openRecorded(t, s, "h")
	prepare := func(observed *api.TargetIdentity) error {
		entry := admissionEntry("h")
		entry.TargetIdentity = observed
		return s.PrepareAdmitted(ctx, entry, nil, HostNames("h"))
	}
	for _, cleared := range []*api.TargetIdentity{clearOther, clearThird} {
		if err := s.RecordGateClearance(ctx, id, "h", cleared); err != nil {
			t.Fatal(err)
		}
	}
	var ue *UnfinishedError
	if err := prepare(clearOther); !errors.As(err, &ue) {
		t.Fatalf("the machine cleared first is still admitted after a later clearance: %v", err)
	}
	if err := prepare(clearThird); err != nil {
		t.Fatalf("the machine cleared last is not admitted: %v", err)
	}
}
