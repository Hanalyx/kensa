package main

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/targetid"
)

// malformedMarkerTarget answers every identity probe as a machine whose
// instance marker holds no valid instance id.
type malformedMarkerTarget struct{ runs int }

func (m *malformedMarkerTarget) Run(context.Context, string) (*api.CommandResult, error) {
	m.runs++
	return &api.CommandResult{Stdout: "instance_id=not-a-uuid\nmachine_id=d3b07384d113edec49eaa6238ad5ff00\nhostkey=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5\n" + targetid.Sentinel + "\n"}, nil
}
func (m *malformedMarkerTarget) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (m *malformedMarkerTarget) Get(context.Context, string, string) error              { return nil }
func (m *malformedMarkerTarget) ControlChannelSensitive() bool                          { return false }
func (m *malformedMarkerTarget) Close() error                                           { return nil }

// A token that accepts a machine whose marker is malformed binds it by
// machine, as one that cannot hold the marker, and a later failure says the
// marker is present and was left unchanged, never that the write may have
// created it.
//
// @spec target-identity
// @ac AC-21
func TestAcceptedTokenOnAMalformedMarkerSaysItWasLeftUnchanged(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-21")
	ctx := context.Background()
	tr := &malformedMarkerTarget{}
	outcome, observed, err := targetid.Probe(ctx, tr, false)
	if err != nil || outcome != targetid.Observed || observed.InstanceID != "" {
		t.Fatalf("the read did not observe an unmarked machine: %v %v %+v", outcome, err, observed)
	}
	txn := uuid.New()
	refusal := targetid.Compare(txn, nil, outcome, observed)
	if refusal == nil || refusal.Token == "" {
		t.Fatalf("no token for a transaction that recorded no identity: %+v", refusal)
	}
	got, err := markAcceptedTarget(ctx, tr, txn, nil, outcome, observed, refusal.Token, func(*api.TargetIdentity) error { return nil })
	if err != nil || !got.byMachine || !got.malformed || got.written {
		t.Fatalf("a malformed marker was not bound by machine and named malformed: %+v %v", got, err)
	}
	msg := got.note(errors.New("later failure")).Error()
	if !strings.Contains(msg, "is present but does not hold a valid instance id, and Kensa left it unchanged") || strings.Contains(msg, "may have created") {
		t.Fatalf("the note does not say the malformed marker was left unchanged: %s", msg)
	}
	// A machine that cannot hold the marker for another reason keeps the
	// note that the write may have created it.
	other := acceptedTarget{byMachine: true, observed: observed}
	if msg := other.note(errors.New("later failure")).Error(); !strings.Contains(msg, "may have created it, its directory or a temporary /var/lib/kensa/.instance-id.* file") {
		t.Fatalf("the cannot-hold note changed: %s", msg)
	}
}
