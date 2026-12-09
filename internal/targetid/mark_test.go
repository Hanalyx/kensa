package targetid

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// MarkAccepted writes the caller's marker on an unmarked target and returns
// the read after the write; it refuses a read that is not that marker on the
// same machine, and reports a target that cannot hold a marker as such, so
// the caller can bind by machine instead. Every failure says the write may
// have created the marker and that nothing was restored.
//
// @spec target-identity
// @ac AC-21
func TestMarkAcceptedWritesTheCallersMarkerOnce(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-21")
	ctx := context.Background()
	tr := newTarget(t)
	_, before, err := Probe(ctx, tr, false)
	if err != nil || before.InstanceID != "" {
		t.Fatalf("fixture: %+v %v", before, err)
	}
	newID := uuid.New()
	marked, err := MarkAccepted(ctx, tr, before, newID)
	if err != nil {
		t.Fatal(err)
	}
	want := *before
	want.InstanceID = newID.String()
	if *marked != want {
		t.Fatalf("marked observation %+v, want %+v", marked, want)
	}
	b, err := os.ReadFile(filepath.Join(tr.root, MarkerPath))
	if err != nil || strings.TrimSpace(string(b)) != newID.String() {
		t.Fatalf("marker on disk %q %v, want %s", b, err, newID)
	}
	tail := "the write may have created " + MarkerPath + ", its directory or a temporary " + MarkerDir + "/.instance-id.* file, and nothing was restored"

	// A second write with another id finds a marker it did not write.
	if _, err := MarkAccepted(ctx, tr, before, uuid.New()); err == nil || !strings.Contains(err.Error(), "found another marker") || !strings.HasSuffix(err.Error(), tail) {
		t.Fatalf("a marker written by someone else was accepted: %v", err)
	}
	if b2, _ := os.ReadFile(filepath.Join(tr.root, MarkerPath)); string(b2) != string(b) {
		t.Fatalf("an existing marker was rewritten: %q", b2)
	}

	// The machine changed between the read and the write.
	moved := newTarget(t)
	write(t, filepath.Join(moved.root, "etc/machine-id"), "99990000999900009999000099990000\n")
	if _, err := MarkAccepted(ctx, moved, before, uuid.New()); err == nil || !strings.Contains(err.Error(), "changed between the identity read") || !strings.HasSuffix(err.Error(), tail) {
		t.Fatalf("a changed machine was accepted: %v", err)
	}

	// A target that cannot hold a marker.
	full := newTarget(t)
	write(t, filepath.Join(full.root, "var/lib/kensa"), "not a directory\n")
	if _, err := MarkAccepted(ctx, full, before, uuid.New()); !errors.Is(err, ErrCannotHoldMarker) || !strings.HasSuffix(err.Error(), tail) {
		t.Fatalf("cannot-hold was not reported as such: %v", err)
	}

	// A transport failure.
	if _, err := MarkAccepted(ctx, fixedTransport{res: &api.CommandResult{ExitCode: 255}}, before, uuid.New()); err == nil || errors.Is(err, ErrCannotHoldMarker) || !strings.HasSuffix(err.Error(), tail) {
		t.Fatalf("a transport failure: %v", err)
	}

	// The input must be an unmarked observation.
	if _, err := MarkAccepted(ctx, tr, marked, uuid.New()); err == nil || !strings.Contains(err.Error(), "nothing was written") {
		t.Fatalf("a marked observation was written over: %v", err)
	}
}
