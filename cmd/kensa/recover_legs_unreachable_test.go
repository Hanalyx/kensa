package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/store"
)

// A finished transaction whose record names deadman legs is not cleared
// from the store alone: recovery connects to cancel the legs first. When
// the host cannot be reached, the command fails, says that nothing was
// acknowledged and that the gate stays, and leaves the record as it was.
//
// @spec recovery-replay
// @ac AC-23
func TestAcknowledgingRetainedLegsNeedsTheHost(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-23")
	dbPath, _, id := panelUnknownCLIFixture(t)
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	legs := []store.DeadmanLeg{{Scheduler: "at", JobID: "42", Marker: "/m"}}
	if err := st.RecordDeadman(ctx, id, legs, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(t.TempDir(), "network-probe")
	t.Setenv("KENSA_TEST_CLEARANCE_SSH_PROBE", probe)
	script := "#!/bin/sh\nprintf attempted > \"$KENSA_TEST_CLEARANCE_SSH_PROBE\"\nexit 255\n"
	if err := os.WriteFile(filepath.Join(filepath.Dir(dbPath), "ssh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}

	err = runRecover(ctx, dbPath, []string{"--txn", id.String(), "--acknowledge-quiescence"})
	if err == nil || !strings.Contains(err.Error(), "could not be reached") || !strings.Contains(err.Error(), "gate on the host stays") {
		t.Fatalf("an unreachable host did not refuse the acknowledgment as unreachable: %v", err)
	}
	if _, statErr := os.Stat(probe); statErr != nil {
		t.Fatalf("recovery cleared retained legs without connecting: %v", statErr)
	}
	st, err = store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	marker, err := st.LoadResolution(ctx, id)
	if err != nil || marker == nil || !marker.QuiescenceUnknown || len(marker.DeadmanLegs) != 1 {
		t.Fatalf("the record changed although the host was not reached: %+v %v", marker, err)
	}
}
