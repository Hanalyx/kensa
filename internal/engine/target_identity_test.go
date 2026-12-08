package engine_test

import (
	"testing"

	"github.com/Hanalyx/kensa/internal/engine"
)

// The fake target reports host keys it could not read the way a real probe
// does, so fixtures built on it reach the unreadable-keys paths.
//
// @spec target-identity
// @ac AC-22
func TestFakeProbeReportsUnreadableHostKeys(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	id := engine.FakeTargetIdentity
	id.HostKeysSHA256, id.HostKeysUnreadable = "", true
	got := engine.FakeObservedIdentity(id)
	if got == nil || !got.HostKeysUnreadable || got.HostKeysSHA256 != "" || got.MachineID != id.MachineID {
		t.Fatalf("fake observation: %+v", got)
	}
	rec := engine.FakeObservedIdentity(engine.FakeTargetIdentity)
	if rec == nil || rec.HostKeysUnreadable || rec.HostKeysSHA256 == "" {
		t.Fatalf("fake complete read: %+v", rec)
	}
}
