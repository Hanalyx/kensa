package targetid

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// A machine-id that differs under the recorded marker names the recorded
// machine-id, and putting it back makes the same machine match again.
//
// @spec target-identity
// @ac AC-06
func TestMachineIDChangedRefusalNamesTheRecordedMachineID(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-06")
	marker := uuid.NewString()
	recorded := &api.TargetIdentity{InstanceID: marker, MachineID: "aaaa0000aaaa0000aaaa0000aaaa0000", HostKeysSHA256: "keys"}
	observed := &api.TargetIdentity{InstanceID: marker, MachineID: "bbbb0000bbbb0000bbbb0000bbbb0000", HostKeysSHA256: "keys"}
	id := uuid.New()
	refusal := Compare(id, recorded, Observed, observed)
	if refusal == nil || refusal.Class != api.TargetMismatch || refusal.Token != "" ||
		!strings.Contains(refusal.Reason, "the recorded machine with its machine-id changed") ||
		!strings.Contains(refusal.Reason, "put the recorded machine-id "+recorded.MachineID+" back in /etc/machine-id") {
		t.Fatalf("machine-id refusal: %+v", refusal)
	}
	restored := *observed
	restored.MachineID = recorded.MachineID
	if refusal := Compare(id, recorded, Observed, &restored); refusal != nil {
		t.Fatalf("the recorded machine with its machine-id put back is refused: %+v", refusal)
	}
}

// A missing or rewritten marker on a target that the other recorded parts
// cannot tell apart from the recorded machine is refused with the reason:
// the parts that match, the remedy for a cloned replacement, and the
// checks to run as root first.
//
// @spec target-identity
// @ac AC-22
func TestCannotTellApartRefusalSaysWhichPartsMatchAndTheRemedy(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	recorded := &api.TargetIdentity{InstanceID: uuid.NewString(), MachineID: "aaaa0000aaaa0000aaaa0000aaaa0000", HostKeysSHA256: "keys"}
	for name, observed := range map[string]*api.TargetIdentity{
		"marker absent":    {MachineID: recorded.MachineID, HostKeysSHA256: "other-keys"},
		"marker rewritten": {InstanceID: uuid.NewString(), MachineID: "cccc0000cccc0000cccc0000cccc0000", HostKeysSHA256: recorded.HostKeysSHA256},
	} {
		refusal := Compare(uuid.New(), recorded, Observed, observed)
		if refusal == nil || refusal.Class != api.TargetMismatch || refusal.Token != "" {
			t.Fatalf("%s: %+v", name, refusal)
		}
		for _, want := range []string{"cannot be told apart from the recorded machine", cloneRemedy, "check first, as root"} {
			if !strings.Contains(refusal.Reason, want) {
				t.Fatalf("%s: the refusal does not say %q: %q", name, want, refusal.Reason)
			}
		}
	}
}
