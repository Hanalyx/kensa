package engine

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/internal/store"
)

// The acknowledgment a retained-timer refusal offers can act: it always
// names a host, because the acknowledgment cancels the timers over a
// connection, and it names the connection flags.
//
// @spec engine-transaction
// @ac AC-49
func TestTheAcknowledgmentHintNamesAHostAndTheConnectionFlags(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49")
	id := uuid.New()
	legs := []store.DeadmanLeg{{Scheduler: "at", JobID: "42", Marker: "/m"}}
	named := describeRetained("kensa recover", store.RetainedDeadman{TransactionID: id, HostID: "web1", Legs: legs})
	if !strings.Contains(named, "kensa recover --host web1 --txn "+id.String()+" --acknowledge-quiescence, with the --user, --key and --sudo flags") {
		t.Fatalf("hint: %s", named)
	}
	empty := describeRetained("kensa recover", store.RetainedDeadman{TransactionID: id, Legs: legs})
	if !strings.Contains(empty, "kensa recover --host HOST --txn "+id.String()+" --acknowledge-quiescence, where HOST is the machine the transaction ran on") {
		t.Fatalf("an empty-host hint offers a command the CLI refuses: %s", empty)
	}
}
