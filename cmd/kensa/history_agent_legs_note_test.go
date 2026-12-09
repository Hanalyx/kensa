package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

// The history text listing names a transaction whose agent deadman legs an
// acknowledgment released after a reboot, with the recorded reason, and
// keeps its status: the legs may have run, and nothing says they did or
// that the host was restored. The JSON listing is unchanged.
//
// @spec recovery-replay
// @ac AC-23
func TestHistoryNotesAgentLegsReleasedAfterAReboot(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-23")
	ctx := context.Background()
	dbPath, _, ids, _ := committedFixture(t, []*api.TargetIdentity{cliFixtureIdentity(), cliFixtureIdentity()}, false)
	corrupt(t, dbPath, `UPDATE transaction_resolution SET resolved=0 WHERE txn_id=?`, ids[0].String())
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	const reason = "the deadman legs held by the kensa agent process were released by an acknowledgment because they can no longer fire: the target's boot id was a when they were armed and b at the acknowledgment; they may have run before or during that reboot, so this records no restoration"
	if err := s.RecordDeadman(ctx, ids[0], []store.DeadmanLeg{{Scheduler: "agent", JobID: ids[0].String(), BootID: "a"}}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := s.AcknowledgeQuiescenceNoted(ctx, ids[0], "fixture.invalid", false, reason); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runCLICapture(t, "--db", dbPath, "history")
	if code != 0 {
		t.Fatalf("history exited %d: %s", code, errOut)
	}
	head := "agent deadman legs released after a reboot (status kept; they may have run, so check the host with kensa check):"
	i := strings.Index(out, head)
	if i < 0 || !strings.Contains(out[i:], "  "+ids[0].String()+"  "+reason) || strings.Contains(out[i:], ids[1].String()) {
		t.Fatalf("the note does not name exactly the released transaction with its reason:\n%s", out)
	}
	for _, claim := range []string{" ran ", "were restored", "did not run"} {
		if strings.Contains(out[i:], claim) {
			t.Fatalf("the note claims %q:\n%s", claim, out)
		}
	}
	if !strings.Contains(out[:i], "committed") || strings.Contains(out[:i], "rolled_back") {
		t.Fatalf("the table no longer reads committed for the released transaction:\n%s", out)
	}
	code, js, _ := runCLICapture(t, "--db", dbPath, "history", "--format", "json")
	if code != 0 || strings.Contains(js, "agent deadman legs released") || strings.Contains(js, "may have run") {
		t.Fatalf("the JSON listing changed: %d\n%s", code, js)
	}
}
