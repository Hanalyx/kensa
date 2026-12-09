package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

// The history text listing names a transaction whose agent deadman legs an
// acknowledgment released on a changed boot id, with the recorded reason; a
// finished transaction keeps its status: the legs may have run, and nothing
// says they did or that the host was restored. The JSON listing is unchanged.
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
	const reason = "the deadman legs held by the kensa agent process were released by an acknowledgment because they can no longer fire: the target's boot id was a when they were armed and b at the acknowledgment; they may have run before the boot id changed, so this records no restoration"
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
	head := "agent deadman legs released on a changed boot id (the release restored nothing; they may have run, so check the host with kensa check):"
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

// An interrupted entry whose agent deadman legs an acknowledgment releases
// after a reboot resumes its recovery, which records its own outcome. The
// history note says the release restored nothing, and the table shows the
// outcome the recovery recorded, not a kept status.
//
// @spec recovery-replay
// @ac AC-23
func TestHistoryNotesAgentLegsReleasedForAnInterruptedEntry(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-23")
	ctx := context.Background()
	dbPath, paths, ids, _ := interruptedFixture(t, []*api.TargetIdentity{cliFixtureIdentity()}, false)
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	// No real boot id is the all-ones one, so the target reports another.
	const armed = "11111111-1111-4111-8111-111111111111"
	if err := s.RecordDeadman(ctx, ids[0], []store.DeadmanLeg{{Scheduler: "agent", JobID: ids[0].String(), BootID: armed}}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	installFakeAgent(t)
	var rerr error
	stderr := captureStderr(t, func() {
		rerr = runRecover(ctx, dbPath, []string{"--host", "fixture.invalid", "--user", "fixture", "--txn", ids[0].String(), "--acknowledge-quiescence"})
	})
	if rerr != nil || !strings.Contains(stderr, "can no longer fire") || !strings.Contains(stderr, armed) {
		t.Fatalf("the acknowledgment did not release the agent legs: %v\n%s", rerr, stderr)
	}
	if b, _ := os.ReadFile(paths[0]); string(b) != "before-0\n" {
		t.Fatalf("the interrupted entry's recovery did not resume: %q", b)
	}
	code, out, errOut := runCLICapture(t, "--db", dbPath, "history")
	if code != 0 {
		t.Fatalf("history exited %d: %s", code, errOut)
	}
	head := "agent deadman legs released on a changed boot id (the release restored nothing; they may have run, so check the host with kensa check):"
	i := strings.Index(out, head)
	if i < 0 || !strings.Contains(out[i:], ids[0].String()) {
		t.Fatalf("the note does not name the released interrupted entry:\n%s", out)
	}
	if strings.Contains(out, "status kept") || !strings.Contains(out[:i], "recovered") {
		t.Fatalf("the listing does not show the recovery's own outcome:\n%s", out)
	}
}
