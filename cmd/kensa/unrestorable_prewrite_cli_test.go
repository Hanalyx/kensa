package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// rollback --txn with a token that accepts an unmarked machine, under a
// newer change no rollback restores: without --accept-unrestorable it is
// refused before the marker is written, the agent is started or the store
// changes; with --accept-unrestorable naming that change, the pre-write
// check sees the acceptance, so the marker is written once and the rollback
// restores the file and is reported partial.
//
// @spec target-identity
// @ac AC-30
func TestCLIAcceptedTokenUnderAnUnrestorableNewerChange(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-30")
	ctx := context.Background()
	setup := func(t *testing.T) (dbPath string, paths []string, target, newer string, a *markRoute, agent *fakeAgent) {
		dbPath, paths, ids, _ := committedFixture(t, []*api.TargetIdentity{nil}, false)
		n := commandExecOn(t, dbPath, "fixture.invalid")
		dir := filepath.Dir(dbPath)
		a = newMarkRoute(t, dir, "a", unmarkedFixture())
		installMarkRoutes(t, dir, a, a)
		agent = installFakeAgent(t)
		return dbPath, paths, ids[0].String(), n.String(), a, agent
	}

	t.Run("not accepted: refused before the marker write", func(t *testing.T) {
		dbPath, paths, target, newer, a, agent := setup(t)
		before := storeRows(t, dbPath)
		args := []string{"rollback", "--txn", target, "--host", "fixture.invalid", "--user", "fixture", "--accept-target", tokenFor(uuid.MustParse(target), unmarkedFixture())}
		out, err := runPrinted(ctx, t, dbPath, args)
		if err == nil || !strings.Contains(err.Error()+out, "--accept-unrestorable="+newer) {
			t.Fatalf("want a refusal naming --accept-unrestorable=%s: %v\n%s", newer, err, out)
		}
		unmarkedUntouched(t, a)
		noCommands(t, a.commands)
		if opened, _ := agent.counts(); opened != 0 {
			t.Fatal("the agent was started")
		}
		expectFiles(t, paths, "changed")
		if after := storeRows(t, dbPath); after != before {
			t.Fatalf("the refusal changed the store:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})

	t.Run("accepted: the marker is written and the rollback is partial", func(t *testing.T) {
		dbPath, paths, target, newer, a, agent := setup(t)
		args := []string{"rollback", "--txn", target, "--host", "fixture.invalid", "--user", "fixture",
			"--accept-target", tokenFor(uuid.MustParse(target), unmarkedFixture()), "--accept-unrestorable=" + newer}
		out, err := runPrinted(ctx, t, dbPath, args)
		if err == nil || !strings.Contains(err.Error(), "rollback incomplete") || !strings.Contains(err.Error(), newer) {
			t.Fatalf("want the accepted rollback reported partial, naming %s: %v\n%s", newer, err, out)
		}
		markedOnce(t, a)
		if opened, rollbacks := agent.counts(); opened != 1 || rollbacks != 1 {
			t.Fatalf("want the agent opened once and one restore through it, got %d and %d", opened, rollbacks)
		}
		noCommands(t, a.commands)
		expectFiles(t, paths, "before")
	})
}
