package main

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

// A session recorded before transactions carried a target identity cannot
// be rolled back as a session: rollback --start checks every transaction
// and accepts no token, so it refuses before any inverse. On a machine with
// Kensa's instance marker its refusal lists one rollback --txn command per
// transaction, newest first, each refused transaction's command carrying
// its own token. On a machine without the marker it lists, in agent mode,
// only the newest transaction's command, then the --start command to run
// again after it; without the agent it lists every command. Followed
// literally, as printed, the output restores the session's pre-state:
// without the agent, every transaction from one listing; in agent mode, the
// first command writes the marker and the next --start lists the rest.
//
// @spec target-identity
// @ac AC-04
// @ac AC-15
func TestCLIRollbackStartRefusesASessionRecordedWithoutIdentity(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-04\n// @ac AC-15")
	ctx := context.Background()

	t.Run("marked machine", func(t *testing.T) {
		// The middle transaction recorded the identity this stand-in answers
		// with; the other two recorded none.
		dbPath, paths, ids, sessID := committedFixture(t, []*api.TargetIdentity{nil, cliFixtureIdentity(), nil}, true)
		var err error
		stderr := captureStderr(t, func() {
			err = runRollback(ctx, dbPath, []string{"--start", sessID.String(), "--host", "fixture.invalid", "--user", "fixture", "--quiet"})
		})
		if err == nil || !strings.Contains(err.Error(), "2 of 3 transaction(s) in the session failed the target-identity check") ||
			!strings.Contains(err.Error(), "run the commands listed above one at a time, in the order shown") {
			t.Fatalf("a session recorded without identity was not refused with its commands: %v\n%s", err, stderr)
		}
		expectFiles(t, paths, "changed")
		for _, st := range statuses(t, dbPath, ids) {
			if st != api.StatusCommitted {
				t.Fatalf("store changed by a refused session: %v", st)
			}
		}
		// The listed commands: one per transaction, newest first, a token
		// exactly on the two that were refused.
		commands := printedCommands(t, stderr, dbPath)
		if len(commands) != 3 || !strings.Contains(stderr, "to roll back this session one transaction at a time, newest first") {
			t.Fatalf("want 3 listed commands, got %d:\n%s", len(commands), stderr)
		}
		for k, want := range []int{2, 1, 0} {
			line := strings.Join(commands[k], " ")
			if !strings.Contains(line, " --txn "+ids[want].String()) {
				t.Fatalf("command %d is not for transaction %d (newest first):\n%s", k, want, stderr)
			}
			if refused := want != 1; refused != strings.Contains(line, " --accept-target ") {
				t.Fatalf("command %d carries a token %v, want %v: %s", k, !refused, refused, line)
			}
		}
		if rounds := followSession(t, ctx, dbPath, sessID, ids, func() bool { return true }); len(rounds) != 1 || rounds[0] != 3 {
			t.Fatalf("want one listing of 3 commands, got %v", rounds)
		}
		expectFiles(t, paths, "before")
	})

	t.Run("unmarked machine without the agent", func(t *testing.T) {
		dbPath, paths, ids, sessID := committedFixture(t, []*api.TargetIdentity{nil, nil, nil}, true)
		dir := filepath.Dir(dbPath)
		a := newMarkRoute(t, dir, "a", unmarkedFixture())
		a.exec = true
		installMarkRoutes(t, dir, a, a)
		t.Setenv("KENSA_NO_AGENT", "1")
		marked := func() bool { return a.markerValue(t) != "" }
		if rounds := followSession(t, ctx, dbPath, sessID, ids, marked); len(rounds) != 1 || rounds[0] != 3 {
			t.Fatalf("want one listing of all three commands, got %v", rounds)
		}
		unmarkedUntouched(t, a)
		expectFiles(t, paths, "before")
	})

	t.Run("unmarked machine in agent mode", func(t *testing.T) {
		dbPath, paths, ids, sessID := committedFixture(t, []*api.TargetIdentity{nil, nil, nil}, true)
		dir := filepath.Dir(dbPath)
		a := newMarkRoute(t, dir, "a", unmarkedFixture())
		installMarkRoutes(t, dir, a, a)
		agent := installFakeAgent(t)
		marked := func() bool { return a.markerValue(t) != "" }
		if rounds := followSession(t, ctx, dbPath, sessID, ids, marked); len(rounds) != 2 || rounds[0] != 1 || rounds[1] != 2 {
			t.Fatalf("want one command, then the other two once the machine is marked, got %v", rounds)
		}
		markedOnce(t, a)
		noCommands(t, a.commands)
		if _, rollbacks := agent.counts(); rollbacks != 3 {
			t.Fatalf("want 3 restores through the agent, got %d", rollbacks)
		}
		expectFiles(t, paths, "before")
	})

	dbPath, _, ids, _ := committedFixture(t, []*api.TargetIdentity{nil, nil}, false)
	var err error
	// A token is bound to its transaction: the newest one's token does not
	// roll back the oldest.
	args := func(i int) []string {
		return []string{"--txn", ids[i].String(), "--host", "fixture.invalid", "--user", "fixture", "--quiet"}
	}
	var tie *api.TargetIdentityError
	_ = captureStderr(t, func() { err = runRollback(ctx, dbPath, args(1)) })
	if !errors.As(err, &tie) || tie.Token == "" {
		t.Fatalf("no token: %v", err)
	}
	_ = captureStderr(t, func() { err = runRollback(ctx, dbPath, append(args(0), "--accept-target="+tie.Token)) })
	if !errors.Is(err, api.ErrTargetUnverified) {
		t.Fatalf("another transaction's token was accepted: %v", err)
	}
}

// followSession runs kensa rollback --start for the session, then every
// command its refusal prints, in the order printed; a printed --start is
// run in its turn and its own output followed the same way. It checks each
// listing against the print rule for the machine's marker state when it was
// printed (a single remaining transaction prints only its own command), and
// returns how many rollback --txn commands each listing held.
func followSession(t *testing.T, ctx context.Context, dbPath string, sessID uuid.UUID, ids []uuid.UUID, marked func() bool) []int {
	t.Helper()
	queue := [][]string{{"rollback", "--start", sessID.String(), "--host", "fixture.invalid", "--user", "fixture"}}
	var rounds []int
	for steps := 0; len(queue) > 0; steps++ {
		if steps > 20 {
			t.Fatal("the printed output did not lead to an end")
		}
		words := queue[0]
		queue = queue[1:]
		wasMarked := marked()
		committed := 0
		for _, st := range statuses(t, dbPath, ids) {
			if st == api.StatusCommitted {
				committed++
			}
		}
		err, out := runPrinted(t, ctx, dbPath, words)
		if !strings.Contains(" "+strings.Join(words, " ")+" ", " --start ") {
			if err != nil {
				t.Fatalf("printed command %v failed: %v\n%s", words, err, out)
			}
			continue
		}
		if err == nil {
			continue
		}
		commands := printedCommands(t, out, dbPath)
		txns, starts := 0, 0
		for _, c := range commands {
			switch line := " " + strings.Join(c, " ") + " "; {
			case strings.Contains(line, " --txn "):
				txns++
			case strings.Contains(line, " --start "):
				starts++
			}
		}
		if committed == 1 {
			// One transaction left: its refusal prints its own command,
			// and there is nothing to list after it.
			if txns != 1 || starts != 0 {
				t.Fatalf("the last transaction's refusal must print its one command: %v\n%s", err, out)
			}
		} else if wasMarked || os.Getenv("KENSA_NO_AGENT") == "1" {
			// Without the agent no marker is written, so no command
			// changes the other tokens: every command is listed.
			if txns != committed || starts != 0 || !strings.Contains(err.Error(), "run the commands listed above one at a time, in the order shown") {
				t.Fatalf("a marked machine must list all %d commands and no --start: %v\n%s", committed, err, out)
			}
		} else if txns != 1 || starts != 1 || !strings.Contains(out, "in agent mode that command can write Kensa's instance marker first") || commands[1][1] != "--start" || commands[1][2] != sessID.String() ||
			!strings.Contains(err.Error(), "run the command listed above, then the kensa rollback --start command after it again") {
			t.Fatalf("an unmarked machine must list one command, then the --start command: %v\n%s", err, out)
		}
		rounds = append(rounds, txns)
		queue = append(commands, queue...)
	}
	return rounds
}
