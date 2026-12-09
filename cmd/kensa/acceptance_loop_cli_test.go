package main

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// advisedRun matches the rollback command an unrestorable-newer refusal
// advises, which runs with the same connection flags.
var advisedRun = regexp.MustCompile(`run: (kensa .*?) with the same connection flags`)

// nextPrinted is the command a refused rollback tells the operator to run
// next, as words starting with the verb: the first command printed under a
// target-identity refusal, or the command an unrestorable-newer refusal
// advises, with the connection flags conn added.
func nextPrinted(t *testing.T, out string, err error, dbPath string, conn []string) []string {
	t.Helper()
	if cmds := printedCommands(t, out, dbPath); len(cmds) > 0 {
		return cmds[0]
	}
	m := advisedRun.FindStringSubmatch(err.Error())
	if m == nil {
		t.Fatalf("the refusal names no command to run next: %v\n%s", err, out)
	}
	words := strings.Fields(m[1])[1:]
	if len(words) >= 2 && words[0] == "--db" {
		if words[1] != dbPath {
			t.Fatalf("the advised command names another store: %s", m[1])
		}
		words = words[2:]
	}
	return append(words, conn...)
}

// followPrinted runs first, then each command its refusal prints, verbatim,
// until one runs the rollback (it succeeds, or it ran and is reported
// partial), and returns that command and the number of printed commands it
// took. It fails after more than limit printed commands.
func followPrinted(ctx context.Context, t *testing.T, dbPath string, first, conn []string, limit int) ([]string, int) {
	t.Helper()
	args := first
	for steps := 0; ; steps++ {
		out, err := runPrinted(ctx, t, dbPath, args)
		if err == nil || strings.Contains(err.Error(), "rollback incomplete") {
			return args, steps
		}
		if steps == limit {
			t.Fatalf("after %d printed commands the rollback is still refused; last command %v: %v\n%s", steps, args, err, out)
		}
		args = nextPrinted(t, out, err, dbPath, conn)
	}
}

func hasFlag(words []string, prefix string) bool {
	for _, w := range words {
		if strings.HasPrefix(w, prefix) {
			return true
		}
	}
	return false
}

// A transaction recorded without identity, on a machine without Kensa's
// instance marker, under a newer change no rollback restores, needs two
// acceptances: --accept-target and --accept-unrestorable. Each refusal's
// printed command keeps the acceptance already given, so the printed
// commands, run verbatim from the first refusal, reach the rollback in at
// most two steps (one when --accept-unrestorable came first), and the
// command that runs it carries both. For a session,
// the first transaction's printed command reaches its rollback the same way.
//
// @spec target-identity
// @ac AC-30
func TestCLIThePrintedCommandsKeepBothAcceptances(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-30")
	ctx := context.Background()
	conn := []string{"--host", "fixture.invalid", "--user", "fixture"}
	setup := func(t *testing.T, session bool) (dbPath string, paths []string, ids []uuid.UUID, sessID uuid.UUID, newer uuid.UUID, a *markRoute) {
		dbPath, paths, ids, sessID = committedFixture(t, []*api.TargetIdentity{nil}, session)
		newer = commandExecOn(t, dbPath, "fixture.invalid")
		dir := filepath.Dir(dbPath)
		a = newMarkRoute(t, dir, "a", unmarkedFixture())
		installMarkRoutes(t, dir, a, a)
		installFakeAgent(t)
		return dbPath, paths, ids, sessID, newer, a
	}
	check := func(t *testing.T, last []string, steps int, paths []string, a *markRoute) {
		t.Helper()
		if !hasFlag(last, "--accept-target") || !hasFlag(last, "--accept-unrestorable=") {
			t.Fatalf("the command that ran the rollback lacks an acceptance (%d steps): %v", steps, last)
		}
		markedOnce(t, a)
		expectFiles(t, paths, "before")
	}

	for _, tc := range []struct {
		name  string
		limit int
		first func(target, newer uuid.UUID) []string
	}{
		{"--txn with no acceptance", 2, func(target, newer uuid.UUID) []string {
			return append([]string{"rollback", "--txn", target.String()}, conn...)
		}},
		// The identity refusal's command keeps --accept-unrestorable, so
		// it runs the rollback.
		{"--txn with --accept-unrestorable", 1, func(target, newer uuid.UUID) []string {
			return append([]string{"rollback", "--txn", target.String(), "--accept-unrestorable=" + newer.String()}, conn...)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dbPath, paths, ids, _, newer, a := setup(t, false)
			last, steps := followPrinted(ctx, t, dbPath, tc.first(ids[0], newer), conn, tc.limit)
			check(t, last, steps, paths, a)
		})
	}
	t.Run("--start with --accept-unrestorable", func(t *testing.T) {
		dbPath, paths, _, sessID, newer, a := setup(t, true)
		first := append([]string{"rollback", "--start", sessID.String(), "--accept-unrestorable=" + newer.String()}, conn...)
		last, steps := followPrinted(ctx, t, dbPath, first, conn, 2)
		check(t, last, steps, paths, a)
	})
}
