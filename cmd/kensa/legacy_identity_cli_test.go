package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// A session recorded before transactions carried a target identity cannot
// be rolled back as a session: rollback --start checks every transaction
// and accepts no token, so it refuses before any inverse. Its refusal lists
// one rollback --txn command per transaction, newest first, each refused
// transaction's command carrying its own token. Run one at a time in that
// order, they restore the session's pre-state.
//
// @spec target-identity
// @ac AC-04
// @ac AC-15
func TestCLIRollbackStartRefusesASessionRecordedWithoutIdentity(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-04\n// @ac AC-15")
	ctx := context.Background()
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
	var commands [][]string
	listed := false
	for _, line := range strings.Split(stderr, "\n") {
		if strings.Contains(line, "to roll back this session one transaction at a time, newest first") {
			listed = true
			continue
		}
		if listed && strings.HasPrefix(line, "      kensa ") {
			commands = append(commands, strings.Fields(line))
		}
	}
	if len(commands) != 3 {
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

	// Follow them as printed, in order.
	for k, words := range commands {
		if words[0] != "kensa" {
			t.Fatalf("command %d: %v", k, words)
		}
		words = words[1:]
		if len(words) >= 2 && words[0] == "--db" {
			if words[1] != dbPath {
				t.Fatalf("command %d names another store: %v", k, words)
			}
			words = words[2:]
		}
		if words[0] != "rollback" {
			t.Fatalf("command %d is not a rollback: %v", k, words)
		}
		var cerr error
		out := captureStderr(t, func() { cerr = runRollback(ctx, dbPath, append(words[1:], "--quiet")) })
		if cerr != nil {
			t.Fatalf("listed command %d failed: %v\n%s", k, cerr, out)
		}
	}
	expectFiles(t, paths, "before")

	// A token is bound to its transaction: the newest one's token does not
	// roll back the oldest.
	dbPath, _, ids, _ = committedFixture(t, []*api.TargetIdentity{nil, nil}, false)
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
