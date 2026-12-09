package main

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
)

// A refused session lists its rollback commands in the order --start
// undoes it, the session's start order, even when the recorded start
// times disagree with it, since each listed command is refused while a
// newer transaction on the host still holds a change.
//
// @spec target-identity
// @ac AC-15
func TestCLIRefusedSessionListsCommandsInTheSessionRollbackOrder(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-15")
	ctx := context.Background()
	dbPath, paths, ids, sessID := committedFixture(t, []*api.TargetIdentity{nil, nil}, true)
	// The start order says ids[1] is the newer; swap the start times so
	// they say ids[0] is.
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	later := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	if _, err := db.Exec(`UPDATE transactions SET started_at = ? WHERE id = ?`, later, ids[0].String()); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	var runErr error
	stderr := captureStderr(t, func() {
		runErr = runRollback(ctx, dbPath, []string{"--start", sessID.String(), "--host", "fixture.invalid", "--user", "fixture", "--quiet"})
	})
	if runErr == nil {
		t.Fatalf("a session recorded without identity was not refused:\n%s", stderr)
	}
	commands := printedCommands(t, stderr, dbPath)
	if len(commands) != 2 || !strings.Contains(strings.Join(commands[0], " "), " --txn "+ids[1].String()) ||
		!strings.Contains(strings.Join(commands[1], " "), " --txn "+ids[0].String()) {
		t.Fatalf("the commands are not listed newest first by start order (want %s, then %s):\n%s", ids[1], ids[0], stderr)
	}
	// Run in that order, each one is admitted.
	for _, c := range commands {
		if out, err := runPrinted(ctx, t, dbPath, c); err != nil {
			t.Fatalf("listed command %v was refused: %v\n%s", c, err, out)
		}
	}
	expectFiles(t, paths, "before")
}
