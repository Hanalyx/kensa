package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

func eventRows(t *testing.T, dbPath string) int {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM rollback_events`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func fileSums(t *testing.T, paths []string) string {
	t.Helper()
	var b strings.Builder
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%x\n", sha256.Sum256(data))
	}
	return b.String()
}

// --accept-kept-outputs is refused as a usage error, before the store is
// written or the host reached, without --txn, with --start, naming another
// transaction, naming two, naming something that is not an id, or
// together with --accept-unrestorable. The
// host's files keep their bytes and no rollback row is written.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestRollbackTxn_AcceptKeptOutputsUsageIsRefused(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	dbPath, paths, ids, sess := committedFixture(t, []*api.TargetIdentity{cliFixtureIdentity(), cliFixtureIdentity()}, true)
	txn := ids[1].String()
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"without --txn", []string{"--host=fixture.invalid", "--accept-kept-outputs=" + txn, "--list"}},
		{"with --start", []string{"--start", sess.String(), "--host=fixture.invalid", "--accept-kept-outputs=" + txn}},
		{"another transaction", []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=" + ids[0].String()}},
		{"two ids", []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=" + txn, "--accept-kept-outputs=" + txn}},
		{"two ids in one value", []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=" + txn + "," + ids[0].String()}},
		{"not an id", []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=yes"}},
		{"with --accept-unrestorable", []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=" + txn, "--accept-unrestorable=" + ids[0].String()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sums, rows := fileSums(t, paths), eventRows(t, dbPath)
			err := runRollback(context.Background(), dbPath, append(tc.args, "--quiet"))
			if err == nil || !IsUsageError(err) || !strings.Contains(err.Error(), "accept-kept-outputs") {
				t.Fatalf("not refused as a usage error naming the flag: %v", err)
			}
			if fileSums(t, paths) != sums || eventRows(t, dbPath) != rows {
				t.Fatal("a refused acceptance changed a file or wrote a row")
			}
		})
	}
}

// A transaction whose kept-outputs partial was accepted is labeled in the
// text of --info, --list --detail, history and --start, with the files
// kept and their sha256; the JSON of --info and history is unchanged.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestAKeptOutputsAcceptanceIsLabeledInText(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	ctx := context.Background()
	dbPath, _, ids, sess := committedFixture(t, []*api.TargetIdentity{cliFixtureIdentity(), cliFixtureIdentity()}, true)
	kept := "kept as they are now: /etc/audit/audit.rules sha256 " + strings.Repeat("ab", 32) + "; /etc/audit/audit.rules.prev sha256 " + strings.Repeat("cd", 32)
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	results := []api.RollbackResult{{StepIndex: 0, Mechanism: "audit_rule_set", PartialRestore: true, Detail: "drop-in restored; but " + kept}}
	if err := s.PersistKeptOutputs(ctx, ids[1], results, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.PersistAcceptedPartial(ctx, ids[1], results, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	label := "rolled back except audit outputs kept, accepted with --accept-kept-outputs"
	for _, argv := range [][]string{
		{"--db", dbPath, "rollback", "--info", sess.String()},
		{"--db", dbPath, "rollback", "--list", "--detail"},
		{"--db", dbPath, "history"},
	} {
		code, out, errOut := runCLICapture(t, argv...)
		if code != 0 {
			t.Fatalf("%v exited %d: %s", argv, code, errOut)
		}
		if strings.Count(out, label) != 1 || !strings.Contains(out, kept) {
			t.Errorf("%v does not label the accepted transaction once with the files kept:\n%s", argv, out)
		}
	}
	for _, argv := range [][]string{
		{"--db", dbPath, "rollback", "--info", sess.String(), "--format", "json"},
		{"--db", dbPath, "history", "--format", "json"},
	} {
		code, out, _ := runCLICapture(t, argv...)
		if code != 0 || strings.Contains(out, "accept") || strings.Contains(out, "files_restored") {
			t.Errorf("%v JSON changed: %d\n%s", argv, code, out)
		}
	}
	var b bytes.Buffer
	writeRollbackStartText(&b, &rollbackStartResult{SessionID: sess.String(), KeptOutputsAccepted: []rollbackStartSkipped{{RuleID: "rule-b", TransactionID: ids[1].String()}}})
	if !strings.Contains(b.String(), label) || !strings.Contains(b.String(), "rule-b ("+ids[1].String()+")") {
		t.Errorf("--start text does not list the accepted transaction:\n%s", b.String())
	}
}
