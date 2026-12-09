package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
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
// together with --accept-unrestorable, each for its own reason, over
// direct SSH. The host's files keep their bytes and no rollback row is
// written.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestRollbackTxn_AcceptKeptOutputsUsageIsRefused(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	t.Setenv("KENSA_NO_AGENT", "1")
	dbPath, paths, ids, sess := committedFixture(t, []*api.TargetIdentity{cliFixtureIdentity(), cliFixtureIdentity()}, true)
	txn := ids[1].String()
	for _, tc := range []struct {
		name, reason string
		args         []string
	}{
		{"without --txn", "applies to --txn only", []string{"--host=fixture.invalid", "--accept-kept-outputs=" + txn, "--list"}},
		{"with --start", "applies to --txn only", []string{"--start", sess.String(), "--host=fixture.invalid", "--accept-kept-outputs=" + txn}},
		{"another transaction", "does not name the transaction given to --txn", []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=" + ids[0].String()}},
		{"two ids", "names one transaction", []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=" + txn, "--accept-kept-outputs=" + txn}},
		{"two ids in one value", "it takes one transaction id", []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=" + txn + "," + ids[0].String()}},
		{"not an id", "it takes one transaction id", []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=yes"}},
		{"with --accept-unrestorable", "cannot be combined", []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=" + txn, "--accept-unrestorable=" + ids[0].String()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sums, rows := fileSums(t, paths), eventRows(t, dbPath)
			err := runRollback(context.Background(), dbPath, append(tc.args, "--quiet"))
			if err == nil || !IsUsageError(err) || !strings.Contains(err.Error(), "accept-kept-outputs") || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("not refused as a usage error naming the flag and %q: %v", tc.reason, err)
			}
			if fileSums(t, paths) != sums || eventRows(t, dbPath) != rows {
				t.Fatal("a refused acceptance changed a file or wrote a row")
			}
		})
	}
}

// A transaction whose kept-outputs partial was accepted is labeled in the
// text of --info, --list --detail and history, with the files kept and
// their sha256, and in the --start text by rule and transaction only; the
// JSON of --info and history is unchanged.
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

// In agent mode --accept-kept-outputs is refused as a usage error before
// the host is reached, so no agent is bootstrapped on it: a kept-outputs
// partial is recorded only over direct SSH, and the agent's rollback over
// audit netlink does not check the audit outputs, so an acceptance there would be dropped
// while the rollback records a full restore. The host's files keep their
// bytes and no rollback row is written. Over direct SSH the same command
// gets past the CLI and reaches the engine, which refuses it before any
// change because no kept-outputs partial of the transaction is recorded.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestTheKeptOutputsAcceptanceIsRefusedInAgentMode(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	dbPath, paths, ids, _ := committedFixture(t, []*api.TargetIdentity{cliFixtureIdentity(), cliFixtureIdentity()}, true)
	txn := ids[1].String()
	args := []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=" + txn, "--quiet"}
	for _, env := range []string{"", "0", "true"} {
		t.Run("KENSA_NO_AGENT="+env, func(t *testing.T) {
			t.Setenv("KENSA_NO_AGENT", env)
			sums, rows := fileSums(t, paths), eventRows(t, dbPath)
			err := runRollback(context.Background(), dbPath, args)
			if err == nil || !IsUsageError(err) || !strings.Contains(err.Error(), "KENSA_NO_AGENT=1") || !strings.Contains(err.Error(), "nothing was changed") {
				t.Fatalf("not refused in agent mode as a usage error naming KENSA_NO_AGENT=1: %v", err)
			}
			if fileSums(t, paths) != sums || eventRows(t, dbPath) != rows {
				t.Fatal("a refused acceptance changed a file or wrote a row")
			}
		})
	}
	t.Run("KENSA_NO_AGENT=1", func(t *testing.T) {
		t.Setenv("KENSA_NO_AGENT", "1")
		sums, rows := fileSums(t, paths), eventRows(t, dbPath)
		err := runRollback(context.Background(), dbPath, args)
		if err == nil || IsUsageError(err) || !strings.Contains(err.Error(), engine.ErrNoKeptOutputs.Error()) {
			t.Fatalf("over direct SSH the acceptance did not reach the engine's check: %v", err)
		}
		if fileSums(t, paths) != sums || eventRows(t, dbPath) != rows {
			t.Fatal("an acceptance the engine refused changed a file or wrote a row")
		}
	})
}

// The line a rollback given --accept-kept-outputs prints says what was
// recorded, and the command exits 0 only when the acceptance is recorded
// or nothing was left to accept: a recorded acceptance; a kept-only ending
// whose record failed; a failed read-back; a kept-only ending missing from
// the store; a final runtime-residue outcome, which needs no acceptance; a
// full rollback; and any other ending.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestTheAcceptanceLineSaysWhatWasRecorded(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	id := uuid.New()
	boom := errors.New("disk I/O error")
	for _, tc := range []struct {
		name string
		read keptOutputsAcceptanceRead
		ok   bool
		says []string
	}{
		{"accepted", keptOutputsAcceptanceRead{keptOnly: true, accepted: true}, true, []string{"accepted with --accept-kept-outputs", "as this rollback left them", "can go on"}},
		{"recording failed", keptOutputsAcceptanceRead{keptOnly: true, persistErr: boom}, false, []string{"ended with only the audit outputs kept", "recording the acceptance failed (disk I/O error)", "nothing was accepted", "still wait"}},
		{"read-back failed", keptOutputsAcceptanceRead{keptOnly: true, readErr: boom}, false, []string{"reading back", "(disk I/O error)", "unknown", "kensa history --txn " + id.String()}},
		{"kept-only but not in the store", keptOutputsAcceptanceRead{keptOnly: true}, false, []string{"ended with only the audit outputs kept", "not in the store", "still wait"}},
		{"runtime residue", keptOutputsAcceptanceRead{residue: true}, false, []string{"not needed and was not recorded", "left only running state", "recorded as final", "go on"}},
		{"restored", keptOutputsAcceptanceRead{restored: true}, true, []string{"not needed and was not recorded", "restored every step"}},
		{"another ending", keptOutputsAcceptanceRead{}, false, []string{"was not recorded", "did not end with only the audit outputs kept", "still wait"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line, ok := keptOutputsAcceptanceNote(id, tc.read)
			if ok != tc.ok {
				t.Errorf("exit 0 = %v, want %v", ok, tc.ok)
			}
			for _, want := range append(tc.says, "kensa rollback --txn "+id.String()+": ") {
				if !strings.Contains(line, want) {
					t.Errorf("the line does not say %q:\n%s", want, line)
				}
			}
		})
	}
}
