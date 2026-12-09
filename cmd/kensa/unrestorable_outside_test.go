package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// A member of the session --start does not roll back, since its status is
// not committed or staged, may still hold a step no rollback restores that
// ran: a command_exec whose post-check failed leaves its member
// partially_applied, a rollback of a later step can leave it
// rollback_failed, and kensa recover records only its pre-state markers.
// --start names such a member's step on a "not restored:" line, counts the
// member partial, never succeeded, exits non-zero, and leaves its status as
// it was. It still rolls back the members in its plan.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestRollback_AMemberOutsideThePlanWithAStepNoRollbackRestoresIsNamed(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	const host = "fixture.invalid"
	const named = "step 0 (command_exec) was not restored: no rollback restores it"
	for _, tc := range []struct {
		name, status string
		capture      bool
		// stepless removes the member's step rows, as kensa recover leaves
		// a transaction it finished: only its pre-state marker is left.
		stepless bool
	}{
		{"partially_applied, older than a committed capturable member", "partially_applied", true, false},
		{"rollback_failed, older than a committed capturable member", "rollback_failed", true, false},
		{"recovered, its pre-state marker only", "recovered", true, true},
		{"rollback_failed, alone in its session", "rollback_failed", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			localSSH(t)
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "issue")
			if err := os.WriteFile(path, []byte("original\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			dbPath := filepath.Join(t.TempDir(), "store.db")
			var rules []*api.Rule
			if tc.capture {
				rules = append(rules, writeRule("write-a", path, "A"))
			}
			sid, ce := commandExecSession(t, dbPath, host, true, rules...)
			setRecord(t, dbPath, ce, tc.status, tc.stepless)

			code, out, stderr := runCLICapture(t, "--db="+dbPath, "rollback", "--start", sid, "--host="+host)
			t.Logf("text: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, stderr)
			succeeded := "0"
			if tc.capture {
				succeeded = "1"
				if b, _ := os.ReadFile(path); string(b) != "original\n" {
					t.Fatalf("--start did not roll back the committed member: the file holds %q", b)
				}
			}
			if code == 0 || !strings.Contains(out, "  succeeded:  "+succeeded+"\n") || !strings.Contains(out, "  partial:    1") ||
				!strings.Contains(out, "not restored: ssh-host-key-permissions "+ce+": "+named) || !strings.Contains(stderr, "not rolled back hold steps no rollback restores") {
				t.Fatalf("--start does not name the %s member's step, count it partial and exit non-zero: exit %d", tc.status, code)
			}
			if got := storedStatus(t, dbPath, ce); got != tc.status {
				t.Fatalf("the member's stored status is %s, want %s", got, tc.status)
			}

			// JSON, after the first run: the plan members are rolled back,
			// and the member outside it is named again.
			jcode, jout, jerr := runCLICapture(t, "--db="+dbPath, "rollback", "--start", sid, "--host="+host, "--format=json")
			t.Logf("json: exit %d\nstdout:\n%s\nstderr:\n%s", jcode, jout, jerr)
			var res rollbackStartResult
			if err := json.Unmarshal([]byte(jout), &res); err != nil {
				t.Fatalf("decode --start JSON %q: %v", jout, err)
			}
			var entry *rollbackStartTxnEntry
			for i := range res.PerTxn {
				if res.PerTxn[i].RuleID == "ssh-host-key-permissions" {
					entry = &res.PerTxn[i]
				}
			}
			if jcode == 0 || res.Succeeded != 0 || res.Partial != 1 || entry == nil || entry.Success || !entry.Partial || !strings.Contains(entry.Warning, named) {
				t.Fatalf("JSON: the %s member is not a partial naming the step: exit %d, %+v", tc.status, jcode, res)
			}
		})
	}
}

// setRecord sets the stored status of txn and, when stepless is set, removes
// its step rows, keeping its pre-state markers, as kensa recover records a
// transaction it finished.
func setRecord(t *testing.T, dbPath, txn, status string, stepless bool) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, `UPDATE transactions SET status = ? WHERE id = ?`, status, txn); err != nil {
		t.Fatal(err)
	}
	if !stepless {
		return
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM steps WHERE transaction_id = ?`, txn); err != nil {
		t.Fatal(err)
	}
	var markers int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pre_states WHERE transaction_id = ? AND mechanism = 'command_exec' AND capturable = 0`, txn).Scan(&markers); err != nil || markers == 0 {
		t.Fatalf("the fixture records no command_exec pre-state marker (%d, %v)", markers, err)
	}
}
