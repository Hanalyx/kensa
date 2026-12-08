package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/store"
)

// cliStderr runs the CLI with argv and returns its exit code and stderr.
func cliStderr(t *testing.T, argv ...string) (int, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stderr")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stderr
	os.Stderr = f
	code := runCLI(argv)
	os.Stderr = original
	_ = f.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return code, string(raw)
}

// storeRows is every row of every table of the store at dbPath, sorted.
func storeRows(t *testing.T, dbPath string) string {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var tables []string
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	_ = rows.Close()
	var out []string
	for _, table := range tables {
		r, err := db.Query(fmt.Sprintf(`SELECT * FROM %q`, table))
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := r.Columns()
		for r.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := r.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprintf("%s %v", table, vals))
		}
		_ = r.Close()
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

// corrupt runs one statement against the store at dbPath.
func corrupt(t *testing.T, dbPath, query string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	res, err := db.Exec(query, args...)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("the corruption changed %d rows, want 1", n)
	}
}

// byHand is what the permanent route says.
func byHand(t *testing.T, what, text string) {
	t.Helper()
	for _, want := range []string{"cannot be decoded", "running the command again does not help", "restore the host by hand", "may still be armed"} {
		if !strings.Contains(text, want) {
			t.Fatalf("%s does not end at restoring by hand (no %q):\n%s", what, want, text)
		}
	}
	// kensa history --txn cannot print an interrupted transaction, so the
	// route does not point at it.
	if strings.Contains(text, "kensa history --txn") {
		t.Fatalf("%s points at kensa history --txn:\n%s", what, text)
	}
}

// The command a refusal names for a record that cannot be decoded ends at
// restoring by hand, never at a command that fails the same way, and it
// changes neither the store nor the host. The acknowledgment of a
// transaction with recorded legs whose pending steps cannot be decoded reads
// them before it connects; the rollback of a transaction whose pre-state
// cannot be decoded reads it before it connects.
//
// @spec recovery-replay
// @ac AC-32
func TestARouteForACorruptedRecordEndsAtRestoringByHand(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-32")
	t.Setenv("KENSA_NO_AGENT", "1")
	for _, arm := range []struct {
		name   string
		update string
		argv   func(dbPath, id string) []string
	}{
		{"the acknowledgment of a record whose pending steps cannot be decoded", `UPDATE transaction_resolution SET pending_json='[0,' WHERE txn_id=?`,
			func(dbPath, id string) []string {
				return []string{"--db=" + dbPath, "recover", "--txn=" + id, "--acknowledge-quiescence"}
			}},
		{"the rollback of a transaction whose pre-state cannot be decoded", `UPDATE pre_states SET state_json='{bad' WHERE transaction_id=?`,
			func(dbPath, id string) []string {
				return []string{"--db=" + dbPath, "rollback", "--txn=" + id, "--host=fixture.invalid", "--user=fixture"}
			}},
		{"the rollback of a transaction whose record cannot be converted", `UPDATE transactions SET transactional='abc' WHERE id=?`,
			func(dbPath, id string) []string {
				return []string{"--db=" + dbPath, "rollback", "--txn=" + id, "--host=fixture.invalid", "--user=fixture"}
			}},
	} {
		t.Run(arm.name, func(t *testing.T) {
			dbPath, path, id := panelUnknownCLIFixture(t)
			corrupt(t, dbPath, arm.update, id.String())
			before := storeRows(t, dbPath)
			target, _ := os.ReadFile(path)
			code, stderr := cliStderr(t, arm.argv(dbPath, id.String())...)
			if code == 0 {
				t.Fatalf("the command succeeded on a corrupted record:\n%s", stderr)
			}
			byHand(t, "the printed error", stderr)
			if !strings.Contains(stderr, id.String()) {
				t.Fatalf("the route does not name the transaction %s:\n%s", id, stderr)
			}
			if after := storeRows(t, dbPath); after != before {
				t.Fatalf("the command changed the store:\nbefore:\n%s\nafter:\n%s", before, after)
			}
			if raw, err := os.ReadFile(path); err != nil || string(raw) != string(target) {
				t.Fatalf("the target changed: %q %v", raw, err)
			}
		})
	}
}

// A recovery refusal whose finding is a stored value that cannot be
// decoded prints the by-hand route for that transaction, not the advice to
// run recovery again.
//
// @spec recovery-replay
// @ac AC-32
func TestARecoveryRefusalThatCannotBeDecodedPrintsTheByHandRoute(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-32")
	dbPath, path, id := panelUnknownCLIFixture(t)
	corrupt(t, dbPath, `UPDATE pre_states SET state_json='{bad' WHERE transaction_id=?`, id.String())
	target, _ := os.ReadFile(path)
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	report, err := engine.New(engine.WithStore(s)).RecoverReport(ctx, local.New(), "fixture.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Refusals) != 1 {
		t.Fatalf("refusals = %+v, want one", report.Refusals)
	}
	var out, errOut bytes.Buffer
	if err := renderRecoverReport(&out, &errOut, report, "fixture.invalid"); err == nil {
		t.Fatal("the refused recovery reported success")
	}
	byHand(t, "the recovery refusal", errOut.String())
	if strings.Contains(errOut.String(), "Before running recovery again") {
		t.Fatalf("the refusal advises running recovery again:\n%s", errOut.String())
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != string(target) {
		t.Fatalf("the target changed: %q %v", raw, err)
	}
}

// A read-only command that meets a stored value it cannot decode prints the
// store's error and no by-hand route: a record it could not read says
// nothing about the host, and the command acts on no transaction.
//
// @spec recovery-replay
// @ac AC-32
func TestAReadOnlyCommandPrintsNoByHandRoute(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-32")
	for _, arm := range []struct {
		name   string
		update string
		argv   func(dbPath, id string) []string
	}{
		{"history --txn of a transaction whose pre-state cannot be decoded", `UPDATE pre_states SET state_json='{bad' WHERE transaction_id=?`,
			func(dbPath, id string) []string { return []string{"--db=" + dbPath, "history", "--txn=" + id} }},
		{"history, where a transaction's record cannot be converted", `UPDATE transactions SET transactional='abc' WHERE id=?`,
			func(dbPath, _ string) []string { return []string{"--db=" + dbPath, "history"} }},
		{"list sessions, where a session's start time does not parse", `INSERT INTO sessions VALUES(?,'bad','bad','fixture.invalid','remediate','1 rule(s)',1,0,0,1)`,
			func(dbPath, _ string) []string { return []string{"--db=" + dbPath, "list", "sessions"} }},
	} {
		t.Run(arm.name, func(t *testing.T) {
			dbPath, path, id := panelUnknownCLIFixture(t)
			corrupt(t, dbPath, arm.update, id.String())
			before := storeRows(t, dbPath)
			target, _ := os.ReadFile(path)
			code, stderr := cliStderr(t, arm.argv(dbPath, id.String())...)
			if code == 0 {
				t.Fatalf("the command succeeded on a corrupted record:\n%s", stderr)
			}
			if !strings.Contains(stderr, "cannot be decoded") {
				t.Fatalf("the command did not fail on the corrupted record:\n%s", stderr)
			}
			for _, route := range []string{"running the command again does not help", "restore the host by hand", "may still be armed"} {
				if strings.Contains(stderr, route) {
					t.Fatalf("a read-only command prints the by-hand route (%q):\n%s", route, stderr)
				}
			}
			if after := storeRows(t, dbPath); after != before {
				t.Fatalf("the command changed the store")
			}
			if raw, err := os.ReadFile(path); err != nil || string(raw) != string(target) {
				t.Fatalf("the target changed: %q %v", raw, err)
			}
		})
	}
}
