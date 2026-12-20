package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"github.com/Hanalyx/kensa/pkg/kensa"
)

// commandExecOn records, in the store at dbPath, a committed
// non-transactional transaction on host whose one step is a command_exec
// Kensa cannot restore, as a later remediation of such a rule leaves it.
// The local stand-in host cannot arm the timer a non-transactional rule
// needs, so the engine runs it over a fake transport.
func commandExecOn(t *testing.T, dbPath, host string) uuid.UUID {
	t.Helper()
	return commandExecResult(t, dbPath, host).TransactionID
}

// commandExecResult is [commandExecOn] returning the run's result.
func commandExecResult(t *testing.T, dbPath, host string) *api.TransactionResult {
	t.Helper()
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	reg := handler.NewRegistry()
	reg.Register(&engine.FakeHandler{HandlerName: "command_exec", IsCapturable: false})
	txn := &api.Transaction{ID: uuid.New(), HostID: host, RuleID: "ssh-host-key-permissions", StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: "command_exec"}}}
	res, err := engine.New(engine.WithStore(s), engine.WithRegistry(reg)).Run(ctx, engine.NewFakeTransport(), txn, false)
	if err != nil || res.Status != api.StatusCommitted {
		t.Fatalf("the command_exec fixture did not commit: %+v, %v", res, err)
	}
	return res
}

// The printed command is the way through: --txn of the older transaction is
// refused before any change, naming the newer command_exec transaction and
// the command that accepts it; that command, run as printed, rolls it back
// and reports it partial, naming the newer one. --start takes the same
// acceptance, and a stale one is refused before any change.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestRollback_AnUnrestorableNewerChangeNeedsTheNamedAcceptance(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	const host = "fixture.invalid"
	ctx := context.Background()
	setup := func(t *testing.T) (dbPath, path, sid string, newer uuid.UUID) {
		localSSH(t)
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path = filepath.Join(dir, "ssh_host_rsa_key")
		if err := os.WriteFile(path, []byte("original\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		dbPath = filepath.Join(t.TempDir(), "store.db")
		sid = remediateSession(t, dbPath, host, writeRule("write-a", path, "A"))
		newer = commandExecOn(t, dbPath, host)
		return dbPath, path, sid, newer
	}
	holds := func(t *testing.T, path, want, when string) {
		t.Helper()
		if b, _ := os.ReadFile(path); string(b) != want {
			t.Fatalf("%s the file holds %q, want %q", when, b, want)
		}
	}
	// The store is not the default one, so the printed command names it:
	// it runs as printed, through the command line, with only the
	// connection flags added.
	printed := regexp.MustCompile(`run: (kensa --db (\S+) rollback (--txn|--start) ([0-9a-f-]{36}) --accept-unrestorable=([0-9a-f,-]+)) with the same connection flags`)
	for _, mode := range []string{"--txn", "--start"} {
		t.Run(mode, func(t *testing.T) {
			dbPath, path, sid, newer := setup(t)
			target := sid
			if mode == "--txn" {
				target = txnsOf(t, dbPath, sid)[0].String()
			}
			err := runRollback(ctx, dbPath, []string{mode, target, "--host=" + host, "--quiet"})
			if err == nil || !strings.Contains(err.Error(), "nothing was changed") || !strings.Contains(err.Error(), newer.String()) || !strings.Contains(err.Error(), "ssh-host-key-permissions") {
				t.Fatalf("%s was not refused naming the newer command_exec transaction: %v", mode, err)
			}
			holds(t, path, "A\n", "after the refusal")
			m := printed.FindStringSubmatch(err.Error())
			if m == nil || m[2] != dbPath || m[3] != mode || m[4] != target || m[5] != newer.String() {
				t.Fatalf("the refusal does not print the accepting command for %s %s on %s: %v", mode, target, dbPath, err)
			}
			argv := strings.Fields(m[1])[1:]
			if mode == "--txn" {
				code, _, stderr := runCLICapture(t, append(argv, "--host="+host, "--quiet")...)
				holds(t, path, "original\n", "after the printed command")
				if code == 0 || !strings.Contains(stderr, "may have written over") || !strings.Contains(stderr, newer.String()) {
					t.Fatalf("the accepted --txn was not reported partial naming the newer one: exit %d, %s", code, stderr)
				}
				return
			}
			code, out, stderr := runCLICapture(t, append(argv, "--host="+host, "--format=json")...)
			holds(t, path, "original\n", "after the printed command")
			var res rollbackStartResult
			if jerr := json.Unmarshal([]byte(out), &res); jerr != nil {
				t.Fatalf("decode --start output %q: %v (%s)", out, jerr, stderr)
			}
			if code == 0 || res.Partial != 1 || res.Succeeded != 0 || len(res.PerTxn) != 1 || !res.PerTxn[0].AcceptedUnrestorable || !strings.Contains(res.PerTxn[0].Warning, newer.String()) {
				t.Fatalf("the accepted --start was not a partial naming the newer one: exit %d, %+v", code, res)
			}
		})
	}
	t.Run("a newer member of the same session is refused, then accepted", func(t *testing.T) {
		localSSH(t)
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "ssh_host_rsa_key")
		if err := os.WriteFile(path, []byte("original\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		dbPath := filepath.Join(t.TempDir(), "store.db")
		svc, err := kensa.Default(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		out, err := svc.Remediate(ctx, api.HostConfig{Hostname: host}, []*api.Rule{writeRule("write-a", path, "A")})
		if err != nil {
			t.Fatal(err)
		}
		_ = svc.Close()
		ce := commandExecResult(t, dbPath, host)
		// The fake transport records the fake machine's identity; both
		// members ran on the local stand-in host, so the newer one records
		// the identity the older one recorded there.
		sameTargetAs(t, dbPath, out.Transactions[0].TransactionID, ce.TransactionID)
		out.Transactions = append(out.Transactions, *ce)
		svc, err = kensa.Default(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		sid, err := svc.RecordRemediateSession(ctx, host, out)
		_ = svc.Close()
		if err != nil {
			t.Fatal(err)
		}
		// A newer member of the session counts as a newer transaction
		// outside it does: refused before any change, and accepted by name.
		err = runRollback(ctx, dbPath, []string{"--start", sid.String(), "--host=" + host, "--quiet"})
		if err == nil || !strings.Contains(err.Error(), "nothing was changed") || !strings.Contains(err.Error(), ce.TransactionID.String()) {
			t.Fatalf("--start was not refused for a newer change of its own session: %v", err)
		}
		holds(t, path, "A\n", "after the refusal")
		err = runRollback(ctx, dbPath, []string{"--start", sid.String(), "--accept-unrestorable=" + ce.TransactionID.String(), "--host=" + host, "--quiet"})
		if err == nil {
			t.Fatal("the accepted --start was not reported partial")
		}
		holds(t, path, "original\n", "after the accepted --start")
	})
	t.Run("stale or misplaced", func(t *testing.T) {
		dbPath, path, sid, newer := setup(t)
		for _, args := range [][]string{
			{"--start", sid, "--accept-unrestorable=" + uuid.NewString()},
			{"--start", sid, "--accept-unrestorable=" + newer.String() + "," + uuid.NewString()},
			{"--txn", txnsOf(t, dbPath, sid)[0].String(), "--accept-unrestorable=" + uuid.NewString()},
		} {
			err := runRollback(ctx, dbPath, append(args, "--host="+host, "--quiet"))
			if err == nil || !strings.Contains(err.Error(), "nothing was changed") || !strings.Contains(err.Error(), "do not match") {
				t.Fatalf("%v: a stale acceptance was not refused: %v", args, err)
			}
			holds(t, path, "A\n", "after a stale acceptance")
		}
		for _, args := range [][]string{
			{"--list", "--accept-unrestorable=" + newer.String()},
			{"--txn", txnsOf(t, dbPath, sid)[0].String(), "--host=" + host, "--accept-unrestorable=not-an-id"},
		} {
			if err := runRollback(ctx, dbPath, args); err == nil || !strings.Contains(err.Error(), "accept-unrestorable") {
				t.Fatalf("%v: misuse of the flag was not a usage error: %v", args, err)
			}
		}
	})
}

// A rollback accepted past a newer change Kensa cannot restore is shown in
// the text output of history, rollback --info and rollback --list --detail:
// the target's line, and history's note, say it ran with the acceptance and
// name the newer transaction.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestRollback_TheAcceptedOutcomeIsShownInTheTextDisplays(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	const host = "fixture.invalid"
	ctx := context.Background()
	localSSH(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	pa, pb := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, p := range []string{pa, pb} {
		if err := os.WriteFile(p, []byte("original\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dbPath := filepath.Join(t.TempDir(), "store.db")
	sid := remediateSession(t, dbPath, host, writeRule("write-a", pa, "A"), writeRule("write-b", pb, "B"))
	newer := commandExecOn(t, dbPath, host)
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var target uuid.UUID
	for _, id := range txnsOf(t, dbPath, sid) {
		rec, gerr := s.Get(ctx, id)
		if gerr != nil {
			t.Fatal(gerr)
		}
		if rec.RuleID == "write-b" {
			target = id
		}
	}
	_ = s.Close()
	// write-b is the session's newer member, so no restorable newer change
	// holds it; only the command_exec transaction does.
	if err := runRollback(ctx, dbPath, []string{"--txn", target.String(), "--accept-unrestorable=" + newer.String(), "--host=" + host, "--quiet"}); err == nil || !strings.Contains(err.Error(), "may have written over") {
		t.Fatalf("the accepted rollback was not reported partial: %v", err)
	}
	const marker = "with --accept-unrestorable past changes no rollback restores"
	lineOf := func(out, rule string) string {
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, rule) {
				return l
			}
		}
		return ""
	}
	for _, argv := range [][]string{
		{"--db", dbPath, "rollback", "--info", sid},
		{"--db", dbPath, "rollback", "--list", "--detail"},
	} {
		out, _ := captureRunCLI(argv, t)
		t.Logf("%v:\n%s", argv[2:], out)
		if l := lineOf(out, "write-b"); !strings.Contains(l, marker) {
			t.Errorf("%v: the accepted target's line does not say so: %q\n%s", argv[2:], l, out)
		}
		if l := lineOf(out, "write-a"); strings.Contains(l, marker) {
			t.Errorf("%v: a transaction not rolled back is marked as accepted: %q", argv[2:], l)
		}
	}
	out, _ := captureRunCLI([]string{"--db", dbPath, "history"}, t)
	t.Logf("history:\n%s", out)
	i := strings.Index(out, marker)
	if i < 0 {
		t.Fatalf("history does not note the accepted rollback:\n%s", out)
	}
	note := out[i:]
	if !strings.Contains(note, target.String()) || !strings.Contains(note, newer.String()) || !strings.Contains(note, "ssh-host-key-permissions") {
		t.Fatalf("history's note does not name the target and the newer transaction:\n%s", note)
	}
}

// A rollback accepted past newer changes Kensa cannot restore that also left
// running state not reconciled keeps its status, committed, and both facts
// are recorded: rollback --info and --list --detail show both marks, and
// history lists it in both notes.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestRollback_AnAcceptedRollbackWithRuntimeResidueShowsBoth(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	const host = "fixture.invalid"
	ctx := context.Background()
	localSSH(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	pa, pb := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, p := range []string{pa, pb} {
		if err := os.WriteFile(p, []byte("original\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dbPath := filepath.Join(t.TempDir(), "store.db")
	sid := remediateSession(t, dbPath, host, writeRule("write-a", pa, "A"), writeRule("write-b", pb, "B"))
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var target uuid.UUID
	for _, id := range txnsOf(t, dbPath, sid) {
		if rec, gerr := s.Get(ctx, id); gerr != nil {
			t.Fatal(gerr)
		} else if rec.RuleID == "write-b" {
			target = id
		}
	}
	newer := uuid.New()
	note := "it ran with --accept-unrestorable past changes no rollback restores, made by " + newer.String() + " (ssh-host-key-permissions), and may have written over them"
	at := time.Now().UTC()
	if err := s.PersistRuntimeResidue(store.WithUnrestorableAcceptedNote(ctx, note), target,
		[]api.RollbackResult{{StepIndex: 0, Success: false, PartialRestore: true, Detail: "running state not reconciled", ExecutedAt: at}}, at); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	const accepted, residue = "with --accept-unrestorable past changes no rollback restores", "files restored; running state not reconciled"
	for _, argv := range [][]string{
		{"--db", dbPath, "rollback", "--info", sid},
		{"--db", dbPath, "rollback", "--list", "--detail"},
	} {
		out, _ := captureRunCLI(argv, t)
		var line string
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, "write-b") {
				line = l
			}
		}
		if !strings.Contains(line, "committed") || !strings.Contains(line, accepted) || !strings.Contains(line, residue) {
			t.Errorf("%v: the line does not show both marks: %q", argv[2:], line)
		}
	}
	out, _ := captureRunCLI([]string{"--db", dbPath, "history"}, t)
	t.Logf("history:\n%s", out)
	ri, ai := strings.Index(out, "running state not reconciled (status kept)"), strings.Index(out, "rolled back "+accepted)
	if ri < 0 || ai < 0 {
		t.Fatalf("history does not carry both notes:\n%s", out)
	}
	for _, part := range []string{out[ri:], out[ai:]} {
		if !strings.Contains(part, target.String()) {
			t.Errorf("a history note does not list the transaction:\n%s", part)
		}
	}
	if !strings.Contains(out[ai:], newer.String()) {
		t.Errorf("history's acceptance note does not name the newer transaction:\n%s", out[ai:])
	}
}

// A bad --accept-unrestorable on --txn is a usage error before anything
// reaches the host: the agent is not bootstrapped first.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestRollback_TxnChecksTheAcceptanceBeforeReachingTheHost(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	bin := t.TempDir()
	touched := filepath.Join(t.TempDir(), "ssh-ran")
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte("#!/bin/sh\n: > "+touched+"\nexit 255\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	t.Setenv("KENSA_NO_AGENT", "")
	err := runRollback(context.Background(), filepath.Join(t.TempDir(), "store.db"),
		[]string{"--txn", uuid.NewString(), "--accept-unrestorable=not-an-id", "--host=fixture.invalid"})
	if !IsUsageError(err) {
		t.Fatalf("a bad --accept-unrestorable on --txn is not a usage error: %v", err)
	}
	if _, serr := os.Stat(touched); serr == nil {
		t.Fatal("the host was reached before the acceptance was checked")
	}
}

// storeChecksOn records, in the store at dbPath, a kensa check --store run
// on host of two failing checks, through the path kensa check takes.
func storeChecksOn(t *testing.T, dbPath, host string) {
	t.Helper()
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	rules, result := makeScanResult(t, []string{"check-a", "check-b"})
	for i := range result.Transactions {
		result.Transactions[i].Status = api.StatusRolledBack // what kensa check records for a failing check
		result.Transactions[i].Steps[0].Success = false
	}
	sess := &store.Session{ID: uuid.New(), StartedAt: time.Now().UTC(), Hostname: host, Subcommand: "check"}
	if _, err := persistScanResult(ctx, s, host, rules, result, sess); err != nil {
		t.Fatal(err)
	}
}

// Checks stored with kensa check --store before and after a remediation
// on the same host do not hold its rollback: a check runs nothing on the
// host. The rollback runs and restores the file.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestRollback_StoredChecksDoNotHoldIt(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	const host = "fixture.invalid"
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
	storeChecksOn(t, dbPath, host)
	sid := remediateSession(t, dbPath, host, writeRule("write-a", path, "A"))
	storeChecksOn(t, dbPath, host)
	for _, mode := range []string{"--txn", "--start"} {
		target := sid
		if mode == "--txn" {
			target = txnsOf(t, dbPath, sid)[0].String()
		}
		if err := runRollback(context.Background(), dbPath, []string{mode, target, "--host=" + host, "--quiet"}); err != nil {
			t.Fatalf("%s with stored checks around it was refused: %v", mode, err)
		}
		if b, _ := os.ReadFile(path); string(b) != "original\n" {
			t.Fatalf("%s did not restore the file: %q", mode, b)
		}
		if mode == "--txn" {
			sid = remediateSession(t, dbPath, host, writeRule("write-a", path, "A"))
			storeChecksOn(t, dbPath, host)
		}
	}
}

// History lists a transaction whose rollback ran with --accept-unrestorable
// whatever status it kept, partially_applied and rollback_failed among
// them, with the recorded note.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestHistory_ListsAnAcceptedRollbackWhateverStatusItKept(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	const host = "fixture.invalid"
	for _, status := range []string{"partially_applied", "rollback_failed", "errored"} {
		t.Run(status, func(t *testing.T) {
			localSSH(t)
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "a")
			if err := os.WriteFile(path, []byte("original\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			dbPath := filepath.Join(t.TempDir(), "store.db")
			sid := remediateSession(t, dbPath, host, writeRule("write-a", path, "A"))
			target := txnsOf(t, dbPath, sid)[0]
			newer := uuid.New()
			db, err := sql.Open("sqlite", dbPath)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`UPDATE transactions SET status = ? WHERE id = ?`, status, target.String()); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`INSERT INTO rollback_events (transaction_id, step_index, source, executed_at, success, detail) VALUES (?, -1, ?, ?, 0, ?)`,
				target.String(), store.SourceUnrestorableAccepted, time.Now().UTC().Format(time.RFC3339Nano), "it ran with --accept-unrestorable past changes no rollback restores, made by "+newer.String()+" (x), and may have written over them"); err != nil {
				t.Fatal(err)
			}
			_ = db.Close()
			out, _ := captureRunCLI([]string{"--db", dbPath, "history"}, t)
			ai := strings.Index(out, "rolled back with --accept-unrestorable")
			if ai < 0 || !strings.Contains(out[ai:], target.String()) || !strings.Contains(out[ai:], newer.String()) {
				t.Fatalf("history does not list the accepted rollback of a transaction that kept %s:\n%s", status, out)
			}
		})
	}
}

// sameTargetAs records on transaction to the target identity transaction
// from recorded, in the store at dbPath.
func sameTargetAs(t *testing.T, dbPath string, from, to uuid.UUID) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	res, err := db.Exec(`UPDATE transactions SET target_identity_json = (SELECT target_identity_json FROM transactions WHERE id = ?1) WHERE id = ?2`, from.String(), to.String())
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("recording the target identity on %s updated %d rows", to, n)
	}
	var j sql.NullString
	if err := db.QueryRow(`SELECT target_identity_json FROM transactions WHERE id = ?`, to.String()).Scan(&j); err != nil || !j.Valid || j.String == "" {
		t.Fatalf("%s records no target identity after the copy: %v", to, err)
	}
}
