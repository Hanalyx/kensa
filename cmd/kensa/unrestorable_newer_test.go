package main

import (
	"context"
	"encoding/json"
	"io"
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
	printed := regexp.MustCompile(`run: kensa rollback (--txn|--start) ([0-9a-f-]{36}) --accept-unrestorable=([0-9a-f,-]+) with the same connection flags`)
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
			if m == nil || m[1] != mode || m[2] != target || m[3] != newer.String() {
				t.Fatalf("the refusal does not print the accepting command for %s %s: %v", mode, target, err)
			}
			if mode == "--txn" {
				err = runRollback(ctx, dbPath, []string{m[1], m[2], "--accept-unrestorable=" + m[3], "--host=" + host, "--quiet"})
				holds(t, path, "original\n", "after the printed command")
				if err == nil || !strings.Contains(err.Error(), "may have written over") || !strings.Contains(err.Error(), newer.String()) {
					t.Fatalf("the accepted --txn was not reported partial naming the newer one: %v", err)
				}
				return
			}
			out, err := stdoutOf(t, func() error {
				return runRollback(ctx, dbPath, []string{m[1], m[2], "--accept-unrestorable=" + m[3], "--host=" + host, "--format=json"})
			})
			holds(t, path, "original\n", "after the printed command")
			var res rollbackStartResult
			if jerr := json.Unmarshal(out, &res); jerr != nil {
				t.Fatalf("decode --start output %q: %v", out, jerr)
			}
			if err == nil || res.Partial != 1 || res.Succeeded != 0 || len(res.PerTxn) != 1 || !res.PerTxn[0].AcceptedUnrestorable || !strings.Contains(res.PerTxn[0].Warning, newer.String()) {
				t.Fatalf("the accepted --start was not a partial naming the newer one: %+v, %v", res, err)
			}
		})
	}
	t.Run("a newer member of the same session", func(t *testing.T) {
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
		if err := runRollback(ctx, dbPath, []string{"--start", sid.String(), "--host=" + host, "--quiet"}); err != nil {
			t.Fatalf("--start was refused for a newer change of its own session: %v", err)
		}
		holds(t, path, "original\n", "after --start")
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

// stdoutOf returns what run writes to standard output, and its error.
func stdoutOf(t *testing.T, run func() error) ([]byte, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	outC := make(chan []byte)
	go func() { b, _ := io.ReadAll(r); outC <- b }()
	runErr := run()
	_ = w.Close()
	os.Stdout = old
	return <-outC, runErr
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
	const marker = "with --accept-unrestorable past changes Kensa cannot restore"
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
