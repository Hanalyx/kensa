package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/pkg/kensa"
)

// localSSHMarked is [localSSH] on a stand-in machine that already holds the
// fixture machine's instance marker, as a machine an earlier run marked. A
// transaction recorded through the fake transport ([commandExecResult])
// records that machine, so it and every transaction run on the stand-in
// record one machine, which the target-identity check then accepts.
func localSSHMarked(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	r := newMarkRoute(t, bin, "local", engine.FakeTargetIdentity)
	r.exec = true
	r.mark(t, engine.FakeTargetIdentity.InstanceID)
	installShim(t, bin, standInHead+r.fragment())
}

// commandExecSession records, in the store at dbPath, a remediate session on
// host with the transactions of rules (run through the local stand-in host)
// and one committed command_exec transaction, recorded before them when
// first is set and after them otherwise. It returns the session id and the
// command_exec transaction's id.
func commandExecSession(t *testing.T, dbPath, host string, first bool, rules ...*api.Rule) (string, string) {
	t.Helper()
	ctx := context.Background()
	var ce *api.TransactionResult
	if first {
		ce = commandExecResult(t, dbPath, host)
	}
	out := &api.RemediationResult{}
	if len(rules) > 0 {
		svc, err := kensa.Default(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		out, err = svc.Remediate(ctx, api.HostConfig{Hostname: host}, rules)
		_ = svc.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	if first {
		out.Transactions = append([]api.TransactionResult{*ce}, out.Transactions...)
	} else {
		ce = commandExecResult(t, dbPath, host)
		out.Transactions = append(out.Transactions, *ce)
	}
	svc, err := kensa.Default(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Close() }()
	sid, err := svc.RecordRemediateSession(ctx, host, out)
	if err != nil {
		t.Fatal(err)
	}
	return sid.String(), ce.TransactionID.String()
}

// storedStatus is the status the transaction log holds for txn.
func storedStatus(t *testing.T, dbPath, txn string) string {
	t.Helper()
	s, err := store.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	rec, err := s.Get(context.Background(), uuid.MustParse(txn))
	if err != nil {
		t.Fatal(err)
	}
	return string(rec.Status)
}

// A committed member whose step no rollback restores (command_exec) is not a
// member --start restored: --start counts it partial, never succeeded, names
// the step in its text and JSON, exits nonzero, and goes on to the older
// members. The member keeps its status, and --info, --list --detail and
// history name the step. --txn of such a transaction is partial the same
// way. A newer such member over an older one is refused before any change
// unless --accept-unrestorable names it, as a transaction outside the
// session is.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestRollback_AMemberNoRollbackRestoresIsNotCountedRestored(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	const host = "fixture.invalid"
	setup := func(t *testing.T) (dbPath, path string) {
		localSSHMarked(t)
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path = filepath.Join(dir, "issue")
		if err := os.WriteFile(path, []byte("original\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(t.TempDir(), "store.db"), path
	}
	holds := func(t *testing.T, path, want, when string) {
		t.Helper()
		if b, _ := os.ReadFile(path); string(b) != want {
			t.Fatalf("%s the file holds %q, want %q", when, b, want)
		}
	}
	const named = "step 0 (command_exec) was not restored: no rollback restores it"
	for _, tc := range []struct {
		name      string
		capture   bool
		succeeded string
	}{
		{"--start, the command_exec member alone", false, "0"},
		{"--start, the command_exec member older than a capturable one", true, "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rules []*api.Rule
			dbPath, path := setup(t)
			if tc.capture {
				rules = append(rules, writeRule("write-a", path, "A"))
			}
			sid, ce := commandExecSession(t, dbPath, host, true, rules...)
			code, out, stderr := runCLICapture(t, "--db="+dbPath, "rollback", "--start", sid, "--host="+host)
			t.Logf("text: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, stderr)
			if tc.capture {
				holds(t, path, "original\n", "after --start")
			}
			if code == 0 || !strings.Contains(out, "  succeeded:  "+tc.succeeded+"\n") || !strings.Contains(out, "  partial:    1") || !strings.Contains(out, "not restored: ssh-host-key-permissions "+ce+": "+named) {
				t.Fatalf("text: --start does not count the command_exec member partial naming the step: exit %d", code)
			}
			if got := storedStatus(t, dbPath, ce); got != "committed" {
				t.Fatalf("the command_exec member's stored status is %s, want committed", got)
			}
			// What the session now shows.
			_, info, _ := runCLICapture(t, "--db="+dbPath, "rollback", "--info", sid)
			_, list, _ := runCLICapture(t, "--db="+dbPath, "rollback", "--list", "--detail")
			_, hist, _ := runCLICapture(t, "--db="+dbPath, "history")
			t.Logf("--info:\n%s\n--list --detail:\n%s\nhistory:\n%s", info, list, hist)
			const mark = "step 0 (command_exec) not restored; no rollback restores it"
			if !strings.Contains(info, mark) || !strings.Contains(list, mark) || !strings.Contains(hist, ce+"  step 0 (command_exec)") {
				t.Fatalf("--info, --list --detail or history does not name the step left in place")
			}

			// The JSON form, on a fresh copy of the same session.
			dbPath2, path2 := setup(t)
			var rules2 []*api.Rule
			if tc.capture {
				rules2 = append(rules2, writeRule("write-a", path2, "A"))
			}
			sid2, _ := commandExecSession(t, dbPath2, host, true, rules2...)
			jcode, jout, jerr := runCLICapture(t, "--db="+dbPath2, "rollback", "--start", sid2, "--host="+host, "--format=json")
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
			if jcode == 0 || res.Partial != 1 || entry == nil || entry.Success || !entry.Partial || !strings.Contains(entry.Warning, named) || len(res.NotAttempted) != 0 {
				t.Fatalf("JSON: the command_exec member is not a partial naming the step: exit %d, %+v", jcode, res)
			}
		})
	}
	t.Run("--start, a command_exec member newer than a capturable one", func(t *testing.T) {
		dbPath, path := setup(t)
		sid, ce := commandExecSession(t, dbPath, host, false, writeRule("write-a", path, "A"))
		code, out, stderr := runCLICapture(t, "--db="+dbPath, "rollback", "--start", sid, "--host="+host)
		t.Logf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, stderr)
		holds(t, path, "A\n", "after the refusal")
		if code == 0 || !strings.Contains(stderr, "nothing was changed") || !strings.Contains(stderr, ce) || !strings.Contains(stderr, "--accept-unrestorable="+ce) {
			t.Fatalf("--start was not refused before any change naming its own newer command_exec member: exit %d", code)
		}
		code, out, stderr = runCLICapture(t, "--db="+dbPath, "rollback", "--start", sid, "--accept-unrestorable="+ce, "--host="+host, "--format=json")
		t.Logf("accepted: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, stderr)
		holds(t, path, "original\n", "after the accepted --start")
		var res rollbackStartResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("decode --start JSON %q: %v", out, err)
		}
		if code == 0 || res.Succeeded != 0 || res.Partial != 2 || len(res.PerTxn) != 2 || !res.PerTxn[1].AcceptedUnrestorable || !strings.Contains(res.PerTxn[0].Warning, named) {
			t.Fatalf("the accepted --start is not partial for both members: exit %d, %+v", code, res)
		}
	})
	t.Run("--txn of a command_exec transaction", func(t *testing.T) {
		dbPath, _ := setup(t)
		ce := commandExecOn(t, dbPath, host).String()
		code, out, stderr := runCLICapture(t, "--db="+dbPath, "rollback", "--txn", ce, "--host="+host)
		t.Logf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, stderr)
		if code == 0 || !strings.Contains(out+stderr, named) {
			t.Fatalf("--txn reports a rollback that restored nothing as a success, or does not name the step: exit %d", code)
		}
		if got := storedStatus(t, dbPath, ce); got != "committed" {
			t.Fatalf("stored status %s, want committed", got)
		}
	})
}
