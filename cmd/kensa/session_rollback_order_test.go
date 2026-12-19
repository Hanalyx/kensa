package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/filepermissions"
	"github.com/Hanalyx/kensa/pkg/kensa"
)

// localSSH puts an ssh stand-in on PATH that runs each remote command in a
// local shell, so a session's remediation and its rollback act on real files
// through the real store, engine and handlers. The target-identity probe is
// answered by the stand-in, never run on this machine: it answers as one
// machine, whose instance marker the first PREPARE probe writes to a file
// under the test's directory.
func localSSH(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	r := newMarkRoute(t, bin, "local", engine.FakeTargetIdentity)
	r.exec = true
	installShim(t, bin, standInHead+r.fragment())
}

// writeRule is a rule whose remediation writes content to path with
// file_content, and whose check passes once path holds exactly that content.
func writeRule(id, path, content string) *api.Rule {
	return &api.Rule{
		ID:            id,
		Title:         id,
		Severity:      "low",
		Transactional: true,
		Implementations: []api.Implementation{{
			Default: true,
			Check: api.Check{Method: "command", Params: api.Params{
				"run":           "[ \"$(cat '" + path + "')\" = '" + content + "' ]",
				"expected_exit": 0,
			}},
			Remediation: api.Remediation{Mechanism: "file_content", Params: api.Params{
				"path":    path,
				"content": content + "\n",
			}},
		}},
	}
}

// remediateSession remediates rules in order on the local stand-in host and
// records them as one remediate session, as kensa remediate does.
func remediateSession(t *testing.T, dbPath, host string, rules ...*api.Rule) string {
	t.Helper()
	ctx := context.Background()
	svc, err := kensa.Default(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Close() }()
	res, err := svc.Remediate(ctx, api.HostConfig{Hostname: host}, rules)
	if err != nil {
		t.Fatalf("remediate: %v", err)
	}
	for _, tx := range res.Transactions {
		if tx.Status != api.StatusCommitted {
			t.Fatalf("%s did not commit: %s %v", tx.Envelope.RuleID, tx.Status, tx.Error)
		}
	}
	id, err := svc.RecordRemediateSession(ctx, host, res)
	if err != nil {
		t.Fatalf("record session: %v", err)
	}
	return id.String()
}

// Two rules in one session change the same file: the first writes A over
// the original, the second writes B over A. Rolling the session back must
// end at the original bytes, which needs the second rule undone first.
//
// @spec cli-rollback-session-aware
// @ac AC-19
func TestRollbackStart_SameFileTwoRulesEndsAtTheOriginal(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-19", func(t *testing.T) {})
	localSSH(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "shared.conf")
	if err := os.WriteFile(path, []byte("original\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(t.TempDir(), "store.db")
	const host = "fixture.invalid"
	sid := remediateSession(t, dbPath, host, writeRule("write-a", path, "A"), writeRule("write-b", path, "B"))
	if b, _ := os.ReadFile(path); string(b) != "B\n" {
		t.Fatalf("remediation did not leave the second rule's content: %q", b)
	}
	if err := runRollback(context.Background(), dbPath, []string{"--start", sid, "--host=" + host, "--quiet"}); err != nil {
		t.Fatalf("rollback --start: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "original\n" {
		t.Fatalf("after rollback --start the file holds %q, want the original bytes", b)
	}
}

// unrestoredFindRollback is the real result of a find-based file_permissions
// rollback that stopped with members unrestored: a chmod stand-in fails on
// the third of four members.
func unrestoredFindRollback(t *testing.T) *api.RollbackResult {
	t.Helper()
	bin := t.TempDir()
	for name, body := range map[string]string{
		"chown": "exit 0",
		"chmod": `case "$2" in *fail-here*) echo "chmod: forced failure" >&2; exit 1 ;; esac; exit 0`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	oldPath := os.Getenv("PATH")
	t.Setenv("PATH", bin+":"+oldPath)
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	defer func() { _ = os.Setenv("PATH", oldPath) }()
	dir := t.TempDir()
	files := make([]interface{}, 4)
	for i := range files {
		name := fmt.Sprintf("f%d", i)
		if i == 2 {
			name = "fail-here"
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		files[i] = map[string]interface{}{"path": p, "mode": "644", "owner": "x", "group": "x",
			"uid": strconv.Itoa(os.Getuid()), "gid": strconv.Itoa(os.Getgid())}
	}
	pre := &api.PreState{Mechanism: "file_permissions", Capturable: true,
		Data: map[string]interface{}{"find_based": true, "find_paths": []interface{}{dir}, "files": files}}
	res, err := filepermissions.New().Rollback(context.Background(), local.New(), pre)
	if err != nil {
		t.Fatal(err)
	}
	if res.Success || !strings.Contains(res.Detail, "the remaining 2 file(s) are not restored") {
		t.Fatalf("the find rollback did not leave members unrestored: %+v", res)
	}
	return res
}

// runStartJSON runs rollback --start with JSON output and returns the decoded
// result and the command's error.
func runStartJSON(t *testing.T, dbPath, sid, host string) (rollbackStartResult, error) {
	t.Helper()
	id, err := uuid.Parse(sid)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	outC := make(chan []byte)
	go func() { b, _ := io.ReadAll(r); outC <- b }()
	runErr := runRollbackStart(context.Background(), dbPath, id, api.HostConfig{Hostname: host}, "json", false)
	_ = w.Close()
	os.Stdout = old
	var res rollbackStartResult
	if err := json.Unmarshal(<-outC, &res); err != nil {
		t.Fatalf("decode --start output: %v", err)
	}
	return res, runErr
}

// --start undoes newest first and stops at the first rollback that fails, or
// that is partial without a recorded runtime-residue outcome: the older
// transaction is left in place and listed, and the command exits non-zero.
// A partial rollback whose outcome is recorded as runtime residue only (its
// files restored) is counted as partial, and the older ones still
// run; the command still exits non-zero. The failed case is a find-based
// file_permissions rollback that left members unrestored, which classifies
// as failed, not partial.
//
// @spec cli-rollback-session-aware
// @ac AC-21
// @spec handler-file-permissions
// @ac AC-12
func TestRollbackStart_StopsAtAnIncompleteRollbackAndExitsNonZero(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	t.Run("handler-file-permissions/AC-12", func(t *testing.T) {})
	localSSH(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	const host = "fixture.invalid"
	dbPath := filepath.Join(t.TempDir(), "store.db")
	var rules []*api.Rule
	for _, name := range []string{"oldest", "middle", "newest"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("before\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rules = append(rules, writeRule(name, p, "after"))
	}
	sid := remediateSession(t, dbPath, host, rules...)
	failed := unrestoredFindRollback(t)
	ruleOf := map[uuid.UUID]string{}
	{
		svc, err := kensa.Default(context.Background(), dbPath)
		if err != nil {
			t.Fatal(err)
		}
		refs, err := svc.CommittedTxnIDs(context.Background(), uuid.MustParse(sid))
		_ = svc.Close()
		if err != nil || len(refs) != 3 {
			t.Fatalf("session refs: %v %v", refs, err)
		}
		for _, r := range refs {
			ruleOf[r.TxnID] = r.RuleID
		}
	}
	partial := &api.RollbackResult{Success: false, PartialRestore: true, Detail: "the running state clears on reboot"}
	for _, tc := range []struct {
		name    string
		middle  *api.RollbackResult
		residue bool
		asked   string
		failed  int
		partial int
		skipped []string
	}{
		{"failed", failed, false, "newest,middle", 1, 0, []string{"oldest"}},
		{"partial", partial, false, "newest,middle", 0, 1, []string{"oldest"}},
		{"runtime residue", partial, true, "newest,middle,oldest", 0, 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked []string
			prev := openTxnRollbacker
			defer func() { openTxnRollbacker = prev }()
			openTxnRollbacker = func(context.Context, string, uuid.UUID, api.HostConfig, []uuid.UUID) (hostRollback, func(), error) {
				return hostRollback{
					rollback: func(_ context.Context, txnID uuid.UUID) (*api.RollbackResult, error) {
						asked = append(asked, ruleOf[txnID])
						if ruleOf[txnID] == "middle" {
							return tc.middle, nil
						}
						return &api.RollbackResult{Success: true}, nil
					},
					residueStanding: func(_ context.Context, txnID uuid.UUID) (bool, error) {
						return tc.residue && ruleOf[txnID] == "middle", nil
					},
				}, func() {}, nil
			}
			res, err := runStartJSON(t, dbPath, sid, host)
			if err == nil {
				t.Fatalf("--start exited zero after a %s rollback: %+v", tc.name, res)
			}
			if strings.Join(asked, ",") != tc.asked {
				t.Fatalf("rollbacks attempted: %v, want %s", asked, tc.asked)
			}
			var skipped []string
			for _, s := range res.NotAttempted {
				skipped = append(skipped, s.RuleID)
			}
			if res.Attempted != len(asked) || res.Succeeded != len(asked)-1 || res.Failed != tc.failed || res.Partial != tc.partial ||
				res.Order != "start_order" || strings.Join(skipped, ",") != strings.Join(tc.skipped, ",") {
				t.Fatalf("result: %+v", res)
			}
		})
	}
}

// txnsOf returns a session's committed transaction ids, earliest first.
func txnsOf(t *testing.T, dbPath, sid string) []uuid.UUID {
	t.Helper()
	svc, err := kensa.Default(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Close() }()
	refs, err := svc.CommittedTxnIDs(context.Background(), uuid.MustParse(sid))
	if err != nil {
		t.Fatal(err)
	}
	out := make([]uuid.UUID, len(refs))
	for i, r := range refs {
		out[i] = r.TxnID
	}
	return out
}

// A rollback is refused, with nothing changed, while a newer transaction on
// the host may still hold a change made over it, whether the older one is
// asked for by session (--start) or by transaction (--txn); undone newest
// first, the file ends at its original bytes. These are the three orders
// that ended at the intermediate content with exit 0 before: two sessions
// rolled back oldest first, two transactions by --txn oldest first, and a
// --txn of the older one before --start of their session.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestRollback_RefusesAnOlderTransactionUnderANewerOne(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	const host = "fixture.invalid"
	setup := func(t *testing.T) (dbPath, path string) {
		localSSH(t)
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path = filepath.Join(dir, "shared.conf")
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
	refused := func(t *testing.T, err error, what string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "nothing was changed") || !strings.Contains(err.Error(), "newer transactions on the same host") {
			t.Fatalf("%s was not refused under the newer transaction: %v", what, err)
		}
	}
	ctx := context.Background()
	t.Run("two sessions, the older first", func(t *testing.T) {
		dbPath, path := setup(t)
		s1 := remediateSession(t, dbPath, host, writeRule("write-a", path, "A"))
		s2 := remediateSession(t, dbPath, host, writeRule("write-b", path, "B"))
		refused(t, runRollback(ctx, dbPath, []string{"--start", s1, "--host=" + host, "--quiet"}), "--start of the older session")
		holds(t, path, "B\n", "after the refused --start")
		if err := runRollback(ctx, dbPath, []string{"--start", s2, "--host=" + host, "--quiet"}); err != nil {
			t.Fatal(err)
		}
		if err := runRollback(ctx, dbPath, []string{"--start", s1, "--host=" + host, "--quiet"}); err != nil {
			t.Fatal(err)
		}
		holds(t, path, "original\n", "after both sessions, newest first,")
	})
	t.Run("two transactions by --txn, the older first", func(t *testing.T) {
		dbPath, path := setup(t)
		sid := remediateSession(t, dbPath, host, writeRule("write-a", path, "A"), writeRule("write-b", path, "B"))
		ids := txnsOf(t, dbPath, sid)
		refused(t, runRollback(ctx, dbPath, []string{"--txn", ids[0].String(), "--host=" + host, "--quiet"}), "--txn of the older transaction")
		holds(t, path, "B\n", "after the refused --txn")
		for _, id := range []uuid.UUID{ids[1], ids[0]} {
			if err := runRollback(ctx, dbPath, []string{"--txn", id.String(), "--host=" + host, "--quiet"}); err != nil {
				t.Fatal(err)
			}
		}
		holds(t, path, "original\n", "after both, newest first,")
	})
	t.Run("--txn of the older one, then --start", func(t *testing.T) {
		dbPath, path := setup(t)
		sid := remediateSession(t, dbPath, host, writeRule("write-a", path, "A"), writeRule("write-b", path, "B"))
		ids := txnsOf(t, dbPath, sid)
		refused(t, runRollback(ctx, dbPath, []string{"--txn", ids[0].String(), "--host=" + host, "--quiet"}), "--txn of the older transaction")
		if err := runRollback(ctx, dbPath, []string{"--start", sid, "--host=" + host, "--quiet"}); err != nil {
			t.Fatal(err)
		}
		holds(t, path, "original\n", "after --start")
	})
}

// --start of a session with nothing left to roll back prints no order.
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestRollbackStart_NothingLeftPrintsNoOrder(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	localSSH(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "f.conf")
	if err := os.WriteFile(path, []byte("original\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const host = "fixture.invalid"
	dbPath := filepath.Join(t.TempDir(), "store.db")
	sid := remediateSession(t, dbPath, host, writeRule("write-a", path, "A"))
	if res, err := runStartJSON(t, dbPath, sid, host); err != nil || res.Order != "start_order" {
		t.Fatalf("first --start: %+v, %v", res, err)
	}
	res, err := runStartJSON(t, dbPath, sid, host)
	if err != nil || res.Attempted != 0 || res.Order != "" {
		t.Fatalf("--start with nothing left: %+v, %v", res, err)
	}
	var buf strings.Builder
	writeRollbackStartText(&buf, &res)
	if strings.Contains(buf.String(), "order:") {
		t.Fatalf("--start with nothing left printed an order:\n%s", buf.String())
	}
}

// --start of a session with a newer transaction outside it, on the same
// host, is refused before it opens a connection to the host.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestRollbackStart_RefusesUnderANewerSessionWithoutConnecting(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	localSSH(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "shared.conf")
	if err := os.WriteFile(path, []byte("original\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const host = "fixture.invalid"
	dbPath := filepath.Join(t.TempDir(), "store.db")
	s1 := remediateSession(t, dbPath, host, writeRule("write-a", path, "A"))
	s2 := remediateSession(t, dbPath, host, writeRule("write-b", path, "B"))
	prev := openTxnRollbacker
	defer func() { openTxnRollbacker = prev }()
	openTxnRollbacker = func(context.Context, string, uuid.UUID, api.HostConfig, []uuid.UUID) (hostRollback, func(), error) {
		t.Fatal("--start connected to the host before refusing")
		return hostRollback{}, nil, nil
	}
	err := runRollback(context.Background(), dbPath, []string{"--start", s1, "--host=" + host, "--quiet"})
	if err == nil || !strings.Contains(err.Error(), "newer transactions on the same host") || !strings.Contains(err.Error(), "kensa --db "+shellWord(dbPath)+" rollback --txn "+txnsOf(t, dbPath, s2)[0].String()) {
		t.Fatalf("not refused naming the newer transaction: %v", err)
	}
}

// sysctlShim puts a sysctl stand-in on PATH that keeps each key's runtime
// value in a directory. While the file named fail exists there, a write
// fails, as it does on a host where the runtime value cannot be set back.
func sysctlShim(t *testing.T) (failOn func()) {
	t.Helper()
	bin, state := t.TempDir(), t.TempDir()
	body := `#!/bin/sh
S='` + state + `'
case "$1" in
  -n) cat "$S/$2" 2>/dev/null || echo 0 ;;
  -w) [ -e "$S/fail" ] && { echo "sysctl: permission denied" >&2; exit 1; }
      kv=$2; printf '%s\n' "${kv#*=}" > "$S/${kv%%=*}" ;;
  *) exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "sysctl"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	return func() {
		if err := os.WriteFile(filepath.Join(state, "fail"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// sysctlRule sets key to value and writes it to persistFile with sysctl_set.
func sysctlRule(id, key, value, persistFile string) *api.Rule {
	return &api.Rule{
		ID: id, Title: id, Severity: "low", Transactional: true,
		Implementations: []api.Implementation{{
			Default: true,
			Check: api.Check{Method: "command", Params: api.Params{
				"run":           "grep -qx '" + key + " = " + value + "' '" + persistFile + "'",
				"expected_exit": 0,
			}},
			Remediation: api.Remediation{Mechanism: "sysctl_set", Params: api.Params{
				"key": key, "value": value, "persist_file": persistFile,
			}},
		}},
	}
}

// Two sysctl_set rules share one persist file, and each writes the whole
// file. Rolled back with the runtime write failing, both restore the file
// and leave running state: --start counts both partial, rolls back the
// older one under the newer, and the file ends at its original bytes. The
// newer transaction's pre-state holds the older rule's file, so neither a
// rerun of --start nor --txn of it may restore its file again.
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestRollbackStart_AFilesRestoredTransactionIsNotRestoredAgain(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	localSSH(t)
	failOn := sysctlShim(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	persist := filepath.Join(dir, "99-shared.conf")
	if err := os.WriteFile(persist, []byte("# original\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const host = "fixture.invalid"
	dbPath := filepath.Join(t.TempDir(), "store.db")
	sid := remediateSession(t, dbPath, host,
		sysctlRule("a-older", "kernel.fixture_a", "1", persist),
		sysctlRule("b-newer", "kernel.fixture_b", "1", persist))
	ids := txnsOf(t, dbPath, sid)
	holds := func(when string) {
		t.Helper()
		if b, _ := os.ReadFile(persist); string(b) != "# original\n" {
			t.Fatalf("%s the persist file holds %q, not its original bytes", when, b)
		}
	}
	failOn()
	res, err := runStartJSON(t, dbPath, sid, host)
	if err == nil || res.Partial != 2 || len(res.NotAttempted) != 0 {
		t.Fatalf("first --start: %+v, %v", res, err)
	}
	for _, e := range res.PerTxn {
		if !e.RuntimePending {
			t.Fatalf("%s was not reported as files restored with running state pending", e.RuleID)
		}
	}
	holds("after the first --start")
	res, err = runStartJSON(t, dbPath, sid, host)
	if err != nil || res.Attempted != 0 || len(res.FilesRestored) != 2 {
		t.Fatalf("rerun of --start: %+v, %v", res, err)
	}
	holds("after a rerun of --start")
	err = runRollback(context.Background(), dbPath, []string{"--txn", ids[1].String(), "--host=" + host, "--quiet"})
	if err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("--txn of the newer transaction was not refused: %v", err)
	}
	holds("after --txn of the newer transaction")
}

// A session holds a good change, then a rule whose apply failed and changed
// nothing, then another good change. The failed transaction holds nothing
// Kensa could restore, so it does not hold the older change back: --start
// restores both good changes. Its record cannot show that the failed write
// changed nothing, so --start names it as a member that may have written
// and exits non-zero.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestRollbackStart_AFailedApplyInTheSessionDoesNotLockItOut(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	if os.Geteuid() == 0 {
		t.Skip("the failed apply is a write refused by file permissions, which root is not refused")
	}
	localSSH(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	first, last := filepath.Join(dir, "first.conf"), filepath.Join(dir, "last.conf")
	locked := filepath.Join(t.TempDir(), "locked")
	if err := os.Mkdir(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(locked, "blocked.conf")
	for _, p := range []string{first, last, blocked} {
		if err := os.WriteFile(p, []byte("original\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(blocked, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	const host = "fixture.invalid"
	dbPath := filepath.Join(t.TempDir(), "store.db")
	ctx := context.Background()
	svc, err := kensa.Default(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	out, err := svc.Remediate(ctx, api.HostConfig{Hostname: host}, []*api.Rule{
		writeRule("a-good", first, "A"), writeRule("b-fails", blocked, "B"), writeRule("c-good", last, "C"),
	})
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[string]api.TransactionStatus{}
	for _, tx := range out.Transactions {
		statuses[tx.Envelope.RuleID] = tx.Status
	}
	if statuses["a-good"] != api.StatusCommitted || statuses["c-good"] != api.StatusCommitted || statuses["b-fails"] != api.StatusRollbackFailed {
		t.Fatalf("fixture statuses %v", statuses)
	}
	sid, err := svc.RecordRemediateSession(ctx, host, out)
	_ = svc.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := runRollback(ctx, dbPath, []string{"--start", sid.String(), "--host=" + host, "--quiet"}); err == nil ||
		!strings.Contains(err.Error(), "0 failed and 0 partial of 2 transaction rollback(s) attempted") || !strings.Contains(err.Error(), "1 member(s) not rolled back may have changed the host") {
		t.Fatalf("--start does not restore both good changes and name the failed member: %v", err)
	}
	for _, p := range []string{first, last, blocked} {
		if b, _ := os.ReadFile(p); string(b) != "original\n" {
			t.Fatalf("%s holds %q after --start", p, b)
		}
	}
}

// After --start rolled back both transactions of a session that changed
// one file, a rollback of the newer one, through --txn or the library's
// Rollback, is refused with nothing changed: writing its pre-state again
// would put back the older rule's change.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestRollback_ARolledBackTransactionIsNotRolledBackAgain(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	const host = "fixture.invalid"
	setup := func(t *testing.T) (dbPath, path string, newer uuid.UUID) {
		localSSH(t)
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path = filepath.Join(dir, "shared.conf")
		if err := os.WriteFile(path, []byte("original\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		dbPath = filepath.Join(t.TempDir(), "store.db")
		sid := remediateSession(t, dbPath, host, writeRule("write-a", path, "A"), writeRule("write-b", path, "B"))
		ids := txnsOf(t, dbPath, sid)
		if err := runRollback(context.Background(), dbPath, []string{"--start", sid, "--host=" + host, "--quiet"}); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(path); string(b) != "original\n" {
			t.Fatalf("fixture: %q after --start", b)
		}
		return dbPath, path, ids[1]
	}
	holds := func(t *testing.T, path string) {
		t.Helper()
		if b, _ := os.ReadFile(path); string(b) != "original\n" {
			t.Fatalf("the file holds %q after the refused rollback, not its original bytes", b)
		}
	}
	t.Run("--txn", func(t *testing.T) {
		dbPath, path, newer := setup(t)
		err := runRollback(context.Background(), dbPath, []string{"--txn", newer.String(), "--host=" + host, "--quiet"})
		if err == nil || !strings.Contains(err.Error(), "already rolled_back") || !strings.Contains(err.Error(), "nothing was changed") {
			t.Fatalf("--txn of a rolled_back transaction was not refused: %v", err)
		}
		holds(t, path)
	})
	t.Run("the library's Rollback", func(t *testing.T) {
		dbPath, path, newer := setup(t)
		ctx := context.Background()
		svc, err := kensa.Default(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer svc.Close()
		_, err = svc.Rollback(ctx, api.HostConfig{Hostname: host}, newer)
		if err == nil || !strings.Contains(err.Error(), "already rolled_back") {
			t.Fatalf("Service.Rollback of a rolled_back transaction was not refused: %v", err)
		}
		holds(t, path)
	})
}

// stepRule is a rule with several remediation steps and the given check.
func stepRule(id string, transactional bool, check string, steps ...api.RemediationStep) *api.Rule {
	return &api.Rule{
		ID: id, Title: id, Severity: "low", Transactional: transactional,
		Implementations: []api.Implementation{{
			Default:     true,
			Check:       api.Check{Method: "command", Params: api.Params{"run": check, "expected_exit": 0}},
			Remediation: api.Remediation{Steps: steps},
		}},
	}
}

func contentStep(path, content string) api.RemediationStep {
	return api.RemediationStep{Mechanism: "file_content", Params: api.Params{"path": path, "content": content + "\n"}}
}

// A newer transaction whose own run restored its step holds nothing, so
// --start rolls the older one back under it. A --txn of the newer one is
// then refused, before any change, as already restored: running its step
// again would put the older rule's content back. Its failed step's record
// cannot show it wrote nothing, so each --start names it and exits non-zero.
// The shape here is
// rollback_failed (a later step failed to apply). The partially_applied and
// errored shapes are covered at engine level
// (TestARunRestoredTransactionIsNotRestoredAgain): the local stand-in host
// cannot arm the timer a non-transactional rule needs, and cannot fail the
// signer.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestRollback_ARunRestoredTransactionIsNotRestoredAgain(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	if os.Geteuid() == 0 {
		t.Skip("the failed apply is a write refused by file permissions, which root is not refused")
	}
	const host = "fixture.invalid"
	for _, tc := range []struct {
		name   string
		status api.TransactionStatus
		newer  func(shared, blocked string) *api.Rule
	}{
		{"rollback_failed", api.StatusRollbackFailed, func(shared, blocked string) *api.Rule {
			return stepRule("b-two-step", true, "false", contentStep(shared, "B"), contentStep(blocked, "X"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			localSSH(t)
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			shared := filepath.Join(dir, "shared.conf")
			if err := os.WriteFile(shared, []byte("original\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			locked := filepath.Join(t.TempDir(), "locked")
			if err := os.Mkdir(locked, 0o755); err != nil {
				t.Fatal(err)
			}
			blocked := filepath.Join(locked, "blocked.conf")
			if err := os.WriteFile(blocked, []byte("original\n"), 0o444); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(locked, 0o555); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
			dbPath := filepath.Join(t.TempDir(), "store.db")
			ctx := context.Background()
			svc, err := kensa.Default(ctx, dbPath)
			if err != nil {
				t.Fatal(err)
			}
			out, err := svc.Remediate(ctx, api.HostConfig{Hostname: host}, []*api.Rule{writeRule("a-good", shared, "A"), tc.newer(shared, blocked)})
			if err != nil {
				t.Fatal(err)
			}
			var newer uuid.UUID
			for _, tx := range out.Transactions {
				if tx.Envelope.RuleID != "a-good" {
					if tx.Status != tc.status {
						t.Fatalf("fixture: newer status %s, want %s", tx.Status, tc.status)
					}
					newer = tx.TransactionID
				}
			}
			sid, err := svc.RecordRemediateSession(ctx, host, out)
			_ = svc.Close()
			if err != nil {
				t.Fatal(err)
			}
			holds := func(want, when string) {
				t.Helper()
				if b, _ := os.ReadFile(shared); string(b) != want {
					t.Fatalf("%s the file holds %q, want %q", when, b, want)
				}
			}
			holds("A\n", "after remediate")
			named := func(err error) bool {
				return err != nil && strings.Contains(err.Error(), "1 member(s) not rolled back may have changed the host")
			}
			if err := runRollback(ctx, dbPath, []string{"--start", sid.String(), "--host=" + host, "--quiet"}); !named(err) || !strings.Contains(err.Error(), "of 1 transaction rollback(s) attempted") {
				t.Fatalf("--start does not roll back the older member and name the newer one: %v", err)
			}
			holds("original\n", "after --start")
			err = runRollback(ctx, dbPath, []string{"--txn", newer.String(), "--host=" + host, "--quiet"})
			if err == nil || !strings.Contains(err.Error(), "already restored") || !strings.Contains(err.Error(), "nothing was changed") {
				t.Fatalf("--txn of the run-restored transaction was not refused as already restored: %v", err)
			}
			holds("original\n", "after the refused --txn")
			if err := runRollback(ctx, dbPath, []string{"--start", sid.String(), "--host=" + host, "--quiet"}); !named(err) {
				t.Fatalf("second --start: %v", err)
			}
			holds("original\n", "after a second --start")
		})
	}
}

// Two sessions interleave on one file: A1, B1, A2, B2. --start A is refused,
// and every command its refusal names runs in turn without being refused;
// then --start A and --start B finish, and the file is at its original
// bytes.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestRollbackStart_InterleavedSessionsAdviseCommandsThatRun(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	localSSH(t)
	const host = "fixture.invalid"
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(dir, "shared.conf")
	if err := os.WriteFile(shared, []byte("original\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(t.TempDir(), "store.db")
	ctx := context.Background()
	svc, err := kensa.Default(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	outs := map[string]*api.RemediationResult{}
	for _, id := range []string{"a1", "b1", "a2", "b2"} {
		out, err := svc.Remediate(ctx, api.HostConfig{Hostname: host}, []*api.Rule{writeRule(id, shared, id)})
		if err != nil {
			t.Fatal(err)
		}
		outs[id] = out
	}
	record := func(first, second string) string {
		merged := *outs[first]
		merged.Transactions = append(append([]api.TransactionResult{}, outs[first].Transactions...), outs[second].Transactions...)
		sid, err := svc.RecordRemediateSession(ctx, host, &merged)
		if err != nil {
			t.Fatal(err)
		}
		return sid.String()
	}
	sa, sb := record("a1", "a2"), record("b1", "b2")
	_ = svc.Close()
	err = runRollback(ctx, dbPath, []string{"--start", sa, "--host=" + host, "--quiet"})
	if err == nil {
		t.Fatal("--start A ran under B's newer changes")
	}
	if !strings.Contains(err.Error(), "session "+sa+" is not rolled back") || !strings.Contains(err.Error(), "then run kensa --db "+shellWord(dbPath)+" rollback --start "+sa+" again") {
		t.Fatalf("the refusal does not speak of the session and its --start: %v", err)
	}
	re := regexp.MustCompile(`kensa --db ` + regexp.QuoteMeta(shellWord(dbPath)) + ` rollback --txn ([0-9a-f-]{36})`)
	advised := re.FindAllStringSubmatch(err.Error(), -1)
	if len(advised) == 0 {
		t.Fatalf("no --txn advised: %v", err)
	}
	for _, m := range advised {
		if rerr := runRollback(ctx, dbPath, []string{"--txn", m[1], "--host=" + host, "--quiet"}); rerr != nil {
			t.Fatalf("the advised --txn %s was refused: %v", m[1], rerr)
		}
	}
	for _, sid := range []string{sa, sb} {
		if rerr := runRollback(ctx, dbPath, []string{"--start", sid, "--host=" + host, "--quiet"}); rerr != nil {
			t.Fatalf("--start %s after the advised rollbacks: %v", sid, rerr)
		}
	}
	if b, _ := os.ReadFile(shared); string(b) != "original\n" {
		t.Fatalf("the file holds %q, not its original bytes", b)
	}
}

// A session holds T1 and T3 committed on one file and, between them, T2
// that errored after its step applied (its status is set to errored in the
// store; the change it made stays). --start is refused: T2 is not in the
// plan, and T3, which is, was made over T2. The refusal names --txn T3 then
// --txn T2; each runs in turn, then --start finishes and the file is at its
// original bytes.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestRollbackStart_AnErroredMemberIsAdvisedAfterTheNewerOne(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	localSSH(t)
	const host = "fixture.invalid"
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(dir, "shared.conf")
	if err := os.WriteFile(shared, []byte("original\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(t.TempDir(), "store.db")
	sid := remediateSession(t, dbPath, host, writeRule("t1", shared, "one"), writeRule("t2", shared, "two"), writeRule("t3", shared, "three"))
	ids := txnsOf(t, dbPath, sid)
	if len(ids) != 3 {
		t.Fatalf("fixture: %d transactions in the session", len(ids))
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var t2 string
	if err := db.QueryRow(`SELECT id FROM transactions WHERE rule_id = 't2'`).Scan(&t2); err != nil {
		t.Fatal(err)
	}
	var t3 string
	if err := db.QueryRow(`SELECT id FROM transactions WHERE rule_id = 't3'`).Scan(&t3); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE transactions SET status = 'errored' WHERE id = ?`, t2); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	ctx := context.Background()
	err = runRollback(ctx, dbPath, []string{"--start", sid, "--host=" + host, "--quiet"})
	if err == nil {
		t.Fatal("--start ran over an errored member that holds a change")
	}
	re := regexp.MustCompile(`kensa --db ` + regexp.QuoteMeta(shellWord(dbPath)) + ` rollback --txn ([0-9a-f-]{36})`)
	var advised []string
	for _, m := range re.FindAllStringSubmatch(err.Error(), -1) {
		advised = append(advised, m[1])
	}
	if strings.Join(advised, " ") != t3+" "+t2 {
		t.Fatalf("advised %v, want --txn %s then --txn %s: %v", advised, t3, t2, err)
	}
	for _, id := range advised {
		if rerr := runRollback(ctx, dbPath, []string{"--txn", id, "--host=" + host, "--quiet"}); rerr != nil {
			t.Fatalf("the advised --txn %s was refused: %v", id, rerr)
		}
	}
	if rerr := runRollback(ctx, dbPath, []string{"--start", sid, "--host=" + host, "--quiet"}); rerr != nil {
		t.Fatalf("--start after the advised rollbacks: %v", rerr)
	}
	if b, _ := os.ReadFile(shared); string(b) != "original\n" {
		t.Fatalf("the file holds %q, not its original bytes", b)
	}
}
