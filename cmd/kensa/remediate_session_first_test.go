package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/store"
)

// writeFileRule writes a rule that sets path's content to "changed\n" and is
// met once it holds; after, when set, names the rule it must run after.
func writeFileRule(t *testing.T, dir, ruleID, path, after string) {
	t.Helper()
	if strings.ContainsAny(path, "'\"$`\\ ") {
		t.Skip("temporary path needs quoting: " + path)
	}
	body := "id: " + ruleID + `
title: Set a test file
description: test rule
rationale: test rule
severity: low
category: system
tags: [test]
`
	if after != "" {
		body += "depends_on: [" + after + "]\n"
	}
	body += `implementations:
  - default: true
    check:
      method: command
      run: "grep -qx changed ` + path + `"
      expected_exit: 0
    remediation:
      mechanism: file_content
      path: "` + path + `"
      content: "changed\n"
`
	if err := os.WriteFile(filepath.Join(dir, ruleID+".yml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// sessionRig is a store, a rule directory and files on this machine, reached
// through an ssh stand-in that runs every command here.
type sessionRig struct {
	dir, db, rules string
	targets        []string
}

func newSessionRig(t *testing.T, rules int, shimHook string) *sessionRig {
	t.Helper()
	dir := t.TempDir()
	r := &sessionRig{dir: dir, db: filepath.Join(dir, "store.db"), rules: filepath.Join(dir, "rules")}
	if err := os.MkdirAll(r.rules, 0o700); err != nil {
		t.Fatal(err)
	}
	after := ""
	for i := 0; i < rules; i++ {
		target := filepath.Join(dir, "target-"+string(rune('a'+i)))
		if err := os.WriteFile(target, []byte("before\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		id := "rule-" + string(rune('a'+i))
		writeFileRule(t, r.rules, id, target, after)
		after = id
		r.targets = append(r.targets, target)
	}
	installShim(t, dir, execShim(cliProbeCase()+shimHook))
	return r
}

func (r *sessionRig) argv(extra ...string) []string {
	return append([]string{"--db", r.db, "remediate", "--host=fixture.invalid", "--user=fixture", "--rules-dir=" + r.rules}, extra...)
}

// content reads one target.
func content(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// rollbackSessions returns the ids and committed counts `rollback --list`
// reports.
func rollbackSessions(t *testing.T, db string) map[string]int {
	t.Helper()
	code, out, errOut := runCLICapture(t, "--db", db, "rollback", "--list", "--format=json")
	if code != 0 {
		t.Fatalf("rollback --list exit %d:\n%s", code, errOut)
	}
	var doc struct {
		Sessions []struct {
			SessionID    string `json:"id"`
			TxnCommitted int    `json:"txn_committed"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("rollback --list output: %v\n%s", err, out)
	}
	got := map[string]int{}
	for _, s := range doc.Sessions {
		got[s.SessionID] = s.TxnCommitted
	}
	return got
}

// runCLIStdoutLost drives runCLI with stdout a pipe whose reader goes away
// as loss says, and returns the exit code and stderr. It fails the test when
// a mid-run loss never happened.
func runCLIStdoutLost(t *testing.T, loss stdoutLoss, argv ...string) (int, string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = wOut, wErr
	errC := make(chan string)
	go func() { errC <- readAll(rErr) }()
	done := make(chan struct{})
	taken := closeWhenReady(t, loss, rOut, done)
	code := runCLI(argv)
	close(done)
	_ = wOut.Close()
	_ = wErr.Close()
	stderr := <-errC
	os.Stdout, os.Stderr = oldOut, oldErr
	if !<-taken {
		_ = rOut.Close()
		t.Errorf("the run never reached the host, so its stdout was not lost mid-run:\n%s", stderr)
	}
	return code, stderr
}

// TestRemediateRecordsItsSessionWhenItsOutputCannotBeWritten: the reader of
// stdout went away after the host was reached, so the result could not be
// written: the run exits non-zero, and the change is still a rollback session
// that `rollback --start` restores.
//
// @spec cli-validate-before-connect
// @ac AC-03
func TestRemediateRecordsItsSessionWhenItsOutputCannotBeWritten(t *testing.T) {
	t.Log("// @spec cli-validate-before-connect\n// @ac AC-03")
	loss, hook := lossMidRun(t)
	r := newSessionRig(t, 1, hook)
	code, errOut := runCLIStdoutLost(t, loss, r.argv("-o=json")...)
	if code != 1 {
		t.Fatalf("a result that could not be written exited %d, want 1:\n%s", code, errOut)
	}
	if got := content(t, r.targets[0]); got != "changed\n" {
		t.Fatalf("the remediation did not run (target %q):\n%s", got, errOut)
	}
	sessions := rollbackSessions(t, r.db)
	if len(sessions) != 1 {
		t.Fatalf("want one rollback session after the change, got %v:\n%s", sessions, errOut)
	}
	var id string
	for k, n := range sessions {
		id = k
		if n != 1 {
			t.Errorf("session %s holds %d committed transactions, want 1", k, n)
		}
	}
	if !strings.Contains(errOut, id) {
		t.Errorf("stderr does not name the session %s that holds the change:\n%s", id, errOut)
	}
	code, out, rbErr := runCLICapture(t, "--db", r.db, "rollback", "--start="+id, "--host=fixture.invalid", "--user=fixture")
	if code != 0 {
		t.Fatalf("rollback --start exit %d:\n%s\n%s", code, out, rbErr)
	}
	if got := content(t, r.targets[0]); got != "before\n" {
		t.Errorf("rollback --start left %q, want the original", got)
	}
}

// sessionIDs returns the ids in the store's sessions table, or nil while the
// store cannot be read.
func sessionIDs(db string) []string {
	h, err := sql.Open("sqlite", db)
	if err != nil {
		return nil
	}
	defer func() { _ = h.Close() }()
	rows, err := h.Query(`SELECT id FROM sessions`)
	if err != nil {
		return nil
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	return ids
}

// TestRemediateRecordsItsSessionBeforeItWritesAnOutputFile: the -o
// destination is a FIFO whose pipe buffer the test has filled, so writing the
// result waits until the test reads. The rollback session that holds the
// change is in the store while that write waits, and the test reads only once
// the session is seen. Then the result is written, the run exits 0, and the
// session is the one that holds the change.
//
// @spec cli-validate-before-connect
// @ac AC-03
func TestRemediateRecordsItsSessionBeforeItWritesAnOutputFile(t *testing.T) {
	t.Log("// @spec cli-validate-before-connect\n// @ac AC-03")
	r := newSessionRig(t, 1, "")
	fifo := filepath.Join(t.TempDir(), "result.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	// Opened read-write, a FIFO never blocks the open, and this handle keeps
	// the pipe and its buffer alive. Fill the buffer: a write that would
	// block gives up at the deadline, having written what fits.
	h, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close(); _ = os.Remove(fifo) })
	if err := h.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	fill, err := h.Write(make([]byte, 1<<22))
	if !errors.Is(err, os.ErrDeadlineExceeded) || fill == 0 {
		t.Fatalf("filling the FIFO's buffer: wrote %d bytes, %v", fill, err)
	}

	raw, err := json.Marshal(r.argv("-o=json:" + fifo))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperKensaCLI$")
	cmd.Env = append(os.Environ(), helperArgvEnv+"="+string(raw))
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		exited <- <-exited
	})

	// Poll the store until the session appears. The buffer is full and no
	// one reads it, so the run cannot finish writing its result: the session
	// can only be there because it was recorded first.
	var seen []string
	deadline := time.After(30 * time.Second)
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for len(seen) == 0 {
		select {
		case err := <-exited:
			exited <- err
			t.Fatalf("the run ended (%v) while its result could not be written:\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
		case <-deadline:
			t.Fatalf("no rollback session in the store after 30 s while the -o write waited:\n%s", stderr.String())
		case <-tick.C:
			seen = sessionIDs(r.db)
		}
	}
	if len(seen) != 1 {
		t.Fatalf("want one session while the write waits, got %v", seen)
	}

	// Read until the run has ended and the pipe is empty. This handle also
	// writes, so the pipe never reports its end; a read that finds nothing
	// within its deadline after the run ended means everything was read.
	var got []byte
	buf := make([]byte, 1<<16)
	var runErr error
	ended := false
	stop := time.Now().Add(30 * time.Second)
	for {
		if time.Now().After(stop) {
			t.Fatalf("the run did not end within 30 s of the FIFO being read:\n%s", stderr.String())
		}
		if err := h.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		n, err := h.Read(buf)
		got = append(got, buf[:n]...)
		if err == nil {
			continue
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		if ended {
			break
		}
		select {
		case runErr = <-exited:
			exited <- runErr
			ended = true
		default:
		}
	}
	if runErr != nil {
		t.Fatalf("exit %v once the FIFO was read:\n%s", runErr, stderr.String())
	}
	if len(got) < fill || !json.Valid(got[fill:]) {
		t.Errorf("the FIFO did not carry the filler then a JSON result (%d bytes read, %d filler):\n%s", len(got), fill, got[min(fill, len(got)):])
	}
	if got := content(t, r.targets[0]); got != "changed\n" {
		t.Fatalf("the remediation did not run (target %q)", got)
	}
	sessions := rollbackSessions(t, r.db)
	if n, ok := sessions[seen[0]]; len(sessions) != 1 || !ok || n != 1 {
		t.Errorf("want session %s alone, holding one committed transaction; got %v", seen[0], sessions)
	}
}

// TestRemediateRecordsItsSessionWhenItsOSCALFileCannotBeWritten: the --oscal
// destination passed the check before the host was reached, then its
// directory went away: the run exits non-zero and names on stderr the
// rollback session that holds the change, as for a -o file.
//
// @spec cli-validate-before-connect
// @ac AC-03
func TestRemediateRecordsItsSessionWhenItsOSCALFileCannotBeWritten(t *testing.T) {
	t.Log("// @spec cli-validate-before-connect\n// @ac AC-03")
	out := t.TempDir()
	if strings.ContainsAny(out, "'\"$`\\") {
		t.Skip("temporary path needs quoting: " + out)
	}
	gone := filepath.Join(out, "gone")
	if err := os.MkdirAll(gone, 0o700); err != nil {
		t.Fatal(err)
	}
	// The run removes the destination's directory when it reaches target-a.
	r := newSessionRig(t, 1, "case \"$last\" in *target-a*) rmdir '"+gone+"' 2>/dev/null;; esac\n")
	t.Setenv("KENSA_SIGNING_KEY", "")
	code, out2, errOut := runCLICapture(t, r.argv("--oscal="+filepath.Join(gone, "ar.json"))...)
	if _, err := os.Stat(gone); !os.IsNotExist(err) {
		t.Fatalf("the run never reached the host, so the destination stayed (stat err %v):\n%s", err, errOut)
	}
	if code == 0 {
		t.Errorf("an OSCAL file that could not be written exited 0:\n%s\n%s", out2, errOut)
	}
	if got := content(t, r.targets[0]); got != "changed\n" {
		t.Fatalf("the remediation did not run (target %q)", got)
	}
	sessions := rollbackSessions(t, r.db)
	if len(sessions) != 1 {
		t.Fatalf("want one rollback session after the change, got %v", sessions)
	}
	for id := range sessions {
		if !strings.Contains(errOut, "a result could not be written") || !strings.Contains(errOut, id) {
			t.Errorf("stderr does not say a result could not be written and name session %s:\n%s", id, errOut)
		}
	}
}

// TestRemediateRecordsItsSessionWhenARecoverStopsItMidRun: a recover that
// takes the store between two rules stops the run after the first committed.
// The run reports its result and the error, exits 1, and the committed rule is
// a rollback session.
//
// @spec cli-validate-before-connect
// @ac AC-04
func TestRemediateRecordsItsSessionWhenARecoverStopsItMidRun(t *testing.T) {
	t.Log("// @spec cli-validate-before-connect\n// @ac AC-04")
	dir := t.TempDir()
	ready, goOn := filepath.Join(dir, "second-check"), filepath.Join(dir, "go-on")
	if strings.ContainsAny(dir, "'\"$`\\") {
		t.Skip("temporary path needs quoting: " + dir)
	}
	// Before the second rule's check runs, signal and wait: the test takes the
	// recover lock in between, so that rule's transaction is refused.
	hook := "case \"$last\" in *target-b*) if [ ! -e '" + ready + "' ]; then : > '" + ready + "'; while [ ! -e '" + goOn + "' ]; do sleep 0.05; done; fi;; esac\n"
	r := newSessionRig(t, 2, hook)
	held := make(chan *store.RecoverLock, 1)
	go func() {
		deadline := time.Now().Add(2 * time.Minute)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(ready); err == nil {
				lock, err := store.AcquireRecoverLock(store.RecoverLockPath(r.db), true)
				if err != nil {
					t.Errorf("take the recover lock: %v", err)
				}
				held <- lock
				_ = os.WriteFile(goOn, nil, 0o600)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		held <- nil
		_ = os.WriteFile(goOn, nil, 0o600)
	}()
	code, out, errOut := runCLICapture(t, r.argv("-o=json")...)
	if lock := <-held; lock != nil {
		_ = lock.Release()
	} else {
		t.Fatal("the second rule's check never ran")
	}
	if code != 1 {
		t.Fatalf("exit %d, want 1:\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if !strings.Contains(errOut, "recover") {
		t.Errorf("stderr does not report the recover that stopped the run:\n%s", errOut)
	}
	if got := content(t, r.targets[0]); got != "changed\n" {
		t.Fatalf("the first rule did not commit (target %q)", got)
	}
	if got := content(t, r.targets[1]); got != "before\n" {
		t.Fatalf("the second rule ran after the recover took the store (target %q)", got)
	}
	if !strings.Contains(out, "rule-a") {
		t.Errorf("the result of the committed rule was not written:\n%s", out)
	}
	sessions := rollbackSessions(t, r.db)
	if len(sessions) != 1 {
		t.Fatalf("want one rollback session holding the committed rule, got %v", sessions)
	}
	for k, n := range sessions {
		if n != 1 {
			t.Errorf("session %s holds %d committed transactions, want 1", k, n)
		}
	}
}
