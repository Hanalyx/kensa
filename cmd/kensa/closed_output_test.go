package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// helperArgvEnv carries the argv TestHelperKensaCLI runs as kensa.
const helperArgvEnv = "KENSA_TEST_HELPER_ARGV"

// TestHelperKensaCLI is not a test: run as a child process with helperArgvEnv
// set, it is kensa, so a parent can give it a stdout or stderr no one reads.
func TestHelperKensaCLI(t *testing.T) {
	raw := os.Getenv(helperArgvEnv)
	if raw == "" {
		t.Skip("runs only as a child process")
	}
	var argv []string
	if err := json.Unmarshal([]byte(raw), &argv); err != nil {
		os.Exit(99)
	}
	os.Exit(runCLI(argv))
}

// stdoutLoss is when the reader of a child's stdout goes away. The zero
// value closes it before the child starts. Otherwise the reader stays until
// the child, through its ssh stand-in, creates ready; then it is closed and
// goOn is created, so the child carries on with a stdout no one reads.
type stdoutLoss struct{ ready, goOn string }

// lossMidRun returns a stdoutLoss that takes the reader away when the run
// first reaches target-a on the host, and the ssh stand-in hook that pauses
// there for it.
func lossMidRun(t *testing.T) (stdoutLoss, string) {
	t.Helper()
	dir := t.TempDir()
	if strings.ContainsAny(dir, "'\"$`\\") {
		t.Skip("temporary path needs quoting: " + dir)
	}
	l := stdoutLoss{ready: filepath.Join(dir, "reached-host"), goOn: filepath.Join(dir, "go-on")}
	hook := "case \"$last\" in *target-a*) if [ ! -e '" + l.ready + "' ]; then : > '" + l.ready + "'; while [ ! -e '" + l.goOn + "' ]; do sleep 0.05; done; fi;; esac\n"
	return l, hook
}

// closeWhenReady closes reader once l.ready exists, then creates l.goOn. It
// gives up when done is closed. The returned channel reports whether the
// reader was taken away mid-run.
func closeWhenReady(t *testing.T, l stdoutLoss, reader *os.File, done <-chan struct{}) <-chan bool {
	t.Helper()
	taken := make(chan bool, 1)
	go func() {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			if _, err := os.Stat(l.ready); err == nil {
				_ = reader.Close()
				_ = os.WriteFile(l.goOn, nil, 0o600)
				taken <- true
				return
			}
			select {
			case <-done:
				taken <- false
				return
			case <-tick.C:
			}
		}
	}()
	return taken
}

// runKensaClosed runs kensa as a child whose stdout reader goes away as loss
// says, and whose stderr, when closeStderr is set, is a pipe whose reader is
// already gone. It returns the exit code and, when stderr is open, what the
// child wrote to it; it fails the test when a signal ended the child, or when
// a mid-run loss never happened.
func runKensaClosed(t *testing.T, closeStderr bool, loss stdoutLoss, argv ...string) (int, string) {
	t.Helper()
	raw, err := json.Marshal(argv)
	if err != nil {
		t.Fatal(err)
	}
	closedPipe := func() *os.File {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Close()
		return w
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperKensaCLI$")
	cmd.Env = append(os.Environ(), helperArgvEnv+"="+string(raw))
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if loss.ready == "" {
		_ = rOut.Close()
	}
	cmd.Stdout = wOut
	var stderr strings.Builder
	if closeStderr {
		cmd.Stderr = closedPipe()
	} else {
		cmd.Stderr = &stderr
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = wOut.Close()
	done := make(chan struct{})
	var taken <-chan bool
	if loss.ready != "" {
		taken = closeWhenReady(t, loss, rOut, done)
	}
	err = cmd.Wait()
	close(done)
	if taken != nil {
		if !<-taken {
			_ = rOut.Close()
			t.Errorf("kensa %s never reached the host, so its stdout was not lost mid-run:\n%s", argv[2], stderr.String())
		}
	}
	if f, ok := cmd.Stderr.(*os.File); ok {
		_ = f.Close()
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			t.Fatalf("kensa %s was ended by %v when its output closed:\n%s", argv[2], ws.Signal(), stderr.String())
		}
		return exit.ExitCode(), stderr.String()
	}
	if err != nil {
		t.Fatal(err)
	}
	return 0, stderr.String()
}

// TestACommandThatChangesAHostKeepsRunningWhenItsOutputCloses: remediate is
// not ended by a signal when the reader of its stdout goes away mid-run, nor
// rollback when stdout and stderr are closed pipes, so a run that has changed
// the host still groups its change into a rollback session, and a rollback
// still restores every member.
//
// @spec cli-validate-before-connect
// @ac AC-05
func TestACommandThatChangesAHostKeepsRunningWhenItsOutputCloses(t *testing.T) {
	t.Log("// @spec cli-validate-before-connect\n// @ac AC-05")
	t.Run("remediate -o json, stdout lost mid-run", func(t *testing.T) {
		loss, hook := lossMidRun(t)
		r := newSessionRig(t, 1, hook)
		if code, _ := runKensaClosed(t, false, loss, r.argv("-o=json")...); code == 0 {
			t.Error("a result that could not be written exited 0")
		}
		if got := content(t, r.targets[0]); got != "changed\n" {
			t.Fatalf("the remediation did not run (target %q)", got)
		}
		if s := rollbackSessions(t, r.db); len(s) != 1 {
			t.Errorf("want one rollback session after the change, got %v", s)
		}
	})
	t.Run("remediate, streamed text, stdout lost mid-run, stderr closed", func(t *testing.T) {
		loss, hook := lossMidRun(t)
		r := newSessionRig(t, 2, hook)
		if code, _ := runKensaClosed(t, true, loss, r.argv()...); code == 0 {
			t.Error("a streamed result that could not be written exited 0")
		}
		for _, target := range r.targets {
			if got := content(t, target); got != "changed\n" {
				t.Fatalf("the remediation stopped (%s is %q)", target, got)
			}
		}
		if s := rollbackSessions(t, r.db); len(s) != 1 {
			t.Errorf("want one rollback session after the change, got %v", s)
		}
	})
	t.Run("remediate, streamed text, stdout lost mid-run", func(t *testing.T) {
		loss, hook := lossMidRun(t)
		r := newSessionRig(t, 1, hook)
		code, errOut := runKensaClosed(t, false, loss, r.argv()...)
		if code == 0 {
			t.Error("a streamed result that could not be written exited 0")
		}
		if got := content(t, r.targets[0]); got != "changed\n" {
			t.Fatalf("the remediation did not run (target %q)", got)
		}
		s := rollbackSessions(t, r.db)
		if len(s) != 1 {
			t.Fatalf("want one rollback session after the change, got %v", s)
		}
		for id := range s {
			if !strings.Contains(errOut, "a result could not be written") || !strings.Contains(errOut, id) {
				t.Errorf("stderr does not say a result could not be written and name session %s:\n%s", id, errOut)
			}
		}
	})
	t.Run("rollback --start, stdout and stderr closed", func(t *testing.T) {
		r := newSessionRig(t, 2, "")
		if code, out, errOut := runCLICapture(t, r.argv()...); code != 0 {
			t.Fatalf("remediate exit %d:\n%s\n%s", code, out, errOut)
		}
		var id string
		for k := range rollbackSessions(t, r.db) {
			id = k
		}
		if code, _ := runKensaClosed(t, true, stdoutLoss{}, "--db", r.db, "rollback", "--start="+id, "--host=fixture.invalid", "--user=fixture"); code != 0 {
			t.Errorf("rollback --start exit %d", code)
		}
		for _, target := range r.targets {
			if got := content(t, target); got != "before\n" {
				t.Errorf("rollback --start left %s as %q", target, got)
			}
		}
	})
}

// TestAStderrClosedAtTheStartReachesNoChild: after protectOutput, a child
// given stderr, as the agent subprocess is, writes a diagnostic and runs to
// its end, where a pipe with no reader would have ended it.
//
// @spec cli-validate-before-connect
// @ac AC-06
func TestAStderrClosedAtTheStartReachesNoChild(t *testing.T) {
	t.Log("// @spec cli-validate-before-connect\n// @ac AC-06")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	oldErr := os.Stderr
	os.Stderr = w
	restore := protectOutput()
	defer func() {
		restore()
		os.Stderr = oldErr
		_ = w.Close()
	}()
	var out strings.Builder
	cmd := exec.Command("sh", "-c", "echo diagnostic >&2; echo finished")
	cmd.Stderr = os.Stderr
	cmd.Stdout = &out
	err = cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			t.Fatalf("the child was ended by %v writing to stderr", ws.Signal())
		}
	}
	if err != nil || out.String() != "finished\n" {
		t.Fatalf("the child did not run to its end: %v, stdout %q", err, out.String())
	}
}
