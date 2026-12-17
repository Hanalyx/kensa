package sshtest

import (
	"errors"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A holder that cannot record its pid ends at once. StartMaster must see
// that end and return 255 well before its 30 s bound.
func TestStartMasterReturnsWhenTheHolderEndsBeforeRecordingItsPid(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "absent", "m")
	start := time.Now()
	if code := StartMaster([]string{"-fN", "-o", "ControlMaster=yes", "-o", "ControlPath=" + sock}); code != 255 {
		t.Fatalf("StartMaster = %d with no place to record the pid, want 255", code)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("StartMaster took %v to see that the holder ended", took)
	}
}

// exited tells a running child from an ended one and leaves the ended
// child for its parent to wait for.
func TestExitedSeesAnEndedChildWithoutReapingIt(t *testing.T) {
	running := exec.Command("sleep", "60")
	if err := running.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = running.Process.Kill(); _ = running.Wait() }()
	if exited(running.Process.Pid) {
		t.Fatal("exited reports a running child as ended")
	}

	ended := exec.Command("sh", "-c", "exit 3")
	if err := ended.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !exited(ended.Process.Pid) {
		if time.Now().After(deadline) {
			t.Fatal("exited never reported the ended child")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Only an unreaped child still has a status to collect.
	err := ended.Wait()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
		t.Fatalf("Wait after exited = %v, want exit status 3 from a child nothing had reaped", err)
	}
}
