package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const fdHelperEnv = "KENSA_TEST_FD_HELPER"

// TestAgentFDHelper is the child of TestAgentStart_ChildHoldsNoDescriptorToCopy.
// It starts with fd 3 open on the unlinked copy, as the start script leaves
// the agent, optionally runs the agent's marking, and prints the targets of
// the descriptors a command it starts holds.
func TestAgentFDHelper(t *testing.T) {
	mode := os.Getenv(fdHelperEnv)
	if mode == "" {
		t.Skip("helper process only")
	}
	if mode == "fallback" {
		closeRangeCloexec = func() error { return syscall.ENOSYS }
	}
	if mode == "mark" || mode == "fallback" {
		if err := markInheritedFDsCloseOnExec(); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command("sh", "-c", `for f in /proc/self/fd/*; do readlink "$f"; done; true`).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	os.Stdout.Write(out)
}

// The agent starts with fd 3 open on the unlinked copy it runs from. After
// the marking that runAgent does first, a command the agent starts holds no
// descriptor to that copy. The unmarked run shows the test would see one.
//
// @spec agent-bootstrap
// @ac AC-13
func TestAgentStart_ChildHoldsNoDescriptorToCopy(t *testing.T) {
	t.Run("agent-bootstrap/AC-13", func(t *testing.T) {})
	copyPath := filepath.Join(t.TempDir(), "agent-copy")
	if err := os.WriteFile(copyPath, []byte("copy"), 0o700); err != nil {
		t.Fatal(err)
	}
	run := func(mode string) string {
		f, err := os.Open(copyPath)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		cmd := exec.Command(os.Args[0], "-test.run=^TestAgentFDHelper$", "-test.count=1")
		cmd.Env = append(os.Environ(), fdHelperEnv+"="+mode)
		cmd.ExtraFiles = []*os.File{f} // fd 3 in the child, not close-on-exec
		if err := os.Remove(copyPath); err != nil {
			t.Fatal(err)
		}
		defer os.WriteFile(copyPath, []byte("copy"), 0o700) //nolint:errcheck // recreated for the next run
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("helper (%s): %v: %s", mode, err, out)
		}
		return string(out)
	}
	if out := run("plain"); !strings.Contains(out, copyPath) {
		t.Fatalf("control: without the marking the child should hold the copy; its descriptors:\n%s", out)
	}
	// fallback: close_range refused, as on a kernel before 5.11.
	for _, mode := range []string{"mark", "fallback"} {
		if out := run(mode); strings.Contains(out, copyPath) {
			t.Errorf("%s: after the marking a child still holds the copy:\n%s", mode, out)
		}
	}
}

// runAgent marks the descriptors before anything else, and refuses to start
// when that fails.
//
// @spec agent-bootstrap
// @ac AC-13
func TestRunAgent_MarksDescriptorsFirst(t *testing.T) {
	t.Run("agent-bootstrap/AC-13", func(t *testing.T) {})
	want := errors.New("marking failed")
	old := markAgentFDs
	markAgentFDs = func() error { return want }
	t.Cleanup(func() { markAgentFDs = old })
	if err := runAgent([]string{"--stdio"}); !errors.Is(err, want) {
		t.Fatalf("runAgent must stop on the marking error; got %v", err)
	}
}
