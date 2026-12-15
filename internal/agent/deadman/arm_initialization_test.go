//go:build linux

package deadman

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// @spec agent-stdio-subcommand
// @ac AC-10
func TestRejectedFirstArmDoesNotInitializeOwnership(t *testing.T) {
	t.Log("// @spec agent-stdio-subcommand")
	t.Log("// @ac AC-10")
	if os.Getenv("KENSA_REJECTED_ARM_CONTROL") != "1" {
		command := exec.Command(os.Args[0], "-test.run=^TestRejectedFirstArmDoesNotInitializeOwnership$", "-test.v")
		command.Env = append(os.Environ(), "KENSA_REJECTED_ARM_CONTROL=1")
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated first-arm control: %v\n%s", err, output)
		}
		return
	}
	var before, after int32
	if err := unix.Prctl(unix.PR_GET_CHILD_SUBREAPER, uintptr(unsafe.Pointer(&before)), 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if before != 0 {
		t.Fatal("isolated fixture already initialized ownership")
	}
	a := New()
	a.StartShutdown(nil)
	if _, err := a.ArmDeadman("late-first", time.Minute, nil); !errors.Is(err, ErrShuttingDown) {
		t.Fatalf("late first arm: %v", err)
	}
	if err := unix.Prctl(unix.PR_GET_CHILD_SUBREAPER, uintptr(unsafe.Pointer(&after)), 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatal("rejected Arm initialized process ownership before checking shutdown")
	}
	if a.ActiveCount() != 0 {
		t.Fatal("rejected Arm allocated a reservation")
	}
}

// @spec agent-stdio-subcommand
// @ac AC-09
func TestParentLossBeforeAndDuringArm(t *testing.T) {
	t.Log("// @spec agent-stdio-subcommand")
	t.Log("// @ac AC-09")
	for _, pid := range []int{0, 1, os.Getpid()} {
		a := New()
		a.parentPID = pid
		if _, err := a.ArmDeadman("late", time.Minute, nil); !errors.Is(err, ErrShuttingDown) || a.ActiveCount() != 0 {
			t.Fatalf("parent %d: late arm %v", pid, err)
		}
		if _, _, err := a.BeginMutation(); !errors.Is(err, ErrShuttingDown) {
			t.Fatalf("parent %d: late mutation %v", pid, err)
		}
	}
	a := New()
	// Model reparenting after reservation but before opening the descriptor.
	a.beforeAllocate = func() { a.parentPID = os.Getpid() }
	marker := t.TempDir() + "/restored"
	if _, err := a.ArmDeadman("reserved", time.Minute, []string{fmt.Sprintf("printf once >> %q", marker)}); err != nil {
		t.Fatal(err)
	}
	waitFile(t, marker)
	if err := joinDrain(t, a); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "once" {
		t.Fatalf("reserved recovery: %q %v", data, err)
	}
}
