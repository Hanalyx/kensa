package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/Hanalyx/kensa/internal/agent/client"
	"github.com/Hanalyx/kensa/internal/agent/ownedexec"
)

// Only the child that execs the candidate inherits this restriction.
// Match the pidfd_open result in the test-no-pidfd container.
func TestAgentMissingPidfdLauncher(t *testing.T) {
	binary := os.Getenv("KENSA_PARENT_FIXTURE_BINARY")
	if binary == "" {
		return
	}
	runtime.LockOSThread()
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.SYS_PIDFD_OPEN, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&prog)), 0, 0); err != nil {
		t.Fatal(err)
	}
	runtime.KeepAlive(filter)
	if os.Getenv("KENSA_CAPTURE_PIPE_FIXTURE") != "" {
		t.Fatal(unix.Exec(binary, []string{binary, "-test.run=^TestAgentCaptureProcessFixture$"}, os.Environ()))
	}
	t.Fatal(unix.Exec(binary, []string{binary, "agent", "--stdio"}, os.Environ()))
}

// @spec agent-stdio-subcommand
// @ac AC-09
func TestAgentRecoveryParentLossWithoutPidfd(t *testing.T) {
	t.Log("// @spec agent-stdio-subcommand")
	t.Log("// @ac AC-09")
	binary := os.Getenv("KENSA_RECOVERY_TEST_BINARY")
	if binary == "" {
		dir := findRepoRootE2E(t)
		binary = filepath.Join(dir, "bin/kensa")
		if _, err := os.Stat(binary); os.IsNotExist(err) {
			binary = filepath.Join(t.TempDir(), "kensa")
			build := exec.Command("go", "build", "-tags", "netgo", "-o", binary, "./cmd/kensa")
			build.Dir = dir
			if output, err := build.CombinedOutput(); err != nil {
				t.Fatalf("build temporary agent: %v: %s", err, output)
			}
		}
	}
	if info, err := os.Stat(binary); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		t.Fatalf("expected executable agent at %q: %v", binary, err)
	}
	if err := ownedexec.Prepare(); err != nil {
		t.Fatal(err)
	}
	t.Run("full-stderr-malformed-frame", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAgentMissingPidfdLauncher$")
		cmd.Env = append(os.Environ(), "KENSA_PARENT_FIXTURE_BINARY="+binary)
		cmd.Stdin = strings.NewReader("x")
		stderr := undrainedPipe(t)
		fillPipe(t, stderr)
		cmd.Stderr = stderr
		if err := cmd.Run(); ctx.Err() != nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 {
			t.Fatalf("agent must exit 1 after a truncated frame despite full stderr: %v, context %v", err, ctx.Err())
		}
	})
	for _, schedule := range []string{"pending", "executing", "capture-full-stderr"} {
		t.Run(schedule, func(t *testing.T) {
			target, started, release, commands := fixtureCommands(t, true)
			// Distinguish the original 0600 state from the mutation even under umask 077.
			if err := os.Chmod(target, 0644); err != nil {
				t.Fatal(err)
			}
			if data, err := os.ReadFile(target); err != nil || string(data) != "mutated" {
				t.Fatalf("missing mutation: %q %v", data, err)
			}
			if data, err := os.ReadFile(filepath.Join(filepath.Dir(target), "initially-absent")); err != nil || string(data) != "created" {
				t.Fatalf("missing creation: %q %v", data, err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			pipe := func() (*os.File, *os.File) {
				r, w, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
				return r, w
			}
			in, input := pipe()
			output, out := pipe()
			diag, err := os.CreateTemp(t.TempDir(), "stderr")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = diag.Close() }()
			// The controller retains both ends of the protocol across the
			// intermediate parent's exit. Neither EOF nor SIGPIPE can trigger drain.
			parent := exec.CommandContext(ctx, "sh", "-c", `"$1" -test.run=^TestAgentMissingPidfdLauncher$ <&3 >&4 3<&- 4>&- & echo $!; read stop`, "sh", os.Args[0])
			parent.Env = append(os.Environ(), "KENSA_PARENT_FIXTURE_BINARY="+binary)
			parent.ExtraFiles = []*os.File{in, out}
			sink := diag
			capture := schedule == "capture-full-stderr"
			dir := filepath.Dir(target)
			if capture {
				// Run the same entry point with a gated native Capture handler.
				parent.Env = append(os.Environ(), "KENSA_PARENT_FIXTURE_BINARY="+os.Args[0], "KENSA_CAPTURE_PIPE_FIXTURE="+dir)
				sink = undrainedPipe(t)
			}
			parent.Stderr = sink
			stop, err := parent.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			pidPipe, err := parent.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := parent.Start(); err != nil {
				t.Fatal(err)
			}
			_ = in.Close()
			_ = out.Close()
			defer func() {
				if parent.ProcessState == nil {
					_ = stop.Close()
					_ = parent.Wait()
				}
				_ = ownedexec.Quiesce()
			}()
			var pid int
			if _, err := fmt.Fscanln(pidPipe, &pid); err != nil {
				t.Fatal(err)
			}
			c, err := client.Open(input, output)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			if err := c.Handshake(ctx); err != nil {
				data, _ := os.ReadFile(diag.Name())
				t.Fatalf("%v: %s", err, data)
			}
			if data, err := os.ReadFile(diag.Name()); !capture && (err != nil || !strings.Contains(string(data), "subreaper fallback")) {
				t.Fatalf("missing fallback: %s %v", data, err)
			}
			window := int64(60)
			if schedule == "executing" {
				window = 1
			}
			if _, err := c.ArmDeadman(ctx, "parent-loss", window, commands); err != nil {
				t.Fatal(err)
			}
			p := &recoveryProcess{done: make(chan error, 1), stderrPath: diag.Name()}
			if schedule == "executing" {
				recoveryStarted(t, p, started)
			} else if _, err := os.Stat(started); !os.IsNotExist(err) {
				t.Fatalf("expected pending recovery before parent exit: %v", err)
			}
			if capture {
				p.input = input
				startNativeCapture(t, p, dir)
				fillPipe(t, sink)
			}
			if _, err := fmt.Fprintln(stop, "exit"); err != nil {
				t.Fatal(err)
			}
			if err := parent.Wait(); err != nil {
				t.Fatal(err)
			}
			// The test subreaper now owns the candidate's exit status.
			child, err := os.FindProcess(pid)
			if err != nil {
				t.Fatal(err)
			}
			joined := make(chan struct{})
			defer func() {
				select {
				case <-joined:
				default:
					_ = child.Kill()
					<-joined
				}
			}()
			go func() {
				defer close(joined)
				state, err := child.Wait()
				if err == nil && !state.Success() {
					err = fmt.Errorf("agent %s", state)
				}
				p.done <- err
			}()
			if capture {
				select {
				case err := <-p.done:
					t.Fatalf("agent abandoned Capture after parent loss: %v", err)
				case <-time.After(600 * time.Millisecond):
				}
				if _, err := os.Stat(started); !os.IsNotExist(err) {
					t.Fatalf("recovery overtook Capture: %v", err)
				}
				if err := os.WriteFile(filepath.Join(dir, "capture-release"), nil, 0600); err != nil {
					t.Fatal(err)
				}
				recoveryStarted(t, p, filepath.Join(dir, "capture-joined"))
			}
			recoveryStarted(t, p, started)
			if capture {
				if b, err := os.ReadFile(filepath.Join(dir, "capture-joined")); err != nil || string(b) != "native-output" {
					t.Fatalf("natural Capture join: %q %v", b, err)
				}
				t.Log("native Capture joined with stderr still full after parent exit")
			}
			select {
			case err := <-p.done:
				t.Fatalf("agent exited during recovery: %v", err)
			case <-time.After(600 * time.Millisecond):
			}
			if err := os.WriteFile(release, nil, 0600); err != nil {
				t.Fatal(err)
			}
			recoveryWait(t, p, true)
			data, err := os.ReadFile(diag.Name())
			if !capture && (err != nil || strings.Count(string(data), "kensa agent: process ownership: subreaper fallback") != 1) {
				t.Fatalf("expected one fallback notice through exit: %s %v", data, err)
			}
			assertCaptured(t, target)
			// The subreaper would inherit any unfinished command. WNOWAIT
			// checks for both live children and zombies without taking a status.
			var info unix.Siginfo
			if err := unix.Waitid(unix.P_ALL, 0, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil); err != unix.ECHILD {
				t.Fatalf("candidate left a child behind: waitid=%v", err)
			}
			assertCaptured(t, target)
			t.Log("agent joined after parent exit, restored captured bytes and 0600 mode, removed created file and left no child")
		})
	}
}

// Keep the reader open and idle through the candidate's exit.
func undrainedPipe(t *testing.T) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close(); _ = r.Close() })
	return w
}

func fillPipe(t *testing.T, w *os.File) {
	t.Helper()
	fd := int(w.Fd())
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{4096, 1} {
		buf := make([]byte, size)
		for {
			_, err := unix.Write(fd, buf)
			if err == unix.EAGAIN {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		t.Fatal(err)
	}
}
