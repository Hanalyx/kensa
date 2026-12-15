//go:build linux

package ownedexec

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const isolatedModeCase = "KENSA_OWNED_MODE_CASE"

func specAC13(t *testing.T) {
	t.Helper()
	t.Log("// @spec agent-stdio-subcommand")
	t.Log("// @ac AC-13")
}

// inIsolation reruns the calling test in a fresh test process, so the
// process-wide ownership mode and subreaper bit start unset. It returns true
// only inside that process.
func inIsolation(t *testing.T) bool {
	t.Helper()
	switch os.Getenv(isolatedModeCase) {
	case t.Name():
		return true
	case "":
	default:
		t.Skip("another isolated case owns this process")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), isolatedModeCase+"="+t.Name())
	output, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "--- PASS: "+t.Name()) {
		t.Fatalf("isolated %s: %v\n%s", t.Name(), err, output)
	}
	return false
}

// forceENOSYS makes pidfd_open absent and any pidfd signal a test failure.
func forceENOSYS() *int {
	calls := 0
	pidfdOpen = func(int, int) (int, error) { calls++; return -1, unix.ENOSYS }
	pidfdSendSignal = func(int, unix.Signal, *unix.Siginfo, int) error {
		panic("pidfd_send_signal called in the subreaper fallback")
	}
	return &calls
}

func restoreSeams(t *testing.T) {
	t.Helper()
	open, send, sig, root, reap, subreaper := pidfdOpen, pidfdSendSignal, signalPID, procRoot, sigchldAutoReap, setSubreaper
	t.Cleanup(func() {
		pidfdOpen, pidfdSendSignal, signalPID, procRoot, sigchldAutoReap, setSubreaper = open, send, sig, root, reap, subreaper
	})
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackSelectedOnENOSYS(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	calls := forceENOSYS()
	if err := Prepare(); err != nil {
		t.Fatalf("ENOSYS must select the subreaper fallback, got: %v", err)
	}
	notice, err := Probe()
	if err != nil || ownership() != modeSubreaper {
		t.Fatalf("mode=%v err=%v", ownership(), err)
	}
	if !strings.Contains(notice, "subreaper fallback") || !strings.Contains(notice, unix.ENOSYS.Error()) {
		t.Fatalf("fallback notice does not name the mode and cause: %q", notice)
	}
	if *calls != 1 {
		t.Fatalf("pidfd_open probed %d times, want once", *calls)
	}
}

// Every pidfd_open error other than ENOSYS refuses before admission and names
// the direct-SSH escape. EPERM is the seccomp/policy class.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipRefusesPidfdErrorsOtherThanENOSYS(t *testing.T) {
	specAC13(t)
	for _, errno := range []unix.Errno{unix.EPERM, unix.EACCES, unix.EINVAL, unix.EMFILE, unix.ENOMEM} {
		t.Run(unix.ErrnoName(errno), func(t *testing.T) {
			if !inIsolation(t) {
				return
			}
			pidfdOpen = func(int, int) (int, error) { return -1, errno }
			err := Prepare()
			if err == nil {
				t.Fatalf("%v selected an ownership mode", errno)
			}
			for _, want := range []string{"KENSA_NO_AGENT=1", errno.Error()} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("refusal %q does not name %q", err, want)
				}
			}
			if ownership() != modeUnset {
				t.Fatalf("refused probe left mode %v", ownership())
			}
		})
	}
}

// pidfdWorks reports whether the running kernel has pidfd_open. Tests that
// need the real pidfd mode skip on a kernel without it (EL8).
func pidfdWorks(t *testing.T) bool {
	t.Helper()
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return false
	}
	_ = unix.Close(fd)
	return true
}

// fakePidfdOpen succeeds without touching the kernel's pidfd support.
func fakePidfdOpen(int, int) (int, error) {
	return unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
}

// fakeProc builds a /proc whose self/status carries nspid as its NSpid
// value, with this process's children file unless children is false.
func fakeProc(t *testing.T, nspid string, children bool) string {
	t.Helper()
	root := t.TempDir()
	pid := strconv.Itoa(os.Getpid())
	task := filepath.Join(root, pid, "task", pid)
	if err := os.MkdirAll(task, 0o755); err != nil {
		t.Fatal(err)
	}
	if children {
		if err := os.WriteFile(filepath.Join(task, "children"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	status := "Name:\tkensa\n"
	if nspid != "" {
		status += "NSpid:\t" + nspid + "\n"
	}
	if err := os.WriteFile(filepath.Join(root, pid, "status"), []byte(status), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(pid, filepath.Join(root, "self")); err != nil {
		t.Fatal(err)
	}
	return root
}

// bothModes runs a refusal case once with a working pidfd_open and once with
// pidfd_open absent and the fallback's own precondition met, so each case
// shows a refusal that does not depend on the mode.
func bothModes(t *testing.T, run func(t *testing.T)) {
	t.Helper()
	for _, mode := range []struct {
		name string
		set  func()
	}{
		{"pidfd", func() { pidfdOpen = fakePidfdOpen }},
		{"fallback", func() {
			forceENOSYS()
			sigchldAutoReap = func() (bool, error) { return false, nil }
		}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			restoreSeams(t)
			mode.set()
			run(t)
		})
	}
}

// A kernel without /proc/<pid>/task/<tid>/children makes every child list
// empty, which would read as quiescent. Both modes refuse.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipRefusesWithoutProcChildren(t *testing.T) {
	specAC13(t)
	bothModes(t, func(t *testing.T) {
		procRoot = fakeProc(t, strconv.Itoa(os.Getpid()), false)
		got, _, err := selectMode()
		if err == nil || got != modeUnset || !strings.Contains(err.Error(), "children") || !strings.Contains(err.Error(), "KENSA_NO_AGENT=1") {
			t.Fatalf("missing children file: mode=%v err=%v", got, err)
		}
	})
}

// A /proc from another PID namespace names other processes, so neither mode
// can read its own children or identities there. Pidfd mode refuses too.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipRefusesOtherPIDNamespaceInPidfdMode(t *testing.T) {
	specAC13(t)
	restoreSeams(t)
	pid := os.Getpid()
	procRoot = fakeProc(t, fmt.Sprintf("%d\t%d", pid+1000, pid), true)
	pidfdOpen = fakePidfdOpen
	got, _, err := selectMode()
	if err == nil || got != modeUnset || !strings.Contains(err.Error(), "PID namespace") || !strings.Contains(err.Error(), "KENSA_NO_AGENT=1") {
		t.Fatalf("/proc of another PID namespace: mode=%v err=%v", got, err)
	}
}

// Each precondition refuses on its own, with ENOSYS from pidfd_open.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackPreconditionsRefuse(t *testing.T) {
	specAC13(t)
	pid := os.Getpid()
	self := strconv.Itoa(pid)
	keep := func() (bool, error) { return false, nil }
	cases := []struct {
		name, nspid, want string
		autoReap          func() (bool, error)
	}{
		{"accepted", self, "", keep},
		{"no NSpid line", "", "NSpid", keep},
		{"procfs of an outer namespace", fmt.Sprintf("%d\t%d", pid+1000, pid), "PID namespace", keep},
		{"procfs naming another process", strconv.Itoa(pid + 1), "PID namespace", keep},
		{"procfs of an outer namespace with a coinciding PID", fmt.Sprintf("%d\t%d", pid, pid+1), "PID namespace", keep},
		{"children auto-reaped", self, "SIGCHLD is ignored", func() (bool, error) { return true, nil }},
		{"disposition unreadable", self, "SIGCHLD disposition", func() (bool, error) { return false, unix.EFAULT }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			restoreSeams(t)
			procRoot = fakeProc(t, tc.nspid, true)
			sigchldAutoReap = tc.autoReap
			pidfdOpen = func(int, int) (int, error) { return -1, unix.ENOSYS }
			got, _, err := selectMode()
			if tc.want == "" {
				if err != nil || got != modeSubreaper {
					t.Fatalf("mode=%v err=%v", got, err)
				}
				return
			}
			if err == nil || got != modeUnset || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "KENSA_NO_AGENT=1") {
				t.Fatalf("mode=%v err=%v, want refusal naming %q", got, err, tc.want)
			}
		})
	}
}

// The real rt_sigaction decoding sees an ignored SIGCHLD.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipReadsIgnoredSIGCHLD(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	if ignored, err := readSIGCHLDAutoReap(); err != nil || ignored {
		t.Fatalf("Go runtime SIGCHLD read as auto-reap=%v err=%v", ignored, err)
	}
	signal.Ignore(syscall.SIGCHLD)
	if ignored, err := readSIGCHLDAutoReap(); err != nil || !ignored {
		t.Fatalf("ignored SIGCHLD read as auto-reap=%v err=%v", ignored, err)
	}
}

func writeStat(t *testing.T, root string, pid int, state byte, ppid int, start string) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stat"), statContent(pid, state, ppid, start), 0o600); err != nil {
		t.Fatal(err)
	}
}

// statContent is a fake /proc/<pid>/stat line with the fields readStat uses.
func statContent(pid int, state byte, ppid int, start string) []byte {
	fields := []string{string(state), strconv.Itoa(ppid)}
	for len(fields) < 19 {
		fields = append(fields, "0")
	}
	fields = append(fields, start, "0", "0")
	return []byte(fmt.Sprintf("%d (fake) %s\n", pid, strings.Join(fields, " ")))
}

// exitedRoot returns a started command that has already been waited, so its
// os.Process reports ErrProcessDone.
func exitedRoot(t *testing.T) *process {
	t.Helper()
	command := exec.Command("true")
	if err := command.Run(); err != nil {
		t.Fatal(err)
	}
	return &process{pid: command.Process.Pid, fd: -1, root: command.Process}
}

// Attach the fake proc directory before staging changes to a member.
func attachProc(t *testing.T, p *process) *process {
	t.Helper()
	dir, err := os.OpenRoot(filepath.Join(procRoot, strconv.Itoa(p.pid)))
	if err != nil {
		t.Fatal(err)
	}
	p.proc = dir
	t.Cleanup(p.close)
	return p
}

// The fallback signals a non-root member only while it is this agent's own
// child with the captured start time: never a process whose parent still
// lives, never a recycled PID, and never the root by raw PID. An EPERM
// member's subtree is abandoned with an error, not waited on forever.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackSignalsOnlyPinnedChildren(t *testing.T) {
	specAC13(t)
	restoreSeams(t)
	root := t.TempDir()
	procRoot = root
	self := os.Getpid()
	const a, b, c, d, e, f = 900001, 900002, 900003, 900004, 900005, 900006
	writeStat(t, root, a, 'S', self, "100")
	writeStat(t, root, b, 'S', a, "200")
	writeStat(t, root, c, 'S', self, "999") // PID reused since the snapshot
	writeStat(t, root, e, 'S', self, "500")
	writeStat(t, root, f, 'S', e, "600")
	writeStat(t, root, d, 'S', self, "400")

	command := exec.Command("sleep", "60")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() { waited <- command.Wait() }()
	top := &process{pid: command.Process.Pid, fd: -1, root: command.Process}
	pa := &process{pid: a, fd: -1, start: "100", parent: top}
	pe := &process{pid: e, fd: -1, start: "500", parent: top}
	owned := []*process{
		pa,
		{pid: b, fd: -1, start: "200", parent: pa},
		{pid: c, fd: -1, start: "300", parent: top},
		{pid: d, fd: -1, start: "400", parent: top},
		pe,
		{pid: f, fd: -1, start: "600", parent: pe},
	}

	for _, child := range owned {
		attachProc(t, child)
	}
	if err := os.RemoveAll(filepath.Join(root, strconv.Itoa(d))); err != nil {
		t.Fatal(err)
	}

	var signaled []int
	signalPID = func(pid int, _ unix.Signal) error {
		if pid == top.pid {
			t.Errorf("root %d signaled by raw PID", pid)
			return nil
		}
		stat, err := readStat(pid)
		if err != nil || stat.ppid != self {
			t.Errorf("signaled %d while not this agent's child: %+v %v", pid, stat, err)
		}
		signaled = append(signaled, pid)
		switch pid {
		case a: // a exits; the kernel reparents b to this subreaper
			writeStat(t, root, a, 'Z', self, "100")
			writeStat(t, root, b, 'S', self, "200")
		case b:
			writeStat(t, root, b, 'Z', self, "200")
		case e:
			return unix.EPERM
		}
		return nil
	}
	err := top.stopAdopted(owned)
	if !errors.Is(err, unix.EPERM) {
		t.Fatalf("EPERM stop not reported: %v", err)
	}
	slices.Sort(signaled)
	if want := []int{a, b, e}; !slices.Equal(signaled, want) {
		t.Fatalf("signaled %v, want %v", signaled, want)
	}
	select {
	case werr := <-waited:
		var exitErr *exec.ExitError
		if !errors.As(werr, &exitErr) || exitErr.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			t.Fatalf("root not stopped through os.Process: %v", werr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("root not stopped")
	}
}

// A killed member that vanishes was reaped by something other than quiesce,
// so PID pinning no longer holds. That is an error, never a clean stop.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackReportsLostPinning(t *testing.T) {
	specAC13(t)
	restoreSeams(t)
	root := t.TempDir()
	procRoot = root
	writeStat(t, root, 900001, 'S', os.Getpid(), "100")
	signalPID = func(pid int, _ unix.Signal) error {
		return os.RemoveAll(filepath.Join(root, strconv.Itoa(pid)))
	}
	top := exitedRoot(t)
	err := top.stopAdopted([]*process{attachProc(t, &process{pid: 900001, fd: -1, start: "100", parent: top})})
	if err == nil || !strings.Contains(err.Error(), "reaped during its stop") {
		t.Fatalf("lost pinning not reported: %v", err)
	}
}

func readPID(t *testing.T, path string) int {
	t.Helper()
	var pid int
	observe(t, func() bool {
		data, err := os.ReadFile(path)
		if err != nil || !strings.HasSuffix(string(data), "\n") {
			return false
		}
		pid, err = strconv.Atoi(strings.TrimSpace(string(data)))
		return err == nil
	})
	return pid
}

func parentOf(t *testing.T, pid int) int {
	t.Helper()
	stat, err := readStat(pid)
	if err != nil {
		t.Fatal(err)
	}
	return stat.ppid
}

// cancelTree runs root sh -> mid sh -> {background sleep, foreground sleep},
// cancels it, checks every process is gone, and returns their PIDs.
func cancelTree(t *testing.T) (rootPID, mid, background, foreground int) {
	t.Helper()
	return cancelTreeExpect(t, nil)
}

func cancelTreeExpect(t *testing.T, waitFailure error) (rootPID, mid, background, foreground int) {
	t.Helper()
	dir := t.TempDir()
	script := `sh -c 'echo $$ > "$0/mid"; sleep 60 & echo $! > "$0/bg"; sleep 60; :' "$1" & wait`
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, _, err := Run(ctx, "sh", "-c", script, "sh", dir); done <- err }()
	mid = readPID(t, filepath.Join(dir, "mid"))
	background = readPID(t, filepath.Join(dir, "bg"))
	observe(t, func() bool {
		ids, err := children(mid)
		if err != nil || len(ids) != 2 {
			return false
		}
		for _, id := range ids {
			if id != background {
				foreground = id
			}
		}
		return foreground != 0
	})
	rootPID = parentOf(t, mid)
	if parentOf(t, background) != mid || parentOf(t, foreground) != mid {
		t.Fatal("test tree is not nested under the mid shell")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("lost cancellation: %v", err)
		}
		if waitFailure != nil && !errors.Is(err, waitFailure) {
			t.Fatalf("lost observation failure %v: %v", waitFailure, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("canceled tree did not stop")
	}
	for _, pid := range []int{rootPID, mid, background, foreground} {
		if _, err := os.Stat(filepath.Join("/proc", strconv.Itoa(pid))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("pid %d survived the stop: %v", pid, err)
		}
	}
	return rootPID, mid, background, foreground
}

// In the fallback, a canceled nested tree is killed top-down: the root through
// os.Process, every other member through a pinned signal, and no pidfd call.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackStopsNestedTree(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	forceENOSYS()
	var signaled []int
	signalPID = func(pid int, sig unix.Signal) error {
		signaled = append(signaled, pid)
		return unix.Kill(pid, sig)
	}
	rootPID, mid, background, foreground := cancelTree(t)
	if ownership() != modeSubreaper {
		t.Fatalf("mode %v", ownership())
	}
	if slices.Contains(signaled, rootPID) {
		t.Fatalf("root %d signaled by raw PID: %v", rootPID, signaled)
	}
	slices.Sort(signaled)
	want := []int{mid, background, foreground}
	slices.Sort(want)
	if !slices.Equal(signaled, want) {
		t.Fatalf("signaled %v, want every non-root member %v", signaled, want)
	}
}

// Pidfd mode stops the same tree without any raw-PID signal.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipPidfdStopsNestedTree(t *testing.T) {
	specAC13(t)
	if !pidfdWorks(t) {
		t.Skip("kernel without pidfd_open")
	}
	if !inIsolation(t) {
		return
	}
	signalPID = func(pid int, _ unix.Signal) error {
		panic(fmt.Sprintf("raw-PID signal to %d in pidfd mode", pid))
	}
	cancelTree(t)
	if ownership() != modePidfd {
		t.Fatalf("mode %v", ownership())
	}
}

// leaderExitRole makes this test binary exit only its thread-group leader,
// as pthread_exit would, while its other threads keep the process alive.
// runtime.main runs init on the main thread, which is the leader.
const leaderExitRole = "leader-exit"

func init() {
	if os.Getenv("KENSA_OWNED_ROLE") != leaderExitRole {
		return
	}
	pid := strconv.Itoa(os.Getpid())
	if err := os.WriteFile(filepath.Join(os.Getenv("KENSA_OWNED_DIR"), "leader"), []byte(pid+"\n"), 0o600); err != nil {
		os.Exit(3)
	}
	_, _, _ = unix.RawSyscall(unix.SYS_EXIT, 0, 0, 0)
}

// cancelLeaderExited runs sh -> a process whose leader thread has exited
// while other threads run, cancels it, and checks the process is gone.
func cancelLeaderExited(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("KENSA_OWNED_DIR", dir)
	t.Setenv("KENSA_OWNED_ROLE", leaderExitRole)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, _, err := Run(ctx, "sh", "-c", `"$0" -test.run=^$ & wait`, os.Args[0]); done <- err }()
	leader := readPID(t, filepath.Join(dir, "leader"))
	observe(t, func() bool {
		stat, err := readStat(leader)
		return err == nil && stat.state == 'Z' && stat.threads > 1
	})
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("lost cancellation: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("canceled tree with a leader-exited member did not stop")
	}
	if _, err := os.Stat(filepath.Join("/proc", strconv.Itoa(leader))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("leader-exited member %d survived the stop: %v", leader, err)
	}
}

// A member whose leader thread exited shows Z while its other threads run.
// The fallback still signals it while it is pinned as this agent's child.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackStopsLeaderExitedMember(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	forceENOSYS()
	cancelLeaderExited(t)
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipPidfdStopsLeaderExitedMember(t *testing.T) {
	specAC13(t)
	if !pidfdWorks(t) {
		t.Skip("kernel without pidfd_open")
	}
	if !inIsolation(t) {
		return
	}
	cancelLeaderExited(t)
}

// An adopted child can exit between the child list and its reap, after its
// own children were reparented here unseen. A reap therefore never proves
// quiescence; the next scan must run.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipReapRescansAfterReparenting(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	if err := Prepare(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	parent := exec.Command("sh", "-c", `sleep 30 & echo $! > "$0/child"; read line; exit 0`, dir)
	stdin, err := parent.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	child := readPID(t, filepath.Join(dir, "child"))
	defer func() {
		_ = unix.Kill(child, unix.SIGKILL)
		_ = quiesce()
	}()
	reapListed = func() {
		reapListed = func() {}
		// The parent exits 0 after the list was read; its child is reparented
		// to this subreaper before the parent shows as a zombie.
		_ = stdin.Close()
		observe(t, func() bool {
			stat, err := readStat(parent.Process.Pid)
			return err == nil && stat.state == 'Z'
		})
	}
	pending, _, err := scanOnce()
	if err != nil || !pending {
		t.Fatalf("reaped an exited parent and reported quiescence while its child %d runs: pending=%v err=%v", child, pending, err)
	}
	if parentOf(t, child) != os.Getpid() {
		t.Fatalf("child %d was not reparented here", child)
	}
}

// agentStderr runs script through Run and returns what the agent itself
// wrote to stderr meanwhile. The command's own stderr is captured by Run.
func agentStderr(t *testing.T, script string) (string, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = w
	stdout, _, runErr := Run(context.Background(), "sh", "-c", script)
	os.Stderr = saved
	_ = w.Close()
	out, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil {
		t.Fatal(err)
	}
	if runErr != nil {
		t.Fatalf("%q: %v", script, runErr)
	}
	return stdout, string(out)
}

// quiesceWarningCase checks that reaping an already-exited adopted
// descendant after a successful command is not reported as UNRESOLVED,
// while a descendant still running when the command exits is.
func quiesceWarningCase(t *testing.T) {
	t.Helper()
	stdout, warned := agentStderr(t, "(sleep 0.05 &); sleep 0.3; echo done")
	if stdout != "done\n" || strings.Contains(warned, "UNRESOLVED") {
		t.Fatalf("exited descendant reaped after a successful command: stdout=%q agent stderr=%q", stdout, warned)
	}
	// The descendant drops the command's pipes, so Run's output copy does
	// not wait for it and quiesce finds it running.
	stdout, warned = agentStderr(t, "(sleep 0.3 </dev/null >/dev/null 2>&1 &); echo done")
	if stdout != "done\n" || !strings.Contains(warned, "UNRESOLVED owned child/wait") {
		t.Fatalf("descendant running after the command exited: stdout=%q agent stderr=%q", stdout, warned)
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackQuiesceWarnsOnlyForLiveChild(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	forceENOSYS()
	quiesceWarningCase(t)
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipPidfdQuiesceWarnsOnlyForLiveChild(t *testing.T) {
	specAC13(t)
	if !pidfdWorks(t) {
		t.Skip("kernel without pidfd_open")
	}
	if !inIsolation(t) {
		return
	}
	quiesceWarningCase(t)
}

// An unreadable /proc/self/status refuses in both modes: the namespace
// cannot be confirmed.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipRefusesUnreadableStatus(t *testing.T) {
	specAC13(t)
	bothModes(t, func(t *testing.T) {
		procRoot = fakeProc(t, strconv.Itoa(os.Getpid()), true)
		if err := os.Remove(filepath.Join(procRoot, strconv.Itoa(os.Getpid()), "status")); err != nil {
			t.Fatal(err)
		}
		got, _, err := selectMode()
		if err == nil || got != modeUnset || !strings.Contains(err.Error(), "status") || !strings.Contains(err.Error(), "KENSA_NO_AGENT=1") {
			t.Fatalf("unreadable status: mode=%v err=%v", got, err)
		}
	})
}

// The SA_NOCLDWAIT flag also makes the kernel reap children itself.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipReadsNoCLDWaitSIGCHLD(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	act := struct {
		handler uintptr
		flags   uintptr
		rest    [6]uintptr
	}{flags: saNoCLDWait}
	if _, _, errno := unix.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(unix.SIGCHLD), uintptr(unsafe.Pointer(&act)), 0, 8, 0, 0); errno != 0 {
		t.Fatalf("set SA_NOCLDWAIT: %v", errno)
	}
	if autoReap, err := readSIGCHLDAutoReap(); err != nil || !autoReap {
		t.Fatalf("SA_NOCLDWAIT read as auto-reap=%v err=%v", autoReap, err)
	}
}

// writeStatAtomic replaces a fake stat file in one rename, so a concurrent
// readStat sees the old or the new content, never a partial file. It may run
// on a goroutine other than the test's, so it reports through t.Error only.
func writeStatAtomic(t *testing.T, root string, pid int, state byte, ppid int, start string) {
	staged := filepath.Join(root, strconv.Itoa(pid), "stat.next")
	if err := os.WriteFile(staged, statContent(pid, state, ppid, start), 0o600); err != nil {
		t.Error(err)
		return
	}
	if err := os.Rename(staged, filepath.Join(root, strconv.Itoa(pid), "stat")); err != nil {
		t.Error(err)
	}
}

// startedRoot starts a long sleep as the stopped command's root.
func startedRoot(t *testing.T) (*process, chan error) {
	t.Helper()
	command := exec.Command("sleep", "60")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() { waited <- command.Wait() }()
	return &process{pid: command.Process.Pid, fd: -1, root: command.Process}, waited
}

// A member whose parent still lives is not signaled, whatever order the stop
// loop visits members in. It is signaled once the kernel has reparented it.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackWaitsWhileParentLives(t *testing.T) {
	specAC13(t)
	restoreSeams(t)
	root := t.TempDir()
	procRoot = root
	self := os.Getpid()
	const parent, member = 900021, 900022
	writeStat(t, root, member, 'S', parent, "700")
	top, waited := startedRoot(t)
	owned := []*process{{pid: member, fd: -1, start: "700", parent: &process{pid: parent, fd: -1, start: "650", parent: top}}}
	attachProc(t, owned[0])
	signalPID = func(pid int, _ unix.Signal) error {
		stat, err := readStat(pid)
		if err != nil || stat.ppid != self {
			t.Errorf("signaled %d while its parent lives: %+v %v", pid, stat, err)
		}
		writeStat(t, root, member, 'Z', self, "700")
		return nil
	}
	reparented := make(chan struct{})
	go func() {
		defer close(reparented)
		time.Sleep(50 * time.Millisecond)
		// The parent exits; the kernel hands the member to this subreaper.
		writeStatAtomic(t, root, member, 'S', self, "700")
	}()
	if err := top.stopAdopted(owned); err != nil {
		t.Fatal(err)
	}
	<-reparented
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Fatal("root not stopped")
	}
}

// Without the subreaper bit, orphans of a command would reparent past the
// agent and every child list would miss them, so quiescence would read early.
// A failed prctl therefore refuses before the command runs.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipRefusesWithoutSubreaper(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	setSubreaper = func() error { return unix.EPERM }
	marker := filepath.Join(t.TempDir(), "ran")
	_, _, err := Run(context.Background(), "sh", "-c", `: > "$0"`, marker)
	if err == nil || !strings.Contains(err.Error(), "subreaper") || !strings.Contains(err.Error(), "KENSA_NO_AGENT=1") {
		t.Fatalf("failed subreaper setting: %v", err)
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("command ran without the subreaper bit: %v", statErr)
	}
}

// A member whose stat cannot be parsed is reported, not silently dropped.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackReportsUnreadableMember(t *testing.T) {
	specAC13(t)
	restoreSeams(t)
	root := t.TempDir()
	procRoot = root
	const member = 900041
	if err := os.MkdirAll(filepath.Join(root, strconv.Itoa(member)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, strconv.Itoa(member), "stat"), []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	top, waited := startedRoot(t)
	signalPID = func(pid int, _ unix.Signal) error {
		t.Errorf("signaled %d with an unreadable identity", pid)
		return nil
	}
	err := top.stopAdopted([]*process{attachProc(t, &process{pid: member, fd: -1, start: "900", parent: top})})
	if err == nil || !strings.Contains(err.Error(), "malformed process identity") {
		t.Fatalf("unreadable member not reported: %v", err)
	}
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Fatal("root not stopped")
	}
}

// A scan that cannot read the child list, or meets a listed PID it cannot
// wait for, reports a live child so quiesce warns.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipReapScanErrorsCountAsLive(t *testing.T) {
	specAC13(t)
	pid := strconv.Itoa(os.Getpid())
	for _, tc := range []struct{ name, list string }{
		{"unparsable child list", "x"},
		{"listed PID that is not a child", strconv.Itoa(os.Getppid())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restoreSeams(t)
			procRoot = fakeProc(t, pid, true)
			if err := os.WriteFile(filepath.Join(procRoot, pid, "task", pid, "children"), []byte(tc.list), 0o600); err != nil {
				t.Fatal(err)
			}
			pending, live, _ := scanOnce()
			if !pending || !live {
				t.Fatalf("pending=%v live=%v, want both", pending, live)
			}
		})
	}
}

// failedDescendantCase checks that an adopted descendant's failure is
// returned, not dropped when it is reaped.
func failedDescendantCase(t *testing.T) {
	t.Helper()
	_, _, err := Run(context.Background(), "sh", "-c", "(sh -c 'exit 3' </dev/null >/dev/null 2>&1 &); sleep 0.2")
	if err == nil || !strings.Contains(err.Error(), "adopted command descendant") || !strings.Contains(err.Error(), "failed") {
		t.Fatalf("failed adopted descendant not reported: %v", err)
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackReportsFailedDescendant(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	forceENOSYS()
	failedDescendantCase(t)
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipPidfdReportsFailedDescendant(t *testing.T) {
	specAC13(t)
	if !pidfdWorks(t) {
		t.Skip("kernel without pidfd_open")
	}
	if !inIsolation(t) {
		return
	}
	failedDescendantCase(t)
}

// reaperForms are the package-qualified ways Go code can reap a child or make
// the kernel reap children: the wait calls and their raw syscall numbers,
// signal.Ignore, and a sigaction that could set SIG_IGN or SA_NOCLDWAIT.
var reaperForms = map[string]bool{
	"Wait4": true, "Waitid": true, "Wait6": true, "Ignore": true,
	"SYS_WAIT4": true, "SYS_WAITID": true, "SYS_RT_SIGACTION": true, "SYS_SIGACTION": true,
	"Sigaction": true, "SA_NOCLDWAIT": true,
}

// moduleRoot returns the directory holding go.mod above the working
// directory, or "" when the source tree is absent (a copied test binary).
func moduleRoot() string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		up := filepath.Dir(dir)
		if up == dir {
			return ""
		}
		dir = up
	}
}

func scanReaperForms(file *ast.File, report func(string)) {
	// Count declarations, calls and copies of the package wait seams.
	// Require each reference in its reviewed file and function.
	if file.Name.Name == "ownedexec" {
		for _, decl := range file.Decls {
			scope := "package"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				scope = fn.Name.Name
			}
			ast.Inspect(decl, func(node ast.Node) bool {
				if id, ok := node.(*ast.Ident); ok && (id.Name == "waitChild" || id.Name == "waitid") {
					report(scope + ":" + id.Name)
				}
				return true
			})
		}
	}

	signalNames := map[string]bool{}
	dotWait := false
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if (path == "syscall" || path == "golang.org/x/sys/unix") && imp.Name != nil && imp.Name.Name == "." {
			dotWait = true
		}
		if path == "os/signal" {
			name := "signal"
			if imp.Name != nil {
				name = imp.Name.Name
			}
			signalNames[name] = true
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.SelectorExpr:
			if !reaperForms[n.Sel.Name] {
				return true
			}
			if pkg, ok := n.X.(*ast.Ident); n.Sel.Name != "Ignore" || ok && signalNames[pkg.Name] {
				report(n.Sel.Name)
			}
		case *ast.Ident:
			if signalNames["."] && n.Name == "Ignore" || dotWait && n.Name != "Ignore" && reaperForms[n.Name] {
				report(n.Name)
			}
		}
		return true
	})
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipSignalImportNames(t *testing.T) {
	specAC13(t)
	for _, name := range []string{"", "sig", "."} {
		receiver := map[string]string{"": "signal.", "sig": "sig.", ".": ""}[name]
		src := fmt.Sprintf(`package fixture
import %s "os/signal"
import "syscall"
func reset() { %sIgnore(syscall.SIGCHLD) }`, name, receiver)
		file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		scanReaperForms(file, func(form string) { found = append(found, form) })
		if !slices.Equal(found, []string{"Ignore"}) {
			t.Fatalf("os/signal alias %q: saw %v", name, found)
		}
	}
}

var allowedReaperSites = map[string]int{
	"internal/agent/ownedexec/process_linux.go:package:waitid":                1,
	"internal/agent/ownedexec/process_linux.go:package:waitChild":             1,
	"internal/agent/ownedexec/process_linux.go:checkSubreaperFallback:waitid": 1,
	"internal/agent/ownedexec/process_linux.go:observeExit:waitid":            1,
	"internal/agent/ownedexec/process_linux.go:reapChildren:waitChild":        1,
	"internal/agent/ownedexec/process_linux.go:Waitid":                        1, // Shared WNOWAIT seam.
	"internal/agent/ownedexec/process_linux.go:Wait4":                         1,
	"internal/agent/ownedexec/process_linux.go:SYS_RT_SIGACTION":              1,
}

// PID pinning holds only while quiesce is the sole reaper of adopted children
// in the kensa binary. This scans every non-test Go file of the module for a
// reaper form; a new site must be reviewed here.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipAgentHasNoOtherReaper(t *testing.T) {
	specAC13(t)
	root := moduleRoot()
	if root == "" {
		t.Skip("source tree not available")
	}
	found := map[string]int{}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata" || name == "docs" || name == "bin" || name == "dist") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		scanReaperForms(file, func(name string) {
			found[filepath.ToSlash(rel)+":"+name]++
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for site, n := range found {
		if allowedReaperSites[site] != n {
			t.Errorf("%s: %d reaper or SIGCHLD-disposition uses, allowed %d", site, n, allowedReaperSites[site])
		}
	}
	for site, n := range allowedReaperSites {
		if found[site] != n {
			t.Errorf("reaper scan saw %d of the allowed %s, want %d", found[site], site, n)
		}
	}
}

// TestOwnershipLiveKernelFallback is the live leg on a kernel without
// pidfd_open (EL8, or a seccomp filter returning ENOSYS). No seam forces the
// mode: the real probe must select the fallback, and Go's os.Process runs in
// PID mode. Then the nested-tree stop, the leader-exited member and the
// escaped-child join run there. It is skipped unless KENSA_OWNED_LIVE_NO_PIDFD=1.
func TestOwnershipLiveKernelFallback(t *testing.T) {
	if os.Getenv("KENSA_OWNED_LIVE_NO_PIDFD") != "1" {
		t.Skip("live leg: set KENSA_OWNED_LIVE_NO_PIDFD=1 on a kernel without pidfd_open")
	}
	if !inIsolation(t) {
		return
	}
	notice, err := Probe()
	if err != nil || ownership() != modeSubreaper {
		t.Fatalf("real probe: mode=%v notice=%q err=%v", ownership(), notice, err)
	}
	t.Logf("probe notice: %s", notice)
	var signaled []int
	signalPID = func(pid int, sig unix.Signal) error {
		signaled = append(signaled, pid)
		return unix.Kill(pid, sig)
	}
	rootPID, mid, background, foreground := cancelTree(t)
	if slices.Contains(signaled, rootPID) {
		t.Fatalf("root %d signaled by raw PID: %v", rootPID, signaled)
	}
	slices.Sort(signaled)
	want := []int{mid, background, foreground}
	slices.Sort(want)
	if !slices.Equal(signaled, want) {
		t.Fatalf("signaled %v, want every non-root member %v", signaled, want)
	}
	t.Logf("nested tree stopped: root %d through os.Process, members %v through pinned signals", rootPID, signaled)
	cancelLeaderExited(t)
	t.Log("leader-exited member stopped")
	escapedChildCase(t)
	t.Log("escaped child held continuation until it exited")
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipOwnTasks(t *testing.T) {
	specAC13(t)
	restoreSeams(t)
	self := strconv.Itoa(os.Getpid())
	other := strconv.Itoa(os.Getpid() + 1)
	for _, tc := range []struct {
		name            string
		tasks, readable []string
	}{
		{name: "missing"},
		{name: "not-directory"},
		{name: "empty"},
		{"missing-children", []string{self}, nil},
		{"missing-leader", []string{other}, []string{other}},
		{"missing-sibling-list", []string{self, other}, []string{self}},
		{"empty-list", []string{self, other}, []string{self, other}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			procRoot = t.TempDir()
			dir := filepath.Join(procRoot, self, "task")
			if err := os.Mkdir(filepath.Dir(dir), 0o700); err != nil {
				t.Fatal(err)
			}
			switch tc.name {
			case "not-directory":
				if err := os.WriteFile(dir, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			case "empty":
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for _, tid := range tc.tasks {
				if err := os.MkdirAll(filepath.Join(dir, tid), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for _, tid := range tc.readable {
				if err := os.WriteFile(filepath.Join(dir, tid, "children"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			pending, live, err := scanOnce()
			if tc.name == "empty-list" {
				if pending || live || err != nil {
					t.Fatalf("valid empty lists: %v %v %v", pending, live, err)
				}
			} else if !pending || !live || err == nil {
				t.Fatalf("unobservable tasks: pending=%v live=%v err=%v", pending, live, err)
			}
		})
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipExternalTaskGone(t *testing.T) {
	specAC13(t)
	restoreSeams(t)
	procRoot = t.TempDir()
	if ids, err := children(os.Getpid() + 1); err != nil || len(ids) != 0 {
		t.Fatalf("vanished process: %v %v", ids, err)
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackChangedAfterSignal(t *testing.T) {
	specAC13(t)
	restoreSeams(t)
	procRoot = t.TempDir()
	const member = 900051
	for _, after := range []bool{false, true} {
		top := exitedRoot(t)
		writeStat(t, procRoot, member, 'S', os.Getpid(), "101")
		if after {
			writeStat(t, procRoot, member, 'S', os.Getpid(), "100")
		}
		calls := 0
		signalPID = func(pid int, sig unix.Signal) error {
			calls++
			if pid != member || sig != unix.SIGKILL || calls != 1 {
				t.Fatalf("unexpected signal %d %v (%d)", pid, sig, calls)
			}
			writeStat(t, procRoot, member, 'S', os.Getpid(), "101")
			return nil
		}
		err := top.stopAdopted([]*process{attachProc(t, &process{pid: member, fd: -1, start: "100", parent: top})})
		if after && (calls != 1 || err == nil || !strings.Contains(err.Error(), strconv.Itoa(member))) {
			t.Fatalf("identity lost after kill: calls=%d err=%v", calls, err)
		}
		if !after && (calls != 0 || err != nil) {
			t.Fatalf("reuse before adoption: calls=%d err=%v", calls, err)
		}
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipBoundedScanFailures(t *testing.T) {
	specAC13(t)
	first, last := errors.New("first failure"), errors.New("last failure")
	firstChild, lastChild := errors.New("first child"), errors.New("last child")
	calls := 0
	err := quiesceWith(func(failed *failureHistory) (bool, bool, error) {
		calls++
		switch calls {
		case 1:
			failed.record(firstChild)
			return true, true, first
		case 12:
			failed.record(lastChild)
			return true, true, last
		case 13:
			return true, false, nil
		case 14:
			return false, false, nil
		case 15:
			t.Fatal("continued polling after a clean scan")
			return false, false, nil
		default:
			failed.record(fmt.Errorf("repeat child %d", calls))
			return true, true, fmt.Errorf("repeat %d", calls)
		}
	})
	if calls != 14 || !errors.Is(err, first) || !errors.Is(err, last) ||
		!errors.Is(err, firstChild) || !errors.Is(err, lastChild) || strings.Contains(err.Error(), "repeat") {
		t.Fatalf("calls=%d retained=%v", calls, err)
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackNeedsWaitid(t *testing.T) {
	specAC13(t)
	restoreSeams(t)
	forceENOSYS()
	sigchldAutoReap = func() (bool, error) { return false, nil }
	real := waitid
	t.Cleanup(func() { waitid = real })
	for _, response := range []error{unix.ENOSYS, unix.EPERM, nil, unix.ECHILD} {
		calls := 0
		waitid = func(kind, id int, info *unix.Siginfo, options int, usage *unix.Rusage) error {
			calls++
			if kind != unix.P_PID || id != os.Getpid() || info == nil || options != unix.WEXITED|unix.WNOWAIT || usage != nil {
				t.Fatal("expected non-reaping self probe")
			}
			return response
		}
		got, _, err := selectMode()
		if response == unix.ECHILD {
			if got != modeSubreaper || err != nil || calls != 1 {
				t.Fatalf("working waitid: mode=%v calls=%d err=%v", got, calls, err)
			}
		} else if got != modeUnset || calls != 1 || err == nil || !strings.Contains(err.Error(), "waitid") || !strings.Contains(err.Error(), "KENSA_NO_AGENT=1") || response != nil && !errors.Is(err, response) {
			t.Fatalf("waitid %v: mode=%v calls=%d err=%v", response, got, calls, err)
		}
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFailedScanWithAdoptedChild(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	forceENOSYS()
	failedScanWithAdoptedChild(t, os.ErrNotExist)
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackWaitLoss(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	forceENOSYS()
	failedScanWithAdoptedChild(t, unix.ESRCH)
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipPidfdWaitLoss(t *testing.T) {
	specAC13(t)
	if !pidfdWorks(t) {
		t.Skip("kernel without pidfd_open")
	}
	if !inIsolation(t) {
		return
	}
	failedScanWithAdoptedChild(t, unix.ESRCH)
}

func failedScanWithAdoptedChild(t *testing.T, want error) {
	t.Helper()
	if err := Prepare(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	parent := exec.Command("sh", "-c", `(read line <&3; exit 0) & echo $! > "$0/child"`, dir)
	parent.ExtraFiles = []*os.File{r}
	defer func() { _ = w.Close(); _ = quiesce() }()
	if err := parent.Run(); err != nil {
		t.Fatal(err)
	}
	child := readPID(t, filepath.Join(dir, "child"))
	if parentOf(t, child) != os.Getpid() {
		t.Fatal("child not adopted")
	}
	calls := 0
	err = quiesceWith(func(failed *failureHistory) (bool, bool, error) {
		calls++
		if calls == 1 && want == unix.ESRCH {
			original := waitChild
			defer func() { waitChild = original }()
			waitChild = func(pid int, _ *unix.WaitStatus, flags int, _ *unix.Rusage) (int, error) {
				if pid != child || flags != unix.WNOHANG {
					t.Fatalf("waited for %d with flags %d", pid, flags)
				}
				return -1, unix.ESRCH
			}
			return reapChildren(failed)
		}
		if calls == 1 {
			original := procRoot
			procRoot = dir
			defer func() { procRoot = original }()
			return reapChildren(failed)
		}
		if calls == 2 {
			pending, live, err := scanOnce()
			if err != nil || !pending || !live {
				t.Fatalf("adopted child not observed: %v %v %v", pending, live, err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			return pending, live, err
		}
		if calls > 500 {
			t.Fatal("child did not settle")
		}
		return reapChildren(failed)
	})
	if calls < 4 || !errors.Is(err, want) {
		t.Fatalf("missing scan error or early release: calls=%d err=%v", calls, err)
	}
	var status unix.WaitStatus
	if _, err := unix.Wait4(child, &status, unix.WNOHANG, nil); !errors.Is(err, unix.ECHILD) {
		t.Fatalf("child still waitable: %v", err)
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipRequiresReadableTasks(t *testing.T) {
	specAC13(t)
	self := strconv.Itoa(os.Getpid())
	bothModes(t, func(t *testing.T) {
		for _, tid := range []string{self, strconv.Itoa(os.Getpid() + 1)} {
			procRoot = fakeProc(t, self, tid != self)
			file := filepath.Join(procRoot, self, "task", tid, "children")
			// A directory is stat-able but ReadFile fails even as root.
			if err := os.MkdirAll(file, 0o700); err != nil {
				t.Fatal(err)
			}
			got, _, err := selectMode()
			if got != modeUnset || !errors.Is(err, unix.EISDIR) || !strings.Contains(err.Error(), "KENSA_NO_AGENT=1") || strings.Contains(err.Error(), "CONFIG_PROC_CHILDREN") {
				t.Errorf("task %s: mode=%v err=%v", tid, got, err)
			}
		}
	})
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipPreservesReapedFailure(t *testing.T) {
	specAC13(t)
	restoreSeams(t)
	self := strconv.Itoa(os.Getpid())
	procRoot = fakeProc(t, self, true)
	if err := os.WriteFile(filepath.Join(procRoot, self, "task", self, "children"), []byte("990001 990002"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := waitChild
	defer func() { waitChild = old }()
	first := 0
	waitChild = func(pid int, status *unix.WaitStatus, _ int, _ *unix.Rusage) (int, error) {
		if first == 0 {
			first = pid
			*status = 3 << 8
			return pid, nil
		}
		return -1, unix.EINTR
	}
	pending, live, err := scanOnce()
	if !pending || !live || !errors.Is(err, unix.EINTR) || !strings.Contains(err.Error(), fmt.Sprintf("descendant %d failed", first)) {
		t.Fatalf("pending=%v live=%v first=%d err=%v", pending, live, first, err)
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipRejectsInvalidWait(t *testing.T) {
	specAC13(t)
	restoreSeams(t)
	self := strconv.Itoa(os.Getpid())
	procRoot = fakeProc(t, self, true)
	file := filepath.Join(procRoot, self, "task", self, "children")
	old := waitChild
	defer func() { waitChild = old }()
	for _, tc := range []struct {
		got    int
		status unix.WaitStatus
		err    error
	}{
		{-1, 0, unix.ESRCH}, {-1, 0, nil}, {990002, 0, nil}, {990001, 0x7f, nil},
	} {
		if err := os.WriteFile(file, []byte("990001"), 0o600); err != nil {
			t.Fatal(err)
		}
		waitChild = func(_ int, status *unix.WaitStatus, _ int, _ *unix.Rusage) (int, error) {
			*status = tc.status
			return tc.got, tc.err
		}
		pending, live, err := scanOnce()
		if !pending || !live || err == nil || tc.err != nil && !errors.Is(err, tc.err) {
			t.Errorf("%+v: pending=%v live=%v err=%v", tc, pending, live, err)
		}
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if p, l, e := scanOnce(); p || l || e != nil {
			t.Fatalf("empty rescan: %v %v %v", p, l, e)
		}
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipPidfdParentReplacement(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	pidfdOpen = fakePidfdOpen
	if _, err := Probe(); err != nil {
		t.Fatal(err)
	}
	for _, replaced := range []bool{false, true} {
		procRoot = t.TempDir()
		const parent, child = 990011, 990012
		writeStat(t, procRoot, parent, 'S', os.Getpid(), "100")
		writeStat(t, procRoot, child, 'S', parent, "101")
		task := filepath.Join(procRoot, strconv.Itoa(parent), "task", strconv.Itoa(parent))
		if err := os.MkdirAll(task, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(task, "children"), []byte(strconv.Itoa(child)), 0o600); err != nil {
			t.Fatal(err)
		}
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		top := &process{pid: parent, fd: int(r.Fd()), start: "100"}
		pidfdOpen = func(pid, flags int) (int, error) {
			if pid != child {
				t.Fatalf("unexpected bind %d", pid)
			}
			if replaced {
				// A readable original descriptor models exit during child binding.
				// Both the PID and the start tick in proc remain unchanged.
				if _, err := w.Write([]byte{1}); err != nil {
					t.Fatal(err)
				}
			}
			return fakePidfdOpen(pid, flags)
		}
		var signals []int
		pidfdSendSignal = func(fd int, _ unix.Signal, _ *unix.Siginfo, _ int) error { signals = append(signals, fd); return nil }
		err = top.stopTree()
		_ = r.Close()
		_ = w.Close()
		if replaced && (err == nil || !slices.Equal(signals, []int{top.fd})) {
			t.Errorf("replacement signaled: %v err=%v", signals, err)
		}
		if !replaced && (err != nil || len(signals) != 2 || signals[0] == top.fd || signals[1] != top.fd) {
			t.Errorf("intact ancestry: %v err=%v", signals, err)
		}
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipRechecksTasksBeforeAdmission(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	pidfdOpen = fakePidfdOpen
	self := strconv.Itoa(os.Getpid())
	procRoot = fakeProc(t, self, true)
	if _, err := Probe(); err != nil {
		t.Fatal(err)
	}
	// Admission may occur much later than the startup probe.
	if err := os.WriteFile(filepath.Join(procRoot, self, "task", self, "children"), []byte("-1"), 0o600); err != nil {
		t.Fatal(err)
	}
	setSubreaper = func() error { t.Error("admitted an invalid task scan"); return nil }
	if err := Prepare(); err == nil || !strings.Contains(err.Error(), "KENSA_NO_AGENT=1") {
		t.Fatalf("invalid child list admitted: %v", err)
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackSameTickReplacement(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	forceENOSYS()
	if err := Prepare(); err != nil || ownership() != modeSubreaper {
		t.Fatalf("fallback unavailable: %v", err)
	}
	for _, replace := range []string{"none", "child", "parent", "during-bind"} {
		t.Run(replace, func(t *testing.T) {
			restoreSeams(t)
			procRoot = t.TempDir()
			const member = 990091
			handle := exitedRoot(t).root
			parent := handle.Pid
			self := os.Getpid()
			writeStat(t, procRoot, parent, 'S', self, "100")
			writeStat(t, procRoot, member, 'S', parent, "101")
			writeChildren := func(pid int, children string) {
				dir := filepath.Join(procRoot, strconv.Itoa(pid), "task", strconv.Itoa(pid))
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "children"), []byte(children), 0600); err != nil {
					t.Fatal(err)
				}
			}
			writeChildren(parent, strconv.Itoa(member))
			top, err := bindRoot(handle)
			if err != nil {
				t.Fatal(err)
			}
			defer top.close()
			// A reaped process no longer exposes stat through its old
			// directory. The numeric pathname now names another process.
			recycle := func(pid int) {
				if err := os.RemoveAll(filepath.Join(procRoot, strconv.Itoa(pid))); err != nil {
					t.Fatal(err)
				}
			}
			if replace == "parent" {
				recycle(parent)
				writeStat(t, procRoot, parent, 'S', self, "100")
				writeChildren(parent, strconv.Itoa(member))
			}
			owned, err := top.captureWith(func(pid int) ([]int, error) {
				ids, err := children(pid)
				if pid == parent && replace == "during-bind" {
					recycle(parent)
					writeStat(t, procRoot, parent, 'S', self, "100")
				}
				return ids, err
			})
			for _, child := range owned {
				t.Cleanup(child.close)
			}
			if replace == "during-bind" {
				if err == nil || len(owned) != 0 {
					t.Fatalf("uncertain parent accepted: %d members, err=%v", len(owned), err)
				}
			} else if err != nil || replace != "parent" && len(owned) != 1 {
				t.Fatalf("capture: %d members, err=%v", len(owned), err)
			}
			if replace == "child" {
				recycle(member)
			}
			writeStat(t, procRoot, member, 'S', self, "101")
			signals := 0
			signalPID = func(pid int, sig unix.Signal) error {
				if pid != member || sig != unix.SIGKILL {
					t.Fatalf("unexpected signal %d to %d", sig, pid)
				}
				signals++
				writeStat(t, procRoot, member, 'Z', self, "101")
				return nil
			}
			if err := top.stopAdopted(owned); err != nil {
				t.Fatal(err)
			}
			if replace == "none" {
				if signals != 1 {
					t.Fatalf("original adopted member received %d signals", signals)
				}
				return
			}
			if signals != 0 {
				t.Fatalf("same-tick replacement received %d signals", signals)
			}
			// Unknown work must still hold quiescence through a live
			// observation, a reap and a final empty scan.
			writeChildren(self, strconv.Itoa(member))
			original := waitChild
			defer func() { waitChild = original }()
			waits := 0
			waitChild = func(pid int, status *unix.WaitStatus, flags int, _ *unix.Rusage) (int, error) {
				waits++
				if pid != member || flags != unix.WNOHANG || waits > 2 {
					t.Fatalf("unexpected wait: pid=%d flags=%d waits=%d", pid, flags, waits)
				}
				if waits == 1 {
					return 0, nil
				}
				*status = 0
				writeChildren(self, "")
				return member, nil
			}
			if err := quiesce(); err != nil || waits != 2 || signals != 0 {
				t.Fatalf("replacement join: waits=%d signals=%d err=%v", waits, signals, err)
			}
		})
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackProcessDirectories(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	forceENOSYS()
	if err := Prepare(); err != nil {
		t.Fatal(err)
	}
	// A real proc directory must stop exposing stat once the process is reaped.
	cmd := exec.Command("true")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	bound, bindErr := bindRoot(cmd.Process)
	waitErr := cmd.Wait()
	if bindErr != nil {
		t.Fatal(bindErr)
	}
	_, err := bound.stat()
	bound.close()
	if waitErr != nil || !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
		t.Fatalf("after reap: wait=%v stat=%v", waitErr, err)
	}

	// Inspect the specific directory targets so unrelated descriptor reuse
	// cannot make a leak pass or make a clean run fail.
	procRoot = t.TempDir()
	parent := cmd.Process.Pid
	const member = 990092
	signalPID = func(pid int, _ unix.Signal) error {
		t.Fatalf("unexpected signal to synthetic member %d", pid)
		return unix.EPERM
	}
	task := filepath.Join(procRoot, strconv.Itoa(parent), "task", strconv.Itoa(parent))
	if err := os.MkdirAll(task, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(task, "children"), []byte(strconv.Itoa(member)), 0600); err != nil {
		t.Fatal(err)
	}
	writeStat(t, procRoot, parent, 'S', os.Getpid(), "100")
	for i := 0; i < 32; i++ {
		writeStat(t, procRoot, member, 'Z', parent, "101")
		switch i % 4 {
		case 1: // Failure after opening the member directory.
			if err := os.WriteFile(filepath.Join(procRoot, strconv.Itoa(member), "stat"), nil, 0600); err != nil {
				t.Fatal(err)
			}
		case 2: // Failure after binding a child with the wrong parent.
			writeStat(t, procRoot, member, 'S', 1, "101")
		case 3: // Partial capture, with one owned member already appended.
			if err := os.WriteFile(filepath.Join(procRoot, strconv.Itoa(member), "task"), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		top, err := bindRoot(cmd.Process)
		if err != nil {
			t.Fatal(err)
		}
		err = top.stopTree()
		top.close()
		if (err == nil) != (i%4 == 0) {
			t.Fatalf("iteration %d: stop=%v", i, err)
		}
		if i%4 == 3 {
			if err := os.Remove(filepath.Join(procRoot, strconv.Itoa(member), "task")); err != nil {
				t.Fatal(err)
			}
		}
		fds, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join("/proc/self/fd", fd.Name()))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if strings.HasPrefix(target, procRoot+"/") {
				t.Fatalf("iteration %d leaked %s", i, target)
			}
		}
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipDotImportedReapers(t *testing.T) {
	specAC13(t)
	for _, tc := range []struct{ pkg, form string }{
		{"syscall", "Wait4"},
		{"golang.org/x/sys/unix", "Waitid"},
		{"golang.org/x/sys/unix", "SYS_WAITID"},
	} {
		src := fmt.Sprintf("package fixture\nimport . %q\nvar reap = %s", tc.pkg, tc.form)
		file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		scanReaperForms(file, func(form string) { found = append(found, form) })
		if !slices.Equal(found, []string{tc.form}) {
			t.Errorf("%s.%s: saw %v", tc.pkg, tc.form, found)
		}
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackChildWaitFailure(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	forceENOSYS()
	real := waitid
	self := 0
	for _, failure := range []error{unix.ENOSYS, unix.EPERM, unix.ECHILD, nil} {
		child := 0
		waitid = func(kind, id int, info *unix.Siginfo, flags int, usage *unix.Rusage) error {
			if kind != unix.P_PID || flags != unix.WEXITED|unix.WNOWAIT || info == nil || usage != nil {
				t.Errorf("unexpected waitid %d %d %x", kind, id, flags)
			}
			if id == os.Getpid() {
				self++
				return unix.ECHILD
			}
			child++
			if child == 1 {
				return unix.EINTR
			}
			if failure != nil {
				return failure
			}
			return real(kind, id, info, flags, usage)
		}
		out, _, err := Run(context.Background(), "sh", "-c", "echo finished")
		if self != 1 || child < 2 || out != "finished\n" || !errors.Is(err, failure) {
			t.Errorf("failure=%v self=%d child=%d output=%q err=%v", failure, self, child, out, err)
		}
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackRetainsRootDuringStop(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	forceENOSYS()
	real := waitid
	observed := make(chan int, 1)
	waitid = func(kind, id int, info *unix.Siginfo, flags int, usage *unix.Rusage) error {
		err := real(kind, id, info, flags, usage)
		if id != os.Getpid() && err == nil {
			// Deliver the child-specific failure while the cancellation
			// path still owns the root. The real WNOWAIT above gives us
			// a deterministic rendezvous at zombie state.
			observed <- id
			return unix.ENOSYS
		}
		return err
	}
	var pinned int
	signalPID = func(pid int, sig unix.Signal) error {
		if pinned == 0 {
			select {
			case pinned = <-observed:
				stat, err := readStat(pinned)
				if err != nil || stat.state != 'Z' || stat.ppid != os.Getpid() {
					t.Errorf("lost root before stop ended: %+v %v", stat, err)
				}
			case <-time.After(time.Second):
				t.Error("missing non-reaping root observation during stop")
				pinned = -1
			}
		}
		return unix.Kill(pid, sig)
	}
	root, _, _, _ := cancelTreeExpect(t, unix.ENOSYS)
	if pinned != root {
		t.Fatalf("held pid %d, expected root %d", pinned, root)
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackPipeAfterRootExit(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	forceENOSYS()
	pipeAfterRootExit(t, modeSubreaper, cancelOnReap)
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipPidfdPipeAfterRootExit(t *testing.T) {
	specAC13(t)
	if !pidfdWorks(t) {
		t.Skip("kernel without pidfd_open")
	}
	if !inIsolation(t) {
		return
	}
	pipeAfterRootExit(t, modePidfd, cancelOnReap)
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipPidfdUncanceledPipeAfterRootExit(t *testing.T) {
	specAC13(t)
	if !pidfdWorks(t) {
		t.Skip("kernel without pidfd_open")
	}
	if !inIsolation(t) {
		return
	}
	pipeAfterRootExit(t, modePidfd, noCancel)
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipPidfdCancelAfterWarning(t *testing.T) {
	specAC13(t)
	if !pidfdWorks(t) {
		t.Skip("kernel without pidfd_open")
	}
	if !inIsolation(t) {
		return
	}
	pipeAfterRootExit(t, modePidfd, cancelOnWarning)
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipPidfdLongCommandStaysQuiet(t *testing.T) {
	specAC13(t)
	if !pidfdWorks(t) {
		t.Skip("kernel without pidfd_open")
	}
	if !inIsolation(t) {
		return
	}
	out, warnings := agentStderr(t, "sleep 1.5; echo done")
	if ownership() != modePidfd || out != "done\n" || warnings != "" {
		t.Fatalf("mode=%v output=%q warnings=%q", ownership(), out, warnings)
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipPidfdPollWarnings(t *testing.T) {
	specAC13(t)
	if !pidfdWorks(t) {
		t.Skip("kernel without pidfd_open")
	}
	if !inIsolation(t) {
		return
	}
	for _, fault := range []string{"interrupted", "denied", "invalid"} {
		calls := 0
		pollRoot = func(fds []unix.PollFd, timeout int) (int, error) {
			calls++
			if len(fds) != 1 || timeout != 0 {
				t.Errorf("unexpected root poll: %+v timeout=%d", fds, timeout)
			}
			switch fault {
			case "denied":
				return -1, unix.EPERM
			case "invalid":
				fds[0].Revents = unix.POLLNVAL
				return 1, nil
			default:
				if calls == 1 {
					return -1, unix.EINTR
				}
				return unix.Poll(fds, timeout)
			}
		}
		out, warnings := agentStderr(t, "sleep 1.6; echo done")
		want := "kensa agent: UNRESOLVED pidfd observation; retaining lifetime until joined\n"
		if fault == "interrupted" {
			want = ""
		}
		if calls < 2 || out != "done\n" || warnings != want {
			t.Errorf("%s: polls=%d output=%q warnings=%q", fault, calls, out, warnings)
		}
	}
}

func captureAgentWarnings(t *testing.T) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = w
	t.Cleanup(func() {
		os.Stderr = saved
		_ = w.Close()
		_ = r.Close()
	})
	return r
}

const joinWarning = "kensa agent: UNRESOLVED command or output pipe; retaining lifetime until joined\n"

// A failed root signal leaves the non-reaping observer blocked even when
// there are no descendants. The shell reads a FIFO without spawning a child.
//
// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipFallbackFailedRootSignalWarns(t *testing.T) {
	specAC13(t)
	if !inIsolation(t) {
		return
	}
	forceENOSYS()
	dir := t.TempDir()
	gate := filepath.Join(dir, "gate")
	if err := unix.Mkfifo(gate, 0600); err != nil {
		t.Fatal(err)
	}
	release, err := os.OpenFile(gate, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = release.Close() }()
	r := captureAgentWarnings(t)
	signaled := make(chan int, 1)
	signalRoot = func(p *os.Process, sig os.Signal) error {
		if sig != os.Kill {
			t.Errorf("unexpected signal %v", sig)
		}
		signaled <- p.Pid
		return unix.EPERM
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		out, _, err := Run(ctx, "sh", "-c", `echo $$ > "$1/root"; read -r line < "$1/gate"; echo "$line"; exit 7`, "sh", dir)
		var exit *exec.ExitError
		if out != "late\n" || !errors.Is(err, context.Canceled) || !errors.Is(err, unix.EPERM) || !errors.As(err, &exit) || exit.ExitCode() != 7 {
			done <- fmt.Errorf("output=%q err=%v", out, err)
			return
		}
		done <- nil
	}()
	root := readPID(t, filepath.Join(dir, "root"))
	start := time.Now()
	cancel()
	select {
	case pid := <-signaled:
		if pid != root {
			t.Fatalf("signaled %d, want %d", pid, root)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing root stop")
	}
	if err := r.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(joinWarning))
	n, readErr := io.ReadFull(r, buf)
	elapsed := time.Since(start)
	if len(execution) != 1 {
		t.Fatal("released slot before root exit")
	}
	if _, err := release.WriteString("late\n"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := readStat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("root still present: %v", err)
	}
	if readErr != nil || string(buf[:n]) != joinWarning || elapsed < time.Second {
		t.Fatalf("missing delayed warning during failed stop, elapsed=%v stderr=%q err=%v", elapsed, buf[:n], readErr)
	}
}

type pipeCancellation int

const (
	noCancel pipeCancellation = iota
	cancelOnReap
	cancelOnWarning
)

// An unknown adopted writer outlives the root. With or without cancellation,
// issue the warning while retaining the slot and late output.
func pipeAfterRootExit(t *testing.T, want mode, schedule pipeCancellation) {
	t.Helper()
	if got := ownership(); got != want {
		t.Fatalf("ownership mode %v, want %v", got, want)
	}
	r := captureAgentWarnings(t)
	var wantErr error
	if schedule != noCancel {
		wantErr = context.Canceled
	}
	stopped := make(chan error, 1)
	if schedule == cancelOnWarning {
		real := pidfdSendSignal
		pidfdSendSignal = func(fd int, sig unix.Signal, info *unix.Siginfo, flags int) error {
			err := real(fd, sig, info, flags)
			stopped <- err
			return err
		}
	}
	start := time.Now()
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		out, _, err := Run(ctx, "sh", "-c", `
			echo $$ > "$1/root"
			(i=0; while [ ! -f "$1/release" ] && [ "$i" -lt 250 ]; do sleep 0.02; i=$((i+1)); done; echo late) &
			echo $! > "$1/writer"
		`, "sh", dir)
		if out != "late\n" || !errors.Is(err, wantErr) {
			done <- fmt.Errorf("output=%q err=%v", out, err)
			return
		}
		done <- nil
	}()
	root := readPID(t, filepath.Join(dir, "root"))
	writer := readPID(t, filepath.Join(dir, "writer"))
	observe(t, func() bool {
		_, err := readStat(root)
		stat, writerErr := readStat(writer)
		return errors.Is(err, os.ErrNotExist) && writerErr == nil && stat.ppid == os.Getpid()
	})
	if schedule == cancelOnReap {
		cancel()
	}
	// Observe a writable agent stderr before releasing the writer. A
	// warning produced only during the final child scan would be too late.
	if err := r.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(joinWarning))
	n, readErr := io.ReadFull(r, buf)
	elapsed := time.Since(start)
	if schedule == cancelOnWarning {
		cancel()
		// The root is reaped. Its original pidfd must still be valid
		// and report ESRCH when cancellation requests the stop.
		select {
		case err := <-stopped:
			if !errors.Is(err, unix.ESRCH) {
				t.Errorf("stop after root reap: %v", err)
			}
		case <-time.After(time.Second):
			t.Error("lost cancellation after warning")
		}
	}
	select {
	case err := <-done:
		t.Fatalf("returned before writer exit: %v", err)
	default:
	}
	if len(execution) != 1 {
		t.Fatal("released command slot before output join")
	}
	if err := os.WriteFile(filepath.Join(dir, "release"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if readErr != nil || string(buf[:n]) != joinWarning || elapsed < time.Second {
		t.Fatalf("expected delayed output warning before writer release, elapsed=%v stderr=%q err=%v", elapsed, buf[:n], readErr)
	}
	if _, err := readStat(writer); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("writer still present: %v", err)
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipMixedScanFailures(t *testing.T) {
	specAC13(t)
	restoreSeams(t)
	self := strconv.Itoa(os.Getpid())
	procRoot = fakeProc(t, self, true)
	file := filepath.Join(procRoot, self, "task", self, "children")
	old := waitChild
	defer func() { waitChild = old }()
	waits := 0
	waitChild = func(pid int, status *unix.WaitStatus, flags int, _ *unix.Rusage) (int, error) {
		waits++
		if pid != 990001 || flags != unix.WNOHANG {
			t.Fatalf("waited for %d with flags %d", pid, flags)
		}
		*status = 3 << 8
		return pid, nil
	}
	first, last := errors.New("initial scan"), errors.New("later scan")
	calls := 0
	err := quiesceWith(func(failed *failureHistory) (bool, bool, error) {
		calls++
		switch calls {
		case 1:
			return true, true, first
		case 2:
			if err := os.WriteFile(file, []byte("990001"), 0o600); err != nil {
				t.Fatal(err)
			}
		case 3:
			return true, true, last
		case 4:
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("continued polling after empty scan")
		}
		return reapChildren(failed)
	})
	want := fmt.Sprintf("descendant 990001 failed: %v", unix.WaitStatus(3<<8))
	if calls != 4 || waits != 1 || !errors.Is(err, first) || !errors.Is(err, last) || !strings.Contains(err.Error(), want) {
		t.Fatalf("calls=%d waits=%d want %q retained=%v", calls, waits, want, err)
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnershipWaitAliasReferences(t *testing.T) {
	specAC13(t)
	for _, alias := range []string{"waitChild", "waitid"} {
		args := "(1, nil, 0, nil)"
		if alias == "waitid" {
			args = "(1, 1, nil, 0, nil)"
		}
		for _, body := range []string{alias + args, "other := " + alias + "; _ = other"} {
			src := "package ownedexec\nfunc competing() { " + body + " }"
			file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			var found []string
			scanReaperForms(file, func(form string) { found = append(found, form) })
			if !slices.Equal(found, []string{"competing:" + alias}) || allowedReaperSites["internal/agent/ownedexec/process_linux.go:"+found[0]] != 0 {
				t.Errorf("%s: saw %v", body, found)
			}
		}
	}
}

// scanOnce includes both kinds of failure for tests of a single scan.
func scanOnce() (bool, bool, error) {
	var failed failureHistory
	pending, live, err := reapChildren(&failed)
	return pending, live, errors.Join(failed.first, failed.latest, err)
}
