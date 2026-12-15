//go:build linux

package ownedexec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/Hanalyx/kensa/internal/agent/diagnostic"
)

// Test seams; production never reassigns them.
var (
	pidfdOpen       = unix.PidfdOpen
	pollRoot        = unix.Poll
	waitid          = unix.Waitid
	waitChild       = unix.Wait4
	pidfdSendSignal = unix.PidfdSendSignal
	signalPID       = unix.Kill
	signalRoot      = (*os.Process).Signal
	procRoot        = "/proc"
	sigchldAutoReap = readSIGCHLDAutoReap
	reapListed      = func() {}
	setSubreaper    = func() error { return unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) }
)

// selectMode chooses how signals are bound to process identity. Only ENOSYS
// from pidfd_open (a kernel older than 5.3, or a filter that reports the call
// as absent) selects the subreaper fallback. Every other error refuses.
func selectMode() (mode, string, error) {
	if err := checkPIDNamespace(); err != nil {
		return modeUnset, "", refusal(err)
	}
	if err := checkChildrenFile(); err != nil {
		return modeUnset, "", refusal(err)
	}
	fd, err := pidfdOpen(os.Getpid(), 0)
	if err == nil {
		if err := unix.Close(fd); err != nil {
			return modeUnset, "", refusal(fmt.Errorf("pidfd_open probe: %w", err))
		}
		return modePidfd, "", nil
	}
	if !errors.Is(err, unix.ENOSYS) {
		return modeUnset, "", refusal(fmt.Errorf("pidfd_open: %w", err))
	}
	if fallbackErr := checkSubreaperFallback(); fallbackErr != nil {
		return modeUnset, "", refusal(fmt.Errorf("pidfd_open: %w; subreaper fallback: %w", err, fallbackErr))
	}
	return modeSubreaper, fmt.Sprintf("process ownership: subreaper fallback (pidfd_open unavailable: %v)", err), nil
}

// checkPIDNamespace refuses a /proc mounted for another PID namespace. Every
// PID in it would name other processes, so child lists and identities would
// describe processes this agent does not own. NSpid lists this process's PID
// from the namespace of the /proc mount inward; one entry equal to getpid
// means the mount is this process's own namespace.
func checkPIDNamespace() error {
	path := filepath.Join(procRoot, "self", "status")
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		value, found := strings.CutPrefix(line, "NSpid:")
		if !found {
			continue
		}
		ids := strings.Fields(value)
		if len(ids) != 1 || ids[0] != strconv.Itoa(os.Getpid()) {
			return fmt.Errorf("%s belongs to another PID namespace (NSpid %q, this process %d)", procRoot, strings.Join(ids, " "), os.Getpid())
		}
		return nil
	}
	return fmt.Errorf("%s has no NSpid line, so its PID namespace cannot be confirmed", path)
}

// checkChildrenFile exercises the same task enumeration and reads that
// quiescence needs. A successful stat alone cannot establish readability.
func checkChildrenFile() error {
	if _, err := children(os.Getpid()); err != nil {
		return fmt.Errorf("cannot scan agent children: %w", err)
	}
	return nil
}

// checkSubreaperFallback verifies what the fallback relies on to pin a PID:
// the kernel leaves exited children as zombies until this process reaps them.
func checkSubreaperFallback() error {
	autoReap, err := sigchldAutoReap()
	if err != nil {
		return fmt.Errorf("read SIGCHLD disposition: %w", err)
	}
	if autoReap {
		return errors.New("SIGCHLD is ignored or SA_NOCLDWAIT is set, so the kernel reaps children without this process")
	}
	// Reject a missing waitid before admission. A filter can return a
	// different result for a child, so observeExit checks each root.
	var info unix.Siginfo
	err = waitid(unix.P_PID, os.Getpid(), &info, unix.WEXITED|unix.WNOWAIT, nil)
	if err == nil {
		return errors.New("waitid unexpectedly accepted the agent as its own child")
	}
	if !errors.Is(err, unix.ECHILD) {
		return fmt.Errorf("waitid(WNOWAIT): %w", err)
	}
	return nil
}

// saNoCLDWait is SA_NOCLDWAIT on amd64 and arm64, the release targets.
const saNoCLDWait = 0x2

// readSIGCHLDAutoReap reports whether the kernel reaps this process's exited
// children itself. On amd64 and arm64 the kernel sigaction starts with the
// handler and flags; the buffer covers the whole structure.
func readSIGCHLDAutoReap() (bool, error) {
	var old struct {
		handler uintptr
		flags   uintptr
		rest    [6]uintptr
	}
	const sigsetBytes = 8
	_, _, errno := unix.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(unix.SIGCHLD), 0, uintptr(unsafe.Pointer(&old)), sigsetBytes, 0, 0)
	if errno != 0 {
		return false, errno
	}
	const sigIgn = 1
	return old.handler == sigIgn || old.flags&saNoCLDWait != 0, nil
}

// Adoption prevents an exiting shell/double fork from hiding live descendants.
// This affects only the dedicated agent process; no host service is installed.
func prepare() error {
	if _, err := Probe(); err != nil {
		return err
	}
	// Probe can precede the first admission. Check current task visibility
	// before enabling ownership for the session.
	if err := checkChildrenFile(); err != nil {
		return refusal(err)
	}
	if err := setSubreaper(); err != nil {
		return refusal(fmt.Errorf("subreaper: %w", err))
	}
	return nil
}

// process is one owned process. fd is its pidfd, or -1 in subreaper mode.
// root is set for the started command only.
type process struct {
	pid, fd int
	proc    *os.Root // Original /proc/<pid> directory in fallback mode.
	start   string
	parent  *process
	root    *os.Process
}

type procStat struct {
	state   byte
	ppid    int
	threads int
	start   string
}

func readStat(pid int) (procStat, error) {
	return parseStat(os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat")))
}

// A proc directory remains tied to the original process. Reopening its
// numeric path could find a replacement with the very same start tick.
func (p *process) stat() (procStat, error) {
	if p.fd >= 0 {
		return readStat(p.pid)
	}
	if p.proc == nil {
		return procStat{}, errors.New("ownedexec: missing process directory")
	}
	return parseStat(p.proc.ReadFile("stat"))
}

func parseStat(data []byte, err error) (procStat, error) {
	if err != nil {
		return procStat{}, err
	}
	end := strings.LastIndexByte(string(data), ')')
	if end < 0 {
		return procStat{}, errors.New("ownedexec: malformed process identity")
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) <= 19 {
		return procStat{}, errors.New("ownedexec: truncated process identity")
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil || len(fields[0]) != 1 {
		return procStat{}, errors.New("ownedexec: malformed process identity")
	}
	threads, err := strconv.Atoi(fields[17])
	if err != nil {
		return procStat{}, errors.New("ownedexec: malformed process identity")
	}
	return procStat{state: fields[0][0], ppid: ppid, threads: threads, start: fields[19]}, nil
}

func identity(pid int) (string, error) {
	stat, err := readStat(pid)
	return stat.start, err
}

func bind(pid int) (*process, error) {
	if ownership() == modeSubreaper {
		dir, err := os.OpenRoot(filepath.Join(procRoot, strconv.Itoa(pid)))
		if err != nil {
			return nil, err
		}
		p := &process{pid: pid, fd: -1, proc: dir}
		stat, err := p.stat()
		if err != nil {
			p.close()
			return nil, err
		}
		p.start = stat.start
		return p, nil
	}
	start, err := identity(pid)
	if err != nil {
		return nil, err
	}
	fd, err := pidfdOpen(pid, 0)
	if err != nil {
		return nil, err
	}
	final, err := identity(pid)
	if err != nil || final != start {
		_ = unix.Close(fd)
		return nil, errors.New("ownedexec: process identity changed")
	}
	return &process{pid: pid, fd: fd, start: start}, nil
}

// Both modes require exclusive reaping and a stable SIGCHLD disposition
// without SIG_IGN or SA_NOCLDWAIT. Until Cmd.Wait starts, even an exited
// root must retain its PID so the initial bind cannot select a replacement.
func bindRoot(handle *os.Process) (*process, error) {
	root, err := bind(handle.Pid)
	if err != nil {
		return nil, err
	}
	root.root = handle
	return root, nil
}

func (p *process) close() {
	if p.proc != nil {
		_ = p.proc.Close()
	}
	if p.fd >= 0 {
		_ = unix.Close(p.fd)
	}
}

// Children can be attached to any Go runtime thread, not just the main task.
func children(pid int) ([]int, error) {
	// Glob suppresses directory errors, making an unreadable task list
	// indistinguishable from a scan with no children.
	dir := filepath.Join(procRoot, strconv.Itoa(pid), "task")
	tasks, err := os.ReadDir(dir)
	self := pid == os.Getpid()
	if err != nil {
		if !self && (errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH)) {
			return nil, nil // A descendant can exit during capture.
		}
		return nil, err
	}
	found := make(map[int]bool)
	leader := false
	for _, task := range tasks {
		data, err := os.ReadFile(filepath.Join(dir, task.Name(), "children"))
		if err != nil {
			if !self && (errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH)) {
				continue
			}
			return nil, err
		}
		if task.Name() == strconv.Itoa(pid) {
			leader = true
		}
		for _, value := range strings.Fields(string(data)) {
			child, err := strconv.Atoi(value)
			if err != nil {
				return nil, err
			}
			if child <= 0 {
				return nil, fmt.Errorf("ownedexec: invalid child PID %d", child)
			}
			found[child] = true
		}
	}
	// The agent must observe at least its own leader before it can
	// claim quiescence, even when every visible list was empty.
	if self && !leader {
		return nil, fmt.Errorf("ownedexec: missing leader in %s", dir)
	}
	result := make([]int, 0, len(found))
	for pid := range found {
		result = append(result, pid)
	}
	return result, nil
}

// capture snapshots the live descendants of p, each bound to its identity.
// It returns what it bound before any error, so the caller still stops those.
func (p *process) capture() ([]*process, error) {
	return p.captureWith(children)
}

func (p *process) captureWith(list func(int) ([]int, error)) ([]*process, error) {
	var owned []*process
	seen := map[int]bool{p.pid: true}
	var walk func(*process) error
	walk = func(parent *process) error {
		before, err := parent.stat()
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil || before.start != parent.start {
			return errors.New("ownedexec: descendant parent identity unavailable")
		}
		ids, err := list(parent.pid)
		if err != nil {
			return err
		}
		for _, pid := range ids {
			if seen[pid] {
				continue
			}
			seen[pid] = true
			child, err := bind(pid)
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
				continue
			}
			if err != nil {
				return err
			}
			stat, err := child.stat()
			if err != nil {
				child.close()
				return err
			}
			if stat.ppid != parent.pid || stat.start != child.start {
				child.close()
				return errors.New("ownedexec: descendant no longer belongs to parent")
			}
			// Check the original parent *after* the child's PPID. Its
			// number could have been reused while binding the child.
			after, err := parent.stat()
			if err != nil || after.start != parent.start {
				child.close()
				return errors.New("ownedexec: descendant ownership changed")
			}
			if parent.fd >= 0 {
				if err := parent.checkLive(); err != nil {
					child.close()
					return err
				}
			}
			child.parent = parent
			owned = append(owned, child)
			if err := walk(child); err != nil {
				return err
			}
		}
		return nil
	}
	err := walk(p)
	return owned, err
}

// checkLive runs after validating the child's parent. A concurrent Wait
// could have reaped the original parent and allowed its PID to be reused
// within the same start tick. Only its original pidfd can rule that out.
func (p *process) checkLive() error {
	fds := []unix.PollFd{{Fd: int32(p.fd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	if err != nil {
		return fmt.Errorf("ownedexec: poll parent %d: %w", p.pid, err)
	}
	if n != 0 || fds[0].Revents != 0 {
		return fmt.Errorf("ownedexec: parent %d no longer live during capture", p.pid)
	}
	return nil
}

// rootExited is a diagnostic hint only. The caller holds the pidfd until
// Wait and the output copies finish. A reaped root may report POLLHUP.
func (p *process) rootExited() (exited, known bool) {
	fds := []unix.PollFd{{Fd: int32(p.fd), Events: unix.POLLIN}}
	n, err := pollRoot(fds, 0)
	if err != nil {
		return false, false
	}
	events := fds[0].Revents
	if n == 0 && events == 0 {
		return false, true
	}
	if n == 1 && events != 0 && events&^(unix.POLLIN|unix.POLLHUP) == 0 {
		return true, true
	}
	return false, false
}

// observeExit never consumes the child's status. On failure the caller
// relinquishes signaling and still joins Wait and all adopted work.
func (p *process) observeExit() error {
	var info unix.Siginfo
	for {
		err := waitid(unix.P_PID, p.pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("ownedexec: waitid for command %d: %w", p.pid, err)
		}
		return nil
	}
}

func (p *process) stopTree() error {
	owned, captureErr := p.capture()
	defer func() {
		for _, child := range owned {
			child.close()
		}
	}()
	if ownership() == modeSubreaper {
		return errors.Join(captureErr, p.stopAdopted(owned))
	}
	// Pidfds bind every signal to the captured identity, even if it exits or
	// changes its process group/session between the observation and signal.
	var signalErr error
	for _, child := range append(owned, p) {
		if err := pidfdSendSignal(child.fd, unix.SIGKILL, nil, 0); err != nil && !errors.Is(err, unix.ESRCH) {
			signalErr = errors.Join(signalErr, err)
		}
	}
	return errors.Join(captureErr, signalErr)
}

// stopAdopted stops the tree without pidfds. A PID is signaled only while it
// cannot be reused:
//   - The root goes through os.Process. The caller starts Cmd.Wait
//     only after this function returns. The concurrent exit observer
//     uses WNOWAIT, so the root PID stays pinned throughout the stop.
//   - Any other owned process is signaled only while it is this agent's own
//     unreaped child through the original proc directory, with the captured
//     start time. Only quiesce reaps adopted children, under the execution
//     slot the caller holds, so the PID stays pinned from check to kill.
//
// A descendant whose parent still lives can be reaped and its PID reused at
// any time, so it is never signaled directly. Once its parent dies the kernel
// reparents it to this subreaper, and a later pass signals it.
func (p *process) stopAdopted(owned []*process) error {
	var result error
	if err := signalRoot(p.root, os.Kill); err != nil && !errors.Is(err, os.ErrProcessDone) {
		result = fmt.Errorf("ownedexec: stop command: %w", err)
	}
	self := os.Getpid()
	pending := make(map[*process]bool, len(owned))
	for _, child := range owned {
		pending[child] = true
	}
	killed := make(map[*process]bool)
	// abandon stops waiting on a process and its owned subtree, which cannot
	// be reparented here while it lives.
	abandon := func(stuck *process) {
		for child := range pending {
			for up := child; up != nil; up = up.parent {
				if up == stuck {
					delete(pending, child)
					break
				}
			}
		}
	}
	began := time.Now()
	warned := false
	for len(pending) > 0 {
		for child := range pending {
			stat, err := child.stat()
			switch {
			// Reuse before adoption is possible. After our signal either
			// disappearance or reuse proves the child lost its pin.
			case errors.Is(err, os.ErrNotExist), errors.Is(err, unix.ESRCH), err == nil && stat.start != child.start:
				if killed[child] {
					result = errors.Join(result, fmt.Errorf("ownedexec: owned descendant %d was reaped during its stop", child.pid))
				}
				delete(pending, child)
			case err != nil:
				result = errors.Join(result, err)
				abandon(child)
			case stat.state == 'X' || stat.state == 'Z' && stat.threads <= 1:
				// Every thread has exited; the kernel reparented its children
				// before this. A leader that exited alone also shows Z, but
				// its other threads still run and it stays below.
				delete(pending, child)
			case killed[child] || stat.ppid != self:
				// Dying, or its parent still lives.
			default:
				if err := signalPID(child.pid, unix.SIGKILL); err != nil {
					result = errors.Join(result, fmt.Errorf("ownedexec: stop descendant %d: %w", child.pid, err))
					abandon(child)
					continue
				}
				killed[child] = true
			}
		}
		if len(pending) == 0 {
			break
		}
		if !warned && time.Since(began) > time.Second {
			diagnostic.Println("kensa agent: UNRESOLVED owned descendant stop; retaining lifetime until it exits")
			warned = true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return result
}

func reapChildren(failed *failureHistory) (pending, live bool, err error) {
	ids, err := children(os.Getpid())
	if err != nil {
		return true, true, err
	}
	reapListed()
	for _, pid := range ids {
		var status unix.WaitStatus
		got, err := waitChild(pid, &status, unix.WNOHANG, nil)
		if err != nil {
			// A failed wait cannot rule out a live child. Keep prior
			// failures because a later scan cannot recover reaped status.
			return true, true, fmt.Errorf("ownedexec: wait for child %d: %w", pid, err)
		}
		switch {
		case got == 0:
			pending, live = true, true
		case got != pid || !(status.Exited() || status.Signaled()):
			return true, true, fmt.Errorf("ownedexec: invalid wait for child %d: pid %d status %v", pid, got, status)
		default:
			// A child may exit after the list was read, its own children
			// reparented here unseen. A reap never proves quiescence; only a
			// scan that reaps nothing and finds nothing running does. A reap
			// alone is not a live child, so it does not warn.
			pending = true
			if !status.Exited() || status.ExitStatus() != 0 {
				failed.record(fmt.Errorf("ownedexec: adopted command descendant %d failed: %v", pid, status))
			}
		}
	}
	return pending, live, nil
}
