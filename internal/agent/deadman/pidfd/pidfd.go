// Package pidfd wraps Linux's pidfd_open(2) for race-free
// parent-death detection in the rebuilt agent-side deadman
// subsystem.
//
// **Why pidfd.** The agent is spawned by SSH. If the SSH
// connection drops, the agent's parent process terminates.
// The agent's event loop (D-004) needs a race-free way to
// detect this so it can fire the in-process rollback BEFORE
// the agent itself dies. Traditional approaches (SIGCHLD,
// polling getppid()==1, prctl(PR_SET_PDEATHSIG)) all have
// races or limitations; pidfd_open opens a file descriptor
// tied to the parent's process identity (not its PID, which
// can be reused) and the fd becomes POLLIN-readable when
// the process exits.
//
// ProbeSupport detects kernels without pidfd_open. The agent also checks
// for reparenting so it can drain recovery without a parent descriptor.
//
// **Concurrency contract.**
//   - ProbeSupport: safe to call from any goroutine; result
//     cached via sync.Once.
//   - Open / OpenParent / FD / Close: safe to call from any
//     goroutine.
//   - Wait: one goroutine at a time. Close DOES unblock Wait
//     safely via the poll-loop's closed-flag check.
//
// Spec: specs/deadman/pidfd.spec.yaml (D-002).
package pidfd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// ErrKernelTooOld reports ENOSYS from pidfd_open. A filter can
// produce the same result as a kernel without this syscall.
var ErrKernelTooOld = errors.New("pidfd: pidfd_open unsupported on this kernel (requires ≥5.3)")

// ErrPidfdBlocked is returned by ProbeSupport when the
// kernel supports pidfd_open but a security policy (seccomp,
// Docker default profile on older versions, hardened
// containers) blocks the syscall — detected via EPERM or
// EACCES. The agent refuses command ownership on either error.
var ErrPidfdBlocked = errors.New("pidfd: pidfd_open blocked by security policy (seccomp/capabilities)")

// ErrClosed is returned by methods on a Pidfd that has
// already been Close()d.
var ErrClosed = errors.New("pidfd: pidfd is closed")

// ErrParentGone is returned by OpenParent when getppid()
// returns 0 or 1 — meaning the parent has already exited
// and the process has been reparented to init (or is itself
// init). The caller's deadman should treat this as
// "parent already dead, fire rollback immediately" rather
// than open a pidfd on init that will never fire.
var ErrParentGone = errors.New("pidfd: parent process has already exited (reparented to init)")

// pollInterval matches the timerfd package — 50ms wakeup
// for ctx/closed checks.
const pollInterval = 50

var (
	probeOnce   sync.Once
	probeResult error
)

// ProbeSupport returns nil if pidfd_open works on this
// kernel, ErrKernelTooOld if not, or a wrapped error for
// other probe failures.
//
// Safe to call concurrently; result cached via sync.Once.
// The probe opens a pidfd for the current process (which
// always exists) and closes it immediately.
func ProbeSupport() error {
	probeOnce.Do(func() {
		fd, err := unix.PidfdOpen(os.Getpid(), 0)
		if err == nil {
			_ = unix.Close(fd)
		}
		probeResult = probeError(err)
	})
	return probeResult
}

func probeError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.ENOSYS):
		return ErrKernelTooOld
	case errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES):
		return ErrPidfdBlocked
	default:
		return fmt.Errorf("pidfd: probe failed: %w", err)
	}
}

// Pidfd wraps a Linux pidfd_open(2) file descriptor.
//
// The fd becomes POLLIN-readable when the referenced process
// exits, regardless of whether that process is a child of
// the current one. Use for race-free parent-death detection
// in D-005's event loop.
type Pidfd struct {
	fd        int
	pid       int
	closed    atomic.Bool
	mu        sync.RWMutex
	closeOnce sync.Once
	closeErr  error
	// Per-instance syscall seam for real-kernel lifetime controls.
	poll func([]unix.PollFd, int) (int, error)
}

// Open opens a pidfd for the given PID.
//
// Set FD_CLOEXEC explicitly so rollback commands cannot inherit the pidfd.
//
// Returns ErrKernelTooOld / ErrPidfdBlocked if the probe
// indicated pidfd_open is unavailable. Returns a wrapped
// unix.ESRCH if pid doesn't exist.
func Open(pid int) (*Pidfd, error) {
	if err := ProbeSupport(); err != nil {
		return nil, err
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, fmt.Errorf("pidfd: open pid %d: %w", pid, err)
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("pidfd: set CLOEXEC on fd: %w", err)
	}
	return &Pidfd{fd: fd, pid: pid, poll: unix.Poll}, nil
}

// OpenParent opens a pidfd for the current process's parent
// (unix.Getppid()). Convenience for D-005's deadman event
// loop: if the parent dies, the pidfd fires.
//
// Returns ErrParentGone if Getppid() returns 0 or 1 — the
// process is either init itself OR has already been
// reparented because the original parent exited. In either
// case opening a pidfd would either fail or wait forever;
// D-005 should treat this as "parent already dead, fire
// rollback now."
func OpenParent() (*Pidfd, error) {
	ppid := unix.Getppid()
	if ppid <= 1 {
		return nil, ErrParentGone
	}
	return Open(ppid)
}

// FD returns the underlying file descriptor for epoll
// registration (D-004). Returns -1 once closure begins. The snapshot is not
// a descriptor lease; external users must finish before Close.
func (p *Pidfd) FD() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed.Load() {
		return -1
	}
	return p.fd
}

// PID returns the process ID this pidfd refers to. Useful
// for diagnostics; the pidfd's identity is tied to the
// process's start-time, not its PID, so the PID is just an
// informational tag.
func (p *Pidfd) PID() int {
	return p.pid
}

// Wait blocks until the referenced process exits OR ctx is
// canceled OR Close is called. Returns nil on process exit;
// ctx.Err() on context cancel; ErrClosed if Close happens
// during the wait.
//
// Same poll-based pattern as the timerfd package — avoids
// the Go-on-Linux fd-reuse footgun on parked blocking
// reads.
func (p *Pidfd) Wait(ctx context.Context) error {
	for {
		if p.closed.Load() {
			return ErrClosed
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		ready, err := p.waitOnce(ctx)
		if ready || err != nil {
			return err
		}
	}
}

// waitOnce retains descriptor ownership through poll and the closed-state check.
func (p *Pidfd) waitOnce(ctx context.Context) (bool, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed.Load() {
		return false, ErrClosed
	}
	fds := []unix.PollFd{{Fd: int32(p.fd), Events: unix.POLLIN}}
	n, err := p.poll(fds, pollInterval)
	if p.closed.Load() {
		return false, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if errors.Is(err, unix.EINTR) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("pidfd: poll: %w", err)
	}
	if n == 0 {
		return false, nil
	}
	if fds[0].Revents&unix.POLLNVAL != 0 {
		return false, ErrClosed
	}
	return fds[0].Revents&unix.POLLIN != 0, nil
}

// Close publishes closure, joins active descriptor operations and releases the
// pidfd. Concurrent Close calls wait for the same completed teardown.
func (p *Pidfd) Close() error {
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		p.mu.Lock()
		defer p.mu.Unlock()
		if err := unix.Close(p.fd); err != nil && !errors.Is(err, unix.EBADF) {
			p.closeErr = fmt.Errorf("pidfd: close: %w", err)
		}
	})
	return p.closeErr
}
