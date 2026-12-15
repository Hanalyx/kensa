package signalfd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func waitClosedFlag(t *testing.T, s *SignalFD) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !s.closed.Load() {
		if time.Now().After(deadline) {
			t.Fatal("Close did not publish closure")
		}
		runtime.Gosched()
	}
}

// Descriptor numbers can be reused as soon as Close releases them.
// Both ends of an anonymous pipe share a device and inode.
func pipeIdentity(t *testing.T, fd int) unix.Stat_t {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func checkPipeReleased(fd int, original *unix.Stat_t) error {
	var now unix.Stat_t
	if err := unix.Fstat(fd, &now); err != nil {
		if errors.Is(err, unix.EBADF) {
			return nil
		}
		return fmt.Errorf("stat fd %d: %w", fd, err)
	}
	if original.Dev == now.Dev && original.Ino == now.Ino {
		return fmt.Errorf("fd %d still holds original pipe %d:%d", fd, now.Dev, now.Ino)
	}
	return nil
}

// @spec deadman-signalfd
// @ac AC-05
func TestSignalFD_LifetimeLease(t *testing.T) {
	t.Log("// @spec deadman-signalfd")
	t.Log("// @ac AC-05")
	for _, phase := range []string{"poll", "drain"} {
		t.Run(phase, func(t *testing.T) {
			s, err := New(unix.SIGUSR1)
			if err != nil {
				t.Fatal(err)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			// Always release a paused syscall before cleanup, including assertion failures.
			defer func() { unblock(); _ = s.Close() }()
			if phase == "poll" {
				s.poll = func(fds []unix.PollFd, timeout int) (int, error) {
					close(entered)
					<-release
					return unix.Poll(fds, timeout)
				}
			} else {
				s.read = func(fd int, b []byte) (int, error) { close(entered); <-release; return unix.Read(fd, b) }
				s.forwardSignal()
			}
			fd := s.FD()
			original := pipeIdentity(t, fd)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			waited := make(chan error, 1)
			go func() { waited <- s.Wait(ctx) }()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("syscall rendezvous not reached")
			}
			if s.mu.TryLock() {
				s.mu.Unlock()
				t.Error("descriptor operation did not retain its lifetime lease")
			}
			closed := make(chan error, 1)
			go func() { closed <- s.Close() }()
			waitClosedFlag(t, s)
			if now := pipeIdentity(t, fd); now.Dev != original.Dev || now.Ino != original.Ino {
				t.Error("descriptor replaced while operation is paused")
			}
			unblock()
			select {
			case err := <-waited:
				if !errors.Is(err, ErrClosed) {
					t.Errorf("Wait=%v; want ErrClosed", err)
				}
			case <-ctx.Done():
				t.Fatal("Wait stuck")
			}
			select {
			case err := <-closed:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("Close stuck")
			}
			if err := checkPipeReleased(fd, &original); err != nil {
				t.Error(err)
			}
		})
	}
}

// @spec deadman-signalfd
// @ac AC-08
func TestSignalFD_ClosedWaitDoesNotReadReusedDescriptor(t *testing.T) {
	t.Log("// @spec deadman-signalfd")
	t.Log("// @ac AC-08")
	// Reserve a separate pipe before the watched descriptor is allocated.
	pipe := make([]int, 2)
	if err := unix.Pipe2(pipe, unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])
	s, err := New(unix.SIGUSR1)
	if err != nil {
		t.Fatal(err)
	}
	fd := s.FD()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// Duplicate only into a free slot. Never overwrite another fd owner.
	deadline := time.Now().Add(3 * time.Second)
	for {
		reused, err := unix.FcntlInt(uintptr(pipe[0]), unix.F_DUPFD_CLOEXEC, fd)
		if err != nil {
			t.Fatal(err)
		}
		if reused == fd {
			break
		}
		if err := unix.Close(reused); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("fd %d remained busy", fd)
		}
		runtime.Gosched()
	}
	defer unix.Close(fd)
	if _, err := unix.Write(pipe[1], []byte{42}); err != nil {
		t.Fatal(err)
	}
	if err := s.Wait(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("Wait=%v", err)
	}
	var got [1]byte
	if n, err := unix.Read(fd, got[:]); err != nil || n != 1 || got[0] != 42 {
		t.Fatalf("unrelated descriptor consumed: n=%d data=%v err=%v", n, got, err)
	}
	if s.FD() != -1 {
		t.Fatal("closed FD accessor returned a descriptor")
	}
}

// @spec deadman-signalfd
// @ac AC-03
func TestSignalFD_ConcurrentCloseCompletesTeardown(t *testing.T) {
	t.Log("// @spec deadman-signalfd")
	t.Log("// @ac AC-03")
	s, err := New(unix.SIGUSR1)
	if err != nil {
		t.Fatal(err)
	}
	fd := s.FD()
	original := pipeIdentity(t, fd)
	start := make(chan struct{})
	results := make(chan error, 16)
	for range 16 {
		go func() {
			<-start
			err := s.Close()
			results <- errors.Join(err, checkPipeReleased(fd, &original), checkPipeReleased(s.writeNum, &original))
		}()
	}
	close(start)
	for range 16 {
		select {
		case err := <-results:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("concurrent Close stuck")
		}
		if s.FD() != -1 {
			t.Fatal("Close returned before closure")
		}
	}
}

// @spec deadman-signalfd
// @ac AC-06
func TestSignalFD_FullPipeDoesNotBlockPumpOrClose(t *testing.T) {
	t.Log("// @spec deadman-signalfd")
	t.Log("// @ac AC-06")
	s, err := New(unix.SIGUSR1)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	flags, err := unix.FcntlInt(uintptr(s.writeNum), unix.F_GETFL, 0)
	if err != nil {
		t.Fatal(err)
	}
	if flags&unix.O_NONBLOCK == 0 {
		t.Fatal("write end can block")
	}
	if flags, err := unix.FcntlInt(uintptr(s.readNum), unix.F_GETFL, 0); err != nil || flags&unix.O_NONBLOCK == 0 {
		t.Fatalf("read end can block: flags=%d err=%v", flags, err)
	}
	for _, fd := range []int{s.readNum, s.writeNum} {
		if f, e := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); e != nil || f&unix.FD_CLOEXEC == 0 {
			t.Fatalf("descriptor %d lacks CLOEXEC: %d %v", fd, f, e)
		}
	}
	for {
		_, err := unix.Write(s.writeNum, make([]byte, 4096))
		if errors.Is(err, unix.EAGAIN) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	// A queued real notification cannot leave the pump parked in a full pipe.
	s.sigCh <- syscall.SIGUSR1
	done := make(chan error, 1)
	go func() { s.forwardSignal(); done <- s.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("full pipe blocked teardown")
	}
}

// @spec deadman-signalfd
// @ac AC-07
func TestSignalFD_SignalLifecycle(t *testing.T) {
	t.Log("// @spec deadman-signalfd")
	t.Log("// @ac AC-07")
	// A SIGTERM exit alone could mean the very first delivery killed
	// the helper. Require each completed step before accepting that exit.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSignalFDSignalHelper$")
	cmd.Env = append(os.Environ(), "KENSA_SIGNAL_LIFECYCLE=successive-closes")
	output, err := cmd.CombinedOutput()
	t.Logf("SIGTERM helper:\n%s", output)
	const progress = "initial delivery\nfirst closed\nremaining delivery\nlast closed\n"
	if string(output) != progress {
		t.Fatalf("incomplete SIGTERM lifecycle: got %q, want %q (exit: %v)", output, progress, err)
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("want signal exit after final Close: %v", err)
	}
	status, ok := ee.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGTERM {
		t.Fatalf("want SIGTERM exit after final Close: %v", err)
	}
}

func TestSignalFDSignalHelper(t *testing.T) {
	if os.Getenv("KENSA_SIGNAL_LIFECYCLE") != "successive-closes" {
		return
	}
	signal.Reset(syscall.SIGTERM)
	other := make(chan os.Signal, 1)
	signal.Notify(other, syscall.SIGTERM)
	first, err := New(unix.SIGTERM)
	if err != nil {
		t.Fatal(err)
	}
	last, err := New(unix.SIGTERM)
	if err != nil {
		t.Fatal(err)
	}

	deliver := func(subscribers ...*SignalFD) {
		t.Helper()
		if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		for _, s := range subscribers {
			if err := s.Wait(ctx); err != nil {
				t.Fatal(err)
			}
		}
		select {
		case <-other:
		case <-ctx.Done():
			t.Fatal("independent subscriber missed SIGTERM")
		}
	}

	deliver(first, last)
	fmt.Println("initial delivery")
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	fmt.Println("first closed")
	deliver(last)
	fmt.Println("remaining delivery")
	signal.Stop(other)
	if err := last.Close(); err != nil {
		t.Fatal(err)
	}
	fmt.Println("last closed")
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {} // The parent enforces a timeout if default termination was lost.
}
