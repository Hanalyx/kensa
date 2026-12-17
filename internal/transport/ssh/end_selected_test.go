package ssh

import (
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const sleeperMark = "kensa-connect-test-sleeper"

// Keep the mark in a shell argument. On systems where sleep is a script
// the kernel replaces argv[0], so a mark passed there would disappear.
func markedSleeper(t *testing.T, mark, setup string) (*os.Process, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	t.Cleanup(func() { _ = w.Close() })
	return os.StartProcess("/bin/sh", []string{"sh", "-c", setup + "read -r line", "LocalCommand=#" + mark}, &os.ProcAttr{Files: []*os.File{r}})
}

// A scan that misses a process, as one does while the process is in
// execve and its cmdline reads empty, is not taken as proof that none is
// left: the next scan finds it, and it is ended.
//
// @spec ssh-connection
// @ac AC-18
func TestEndSelectedDoesNotStopAtOneEmptyScan(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-18")
	p, err := markedSleeper(t, sleeperMark, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Kill(); _, _ = p.Wait() })
	exited := make(chan struct{})
	go func() { _, _ = p.Wait(); close(exited) }()
	var scans atomic.Int32
	endSelected(sleeperMark, func() []int {
		// The first scan misses it; later scans see it until it has
		// exited.
		if scans.Add(1) == 1 {
			return nil
		}
		select {
		case <-exited:
			return nil
		default:
			return []int{p.Pid}
		}
	}, syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(3 * time.Second):
		t.Fatalf("the process the first scan missed still runs after %d scans", scans.Load())
	}
}

// SIGKILL goes only to a process the last scan found. A process that
// ignores SIGTERM is killed while scans still find it, and is left alone
// once scans stop finding it: a pid remembered from an earlier scan may
// since have been reused.
//
// @spec ssh-connection
// @ac AC-18
func TestEndSelectedKillsOnlyWhatTheLastScanFound(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-18")
	start := func(t *testing.T) (*os.Process, chan struct{}) {
		t.Helper()
		p, err := markedSleeper(t, sleeperMark, "trap '' TERM; ")
		if err != nil {
			t.Fatal(err)
		}
		exited := make(chan struct{})
		go func() { _, _ = p.Wait(); close(exited) }()
		t.Cleanup(func() { _ = p.Kill(); <-exited })
		// Let the shell install its trap.
		time.Sleep(200 * time.Millisecond)
		return p, exited
	}
	t.Run("still found at the end: killed", func(t *testing.T) {
		p, exited := start(t)
		endSelected(sleeperMark, func() []int {
			select {
			case <-exited:
				return nil
			default:
				return []int{p.Pid}
			}
		}, syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(3 * time.Second):
			t.Fatal("a process the last scan found, which ignores SIGTERM, still runs")
		}
	})
	t.Run("found once, then not: left alone", func(t *testing.T) {
		p, exited := start(t)
		var scans atomic.Int32
		endSelected(sleeperMark, func() []int {
			if scans.Add(1) == 1 {
				return []int{p.Pid}
			}
			return nil
		}, syscall.SIGTERM)
		select {
		case <-exited:
			t.Fatal("endSelected killed a pid only an earlier scan found")
		case <-time.After(300 * time.Millisecond):
		}
		if err := p.Signal(syscall.Signal(0)); err != nil {
			t.Fatalf("the process is gone: %v", err)
		}
	})
}

// startSleeper starts a process that exits on SIGTERM, and returns it with
// a channel closed once it has exited and its wait status.
func startSleeper(t *testing.T) (*os.Process, chan struct{}, *syscall.WaitStatus) {
	t.Helper()
	p, err := markedSleeper(t, sleeperMark, "")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var ws syscall.WaitStatus
	go func() {
		if st, err := p.Wait(); err == nil {
			ws = st.Sys().(syscall.WaitStatus)
		}
		close(done)
	}()
	t.Cleanup(func() { _ = p.Kill(); <-done })
	return p, done, &ws
}

// Two empty scans end endSelected only when they come one after the other:
// a scan that finds a process starts the count again, so a process the
// scan after that finds is still ended.
//
// @spec ssh-connection
// @ac AC-18
func TestEndSelectedNeedsTwoEmptyScansInARow(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-18")
	first, _, _ := startSleeper(t)
	second, secondDone, _ := startSleeper(t)
	var scans atomic.Int32
	endSelected(sleeperMark, func() []int {
		switch scans.Add(1) {
		case 1, 3:
			return nil
		case 2:
			return []int{first.Pid}
		}
		select {
		case <-secondDone:
			return nil
		default:
			return []int{second.Pid}
		}
	}, syscall.SIGTERM)
	select {
	case <-secondDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("the process the fourth scan found still runs after %d scans", scans.Load())
	}
}

// endSelected asks with SIGTERM first: a process that exits on it ends by
// SIGTERM, and endSelected returns without waiting out its 2 s limit.
//
// @spec ssh-connection
// @ac AC-18
func TestEndSelectedAsksWithSIGTERMFirst(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-18")
	p, done, ws := startSleeper(t)
	began := time.Now()
	endSelected(sleeperMark, func() []int {
		select {
		case <-done:
			return nil
		default:
			return []int{p.Pid}
		}
	}, syscall.SIGTERM)
	took := time.Since(began)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the process still runs")
	}
	if !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Errorf("the process ended with status %v, want SIGTERM", *ws)
	}
	if took >= time.Second {
		t.Errorf("endSelected took %s for a process that exits on SIGTERM", took)
	}
}
