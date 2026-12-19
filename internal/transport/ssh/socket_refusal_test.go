package ssh

import (
	"context"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/transport/sshtest"
)

// noSocketDirs fails unless base holds no directory a Connect made.
func noSocketDirs(t *testing.T, base string) {
	t.Helper()
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("a refusal left %s behind", filepath.Join(base, e.Name()))
	}
}

// Every refusal leaves nothing behind: no master, no process ssh forked for
// the path and no directory. A master whose command line an ssh rewrote
// (-oControlMaster=yes as one word) is not recognized as this Connect's
// own, so the ownership check refuses it; it is still this Connect's, at
// its own new path, and is asked to exit there.
//
// @spec ssh-connection
// @ac AC-12
func TestEveryRefusalLeavesNothingBehind(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-12")
	t.Run("a master with joined arguments", func(t *testing.T) {
		log, _ := socketStandIn(t, standIn{joined: true})
		fixedSuffix(t, "joined00")
		dir := shortSocketDir(t)
		path := filepath.Join(dir, "kensa-joined00", "m")
		cfg := Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: dir, ConnectTimeout: 5 * time.Second}
		if tr, err := Connect(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "is not the one this connection started") {
			t.Fatalf("Connect with a rewritten master command line: %v, %v", tr, err)
		}
		pid := recordedPID(t, "joined.pid")
		if pid == 0 || !gone(pid) {
			t.Errorf("the master this Connect started (pid %d) still runs", pid)
		}
		exitsOnlyItsOwnPath(t, log(), path)
		noSocketDirs(t, dir)
	})
	t.Run("ssh fails to connect", func(t *testing.T) {
		socketStandIn(t, standIn{fail: true})
		dir := shortSocketDir(t)
		cfg := Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: dir, ConnectTimeout: 5 * time.Second}
		if tr, err := Connect(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "connect failed") {
			t.Fatalf("Connect when ssh fails: %v, %v", tr, err)
		}
		noSocketDirs(t, dir)
	})
	t.Run("sshpass not on PATH", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		targetenv.UseTestPath(t, os.Getenv("PATH"))
		dir := shortSocketDir(t)
		cfg := Config{Host: "h.invalid", User: "u", Password: "pw", Port: 22, SocketDir: dir, ConnectTimeout: 5 * time.Second} // pragma: allowlist secret
		if tr, err := Connect(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "sshpass") {
			t.Fatalf("Connect with no sshpass: %v, %v", tr, err)
		}
		noSocketDirs(t, dir)
	})
}

// The ownership check counts only this user's processes: a process of
// another user whose command line names this socket as a master, or
// carries this Connect's mark, is never taken for this Connect's master,
// nor ended by a refusal.
//
// @spec ssh-connection
// @ac AC-12
func TestMasterProcessesCountsOnlyThisUser(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-12")
	path := filepath.Join(shortSocketDir(t), "kensa-uid00000", "m")
	p, err := os.StartProcess("/bin/sh", []string{"sh", "-c", sshtest.Holder, "ssh", "-o", "LocalCommand=#kensa-connect-uid", "-o", "ControlMaster=yes", "-o", "ControlPath=" + path, "h.invalid"}, &os.ProcAttr{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Signal(syscall.SIGKILL); _, _ = p.Wait() })
	found := func() bool {
		pids, err := masterProcesses(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, pid := range pids {
			if pid == p.Pid {
				return true
			}
		}
		return false
	}
	deadline := time.Now().Add(3 * time.Second)
	for !found() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !found() {
		t.Fatal("this user's master process was not found")
	}
	saved := processUID
	processUID = func() int { return os.Getuid() + 1 }
	t.Cleanup(func() { processUID = saved })
	if found() {
		t.Error("another user's process was counted as this Connect's master")
	}
	if pids, err := markedProcesses("kensa-connect-uid"); err != nil || len(pids) != 0 {
		t.Error("another user's process was counted as carrying this Connect's mark")
	}
	endSelected("kensa-connect-uid", func() []int {
		pids, err := markedProcesses("kensa-connect-uid")
		if err != nil {
			t.Fatal(err)
		}
		return pids
	}, syscall.SIGTERM)
	if !alive(p.Pid) {
		t.Error("a refusal ended another user's process")
	}
}

// A Connect the caller cuts off after ssh started this Connect's master
// still ends that master and leaves nothing behind: the check that finds
// the master gets its own time limit, because the caller's context is what
// ended ssh.
//
// @spec ssh-connection
// @ac AC-12
func TestACutOffConnectEndsItsMasterAndLeavesNothing(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-12")
	// The stand-in starts the master, then hangs until the deadline ends it.
	fakeSSH(t, "( kensa_master \"$@\" )\nexec sleep 5")
	base := shortSocketDir(t)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	tr, err := Connect(ctx, Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: base, ConnectTimeout: 5 * time.Second})
	if tr != nil || err == nil {
		t.Fatalf("Connect: %v, %v; want a refusal", tr, err)
	}
	noSocketDirs(t, base)
}
