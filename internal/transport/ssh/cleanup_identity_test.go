package ssh

import (
	"context"
	"errors"
	"fmt"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Hanalyx/kensa/internal/transport/sshtest"
)

// @spec ssh-connection
// @ac AC-18
func TestEndSelectedRejectsReusedPID(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-18")
	other, done, _ := startSleeper(t)
	// Simulate a stale enumeration by supplying an unrelated process
	// now occupying the PID selected in the previous snapshot.
	endSelected("kensa-connect-stale", func() []int { return []int{other.Pid} }, syscall.SIGTERM)
	select {
	case <-done:
		t.Fatal("cleanup signaled an unrelated process")
	case <-time.After(50 * time.Millisecond):
	}
}

// @spec ssh-connection
// @ac AC-07
func TestCloseLeavesReplacementMaster(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-07")
	log, _ := socketStandIn(t, standIn{})
	tr, err := Connect(context.Background(), Config{Host: "h.invalid", User: "u", SocketDir: shortSocketDir(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	other, done, _ := startSleeper(t)
	replacement := []byte(fmt.Sprintln(other.Pid))
	if err := os.WriteFile(tr.socketPath+".new", replacement, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tr.socketPath+".new", tr.socketPath); err != nil {
		t.Fatal(err)
	}
	first := tr.Close()
	if first == nil || tr.Close() != first {
		t.Fatal("expected the same incomplete cleanup error on repeated close")
	}
	if strings.Contains(log(), "-O exit") {
		t.Errorf("exit through replacement: %s", log())
	}
	if got, err := os.ReadFile(tr.socketPath); err != nil || string(got) != string(replacement) {
		t.Errorf("replacement lost: %q %v", got, err)
	}
	select {
	case <-done:
		t.Error("ended replacement master")
	case <-time.After(50 * time.Millisecond):
	}
	if pids, err := markedProcesses(tr.mark); err != nil || len(pids) != 0 {
		t.Error("left original master running")
	}
}

// @spec ssh-connection
// @ac AC-12
func TestConnectRefusesWithoutSafeSignaling(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-12")
	log, _ := socketStandIn(t, standIn{})
	saved := sendProcessSignal
	t.Cleanup(func() { sendProcessSignal = saved })
	for _, failure := range []error{unix.ENOSYS, unix.EPERM} {
		sendProcessSignal = func(int, unix.Signal, *unix.Siginfo, int) error { return failure }
		base := shortSocketDir(t)
		tr, err := Connect(context.Background(), standInConfig(base))
		if tr != nil || !errors.Is(err, failure) || log() != "" {
			t.Fatalf("Connect on unavailable process signaling = %v, %v, calls %s", tr, err, log())
		}
		noSocketDirs(t, base)
	}
}

// @spec ssh-connection
// @ac AC-12
func TestSudoRefusalExitsOnce(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-12")
	log, _ := socketStandIn(t, standIn{refuseSudo: true})
	cfg := standInConfig(shortSocketDir(t))
	cfg.Sudo = true
	tr, err := Connect(context.Background(), cfg)
	if tr != nil || err == nil || strings.Count(log(), "-O exit ") != 1 {
		t.Fatalf("sudo refusal = %v, %v, calls %s", tr, err, log())
	}
	noSocketDirs(t, cfg.SocketDir)
}

// @spec ssh-connection
// @ac AC-07
func TestCloseBoundsStalledSocket(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-07")
	client, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("requires OpenSSH")
	}
	dir := shortSocketDir(t)
	path := filepath.Join(dir, "m")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte("#!/bin/sh\nexec \""+client+"\" -F /dev/null \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	mark, err := connectMark()
	if err != nil {
		t.Fatal(err)
	}
	p, err := markedSleeper(t, mark, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Kill(); _, _ = p.Wait() }()
	tr := &Transport{cfg: Config{Host: "127.0.0.1"}, socketPath: path, socketDir: dir, mark: mark, socket: pinSocket(path)}
	started := time.Now()
	if err := tr.Close(); err == nil {
		t.Fatal("claimed successful cleanup of stalled socket")
	}
	if elapsed := time.Since(started); elapsed > 8*time.Second {
		t.Fatalf("stalled Close took %s", elapsed)
	}
	if !gone(p.Pid) {
		t.Error("left a marked process running")
	}
	if err := l.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := l.Accept()
	if err != nil {
		t.Fatalf("no OpenSSH control check: %v", err)
	}
	conn.Close()
}

// @spec ssh-connection
// @ac AC-07
func TestClosePreservesReplacementDirectory(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-07")
	socketStandIn(t, standIn{})
	tr, err := Connect(context.Background(), standInConfig(shortSocketDir(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if err := os.Rename(tr.socketDir, tr.socketDir+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(tr.socketDir, 0700); err != nil {
		t.Fatal(err)
	}
	replacement, err := os.Stat(tr.socketDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err == nil {
		t.Error("claimed successful cleanup despite directory replacement")
	}
	if got, err := os.Stat(tr.socketDir); err != nil || !os.SameFile(replacement, got) {
		t.Fatalf("replacement directory lost: %v", err)
	}
}

// @spec ssh-connection
// @ac AC-07
func TestConnect_RealHost_UnmarkedCloseLeavesForeignMaster(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-07")
	host := os.Getenv("KENSA_TEST_SSH_HOST")
	if host == "" {
		t.Skip("requires real SSH fixture")
	}
	port, _ := strconv.Atoi(os.Getenv("KENSA_TEST_SSH_PORT"))
	cfg := Config{Host: host, Port: port, KeyPath: os.Getenv("KENSA_TEST_SSH_KEY"), User: os.Getenv("KENSA_TEST_SSH_USER")}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	owner, err := Connect(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	tr := &Transport{cfg: cfg, socketDir: owner.socketDir, socketPath: owner.socketPath}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if res, err := owner.Run(ctx, "true"); err != nil || res.ExitCode != 0 {
		t.Fatalf("unmarked Close touched foreign master: %v, %v", res, err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
}

// @spec ssh-connection
// @ac AC-18
func TestCleanupRequiresObservableTermination(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-18")
	proc := t.TempDir()
	pid := filepath.Join(proc, "42")
	observe := func(mark string) ([]int, error) {
		return scanProcessDir(context.Background(), proc, func(args []string) bool { return carriesMark(args, mark) })
	}
	check := func(want error) {
		t.Helper()
		if err := endObserved("kensa-connect-missing", syscall.SIGTERM, observe); !errors.Is(err, want) {
			t.Fatalf("termination observation: %v, want %v", err, want)
		}
	}
	if err := os.Mkdir(pid, 0700); err != nil {
		t.Fatal(err)
	}
	check(syscall.ENOENT)
	if err := os.Mkdir(filepath.Join(pid, "cmdline"), 0700); err != nil {
		t.Fatal(err)
	}
	check(syscall.EISDIR)
	proc = filepath.Join(t.TempDir(), "no-proc")
	check(syscall.ENOENT)
	proc = t.TempDir()
	check(nil)
}

// A marked process that every scan still lists after the signals is not a
// confirmed termination: endObserved reports it, even though no scan failed.
//
// @spec ssh-connection
// @ac AC-18
func TestAMarkedProcessStillListedIsAnUnconfirmedTermination(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-18")
	const mark = "kensa-connect-0123456789abcdef"
	proc := t.TempDir()
	pid := filepath.Join(proc, "42")
	if err := os.Mkdir(pid, 0700); err != nil {
		t.Fatal(err)
	}
	cmdline := "ssh-master\x00-o\x00PermitLocalCommand=no\x00-oLocalCommand=#" + mark + "\x00"
	if err := os.WriteFile(filepath.Join(pid, "cmdline"), []byte(cmdline), 0600); err != nil {
		t.Fatal(err)
	}
	observe := func(mark string) ([]int, error) {
		return scanProcessDir(context.Background(), proc, func(args []string) bool { return carriesMark(args, mark) })
	}
	if pids, err := observe(mark); err != nil || len(pids) != 1 || pids[0] != 42 {
		t.Fatalf("the fake process is not listed as marked: %v, %v", pids, err)
	}
	err := endObserved(mark, syscall.SIGTERM, observe)
	if err == nil || !strings.Contains(err.Error(), "could not confirm termination of a marked master") {
		t.Fatalf("a marked process still listed after the signals: %v, want an unconfirmed termination", err)
	}
}

// @spec ssh-connection
// @ac AC-07
func TestMasterBindAliasRetiredUntilTerminationObserved(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-07")
	socketStandIn(t, standIn{})
	tr, err := Connect(context.Background(), standInConfig(shortSocketDir(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if _, err := os.Lstat(tr.bindPath); !errors.Is(err, unix.ENOTDIR) {
		t.Fatalf("master can still unlink via %q: %v", tr.bindPath, err)
	}
	if got, err := os.Readlink(filepath.Dir(tr.bindPath)); err != nil || got != "/dev/null" {
		t.Fatalf("inert alias %q: %v", got, err)
	}
	if _, err := os.Lstat(tr.ControlSocket()); err != nil {
		t.Fatal(err)
	}
	slot := tr.bindSlot
	tr.retainBindSlot()
	defer func() {
		if retainedSlots.CompareAndDelete(slot, tr.mark) {
			_ = unix.Close(slot)
		}
	}()
	reclaimBindSlots(context.Background(), scanProcesses)
	if _, ok := retainedSlots.Load(slot); !ok {
		t.Fatal("slot reused while master alive")
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	calls := 0
	reclaimBindSlots(context.Background(), func(context.Context, func([]string) bool) ([]int, error) {
		calls++
		if calls == 1 {
			return nil, nil
		}
		return nil, unix.EACCES
	})
	if _, ok := retainedSlots.Load(slot); !ok {
		t.Fatal("slot reused after an uncertain scan")
	}
	// A reclaim whose scan overruns its deadline releases nothing, so the
	// slot stays reserved. Every later reclaim retries it. A real scan can
	// overrun too under load, so release is asserted across repeated calls
	// within a bound, not on one call.
	reclaimBindSlots(context.Background(), overrunScan)
	if _, ok := retainedSlots.Load(slot); !ok {
		t.Fatal("slot released by a reclaim that overran its deadline")
	}
	if !reclaimedWithin(slot, 10*time.Second) {
		t.Fatal("slot still reserved after positive absence")
	}
}

// overrunScan stands in for a process scan that takes longer than
// reclaimBindSlots allows: it returns only when its context ends.
func overrunScan(ctx context.Context, _ func([]string) bool) ([]int, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// reclaimedWithin calls reclaimBindSlots with the real scan, as each later
// Connect does, until slot is released or limit passes.
func reclaimedWithin(slot int, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for {
		reclaimBindSlots(context.Background(), scanProcesses)
		if _, ok := retainedSlots.Load(slot); !ok {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// retainProbeSlot reserves a fresh descriptor under mark, as retainBindSlot
// does, and releases it at cleanup if it is still reserved.
func retainProbeSlot(t *testing.T, mark string) int {
	t.Helper()
	fd, err := unix.Open("/dev/null", unix.O_CLOEXEC|unix.O_PATH, 0)
	if err != nil {
		t.Fatal(err)
	}
	retainedSlots.Store(fd, mark)
	t.Cleanup(func() {
		if retainedSlots.CompareAndDelete(fd, mark) {
			_ = unix.Close(fd)
		}
	})
	return fd
}

// A slot whose reclaim overran its deadline stays reserved and holds no
// later Connect back. That Connect's own reclaim releases it once no
// process carries its mark. A slot whose mark a live process still carries
// stays reserved across the Connect.
//
// @spec ssh-connection
// @ac AC-18
func TestAnOverrunReclaimKeepsTheSlotUntilALaterConnectReleasesIt(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-18")
	suffix := strconv.Itoa(os.Getpid()) + "-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	goneMark, liveMark := "kensa-connect-overrun-gone-"+suffix, "kensa-connect-overrun-live-"+suffix
	gone := retainProbeSlot(t, goneMark)
	live := retainProbeSlot(t, liveMark)
	holder := exec.Command("sh", "-c", sshtest.Holder, "ssh-master", "-oLocalCommand=#"+liveMark)
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = holder.Process.Signal(syscall.SIGTERM)
		_ = holder.Wait()
	})
	seen := func() bool {
		pids, err := markedProcesses(liveMark)
		return err == nil && len(pids) == 1 && pids[0] == holder.Process.Pid
	}
	for limit := time.Now().Add(10 * time.Second); !seen(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(limit) {
			t.Fatal("the live holder never showed its mark")
		}
	}

	reclaimBindSlots(context.Background(), overrunScan)
	for _, fd := range []int{gone, live} {
		if _, ok := retainedSlots.Load(fd); !ok {
			t.Fatalf("slot %d released by a reclaim that overran its deadline", fd)
		}
	}

	socketStandIn(t, standIn{})
	limit := time.Now().Add(10 * time.Second)
	for {
		tr, err := Connect(context.Background(), standInConfig(shortSocketDir(t)))
		if err != nil {
			t.Fatalf("a retained slot held a later Connect back: %v", err)
		}
		if err := tr.Close(); err != nil {
			t.Fatal(err)
		}
		if _, ok := retainedSlots.Load(gone); !ok {
			break
		}
		if time.Now().After(limit) {
			t.Fatal("no later Connect released the slot whose mark no process carries")
		}
	}
	if _, ok := retainedSlots.Load(live); !ok {
		t.Fatal("a Connect released the slot whose mark a live process carries")
	}
}

// @spec ssh-connection
// @ac AC-07
func TestPinnedRemovalRejectsSymlinkToOriginal(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-07")
	for _, directory := range []bool{false, true} {
		dir := t.TempDir()
		path := filepath.Join(dir, "entry")
		backup := path + ".original"
		var err error
		if directory {
			err = os.Mkdir(path, 0700)
		} else {
			err = os.WriteFile(path, nil, 0600)
		}
		if err != nil {
			t.Fatal(err)
		}
		pin := pinSocket(path)
		if pin == nil {
			t.Fatal("cannot pin original")
		}
		t.Cleanup(func() { _ = pin.Close() })
		if err := os.Rename(path, backup); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(backup, path); err != nil {
			t.Fatal(err)
		}
		if err := removePinned(path, pin, directory); err == nil {
			t.Fatal("removed a replacement link")
		}
		if got, err := os.Readlink(path); err != nil || got != backup {
			t.Fatalf("replacement link changed: %s %v", got, err)
		}
		if same, err := matchesPin(backup, pin); err != nil || !same {
			t.Fatalf("original changed: %v", err)
		}
	}
}

// @spec ssh-connection
// @ac AC-18
func TestReclaimBatchesSlotsAndHonorsCancellation(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-18")
	for i := 0; i < 32; i++ {
		mark := fmt.Sprintf("kensa-connect-probe-%d", i)
		fd, err := unix.Open("/dev/null", unix.O_CLOEXEC|unix.O_PATH, 0)
		if err != nil {
			t.Fatal(err)
		}
		retainedSlots.Store(fd, mark)
		t.Cleanup(func() {
			if retainedSlots.CompareAndDelete(fd, mark) {
				_ = unix.Close(fd)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	scans := 0
	reclaimBindSlots(ctx, func(ctx context.Context, match func([]string) bool) ([]int, error) {
		scans++
		cancel()
		return nil, nil
	})
	if scans != 1 {
		t.Fatalf("cancellation used %d scans", scans)
	}
	count := func() int {
		n := 0
		retainedSlots.Range(func(k, v any) bool {
			if strings.HasPrefix(v.(string), "kensa-connect-probe-") {
				n++
			}
			return true
		})
		return n
	}
	if count() != 32 {
		t.Fatalf("cancellation retained %d slots", count())
	}
	scans = 0
	reclaimBindSlots(context.Background(), func(ctx context.Context, match func([]string) bool) ([]int, error) {
		scans++
		match([]string{"-oLocalCommand=#kensa-connect-probe-3"})
		return nil, nil
	})
	if scans != 2 || count() != 1 {
		t.Fatalf("used %d scans and retained %d slots", scans, count())
	}
}
