package ssh

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/targetenv"
	"github.com/Hanalyx/kensa/internal/transport/sshtest"
)

// standInMaster is the shell a stand-in ssh uses to model a ControlMaster
// faithfully enough for Connect's ownership check. Given $sock, the
// ControlPath:
//
//   - start_master starts a process whose command line is the master's
//     arguments, as ssh -fN forks the master, which records its own pid at
//     $sock (sshtest.HolderShell);
//   - check_master answers ssh -O check: "Master running (pid=N)" with the
//     pid at $sock, or exit 255 with no master there;
//   - exit_master ends that process, as ssh -O exit does.
const standInMaster = sshtest.HolderShell + `
start_master() { kensa_start_holder "$sock" "$@" </dev/null >/dev/null 2>&1; }
check_master() { pid=$(cat "$sock" 2>/dev/null); [ -n "$pid" ] || exit 255; echo "Master running (pid=$pid)" >&2; exit 0; }
exit_master() {
  pid=$(cat "$sock" 2>/dev/null)
  [ -n "$pid" ] && kill "$pid" 2>/dev/null
  [ "$sock" -ef "$resolved" ] && rm -f -- "$resolved"
  exit 0
}
`

// standIn configures socketStandIn.
type standIn struct {
	// raced: another process takes the path between Connect's check and
	// ssh's bind, and ssh, like OpenSSH, falls back to a direct connection
	// that it forks into the background.
	raced bool
	// quiet: ssh says nothing about it, as under LogLevel QUIET.
	quiet bool
	// foreign, when raced, is the pid of the other connection's master
	// that answers at the path.
	foreign int
	// joined: the master's command line joins each -o with its option
	// (-oControlMaster=yes), as an ssh that rewrites its arguments might.
	joined bool
	// fail: the master's ssh exits 255 and starts nothing.
	fail bool
	// takenDuring: while this ssh starts, another process with the master's
	// options (but not this Connect's mark) takes the path; its pid is
	// recorded at foreign.pid beside the log.
	takenDuring bool
	// deaf: the master's ssh forks a process with the joined command line
	// but nothing answers at the path; its pid is recorded at deaf.pid.
	deaf bool
	// noMasterOption: the master's command line keeps every argument but
	// ControlMaster=yes.
	noMasterOption bool
	// twin: the master's command line is joined, and a second process with
	// the master's exact arguments runs beside it; its pid is recorded at
	// twin.pid.
	twin bool
	// takenFails: when the path is taken, ssh exits 255 and forks nothing,
	// as OpenSSH does when the direct connection it falls back to fails.
	takenFails bool
	// ownFails: ssh starts its master, then exits 255.
	ownFails bool
	// badPid: ssh -O check answers with a pid too large to parse.
	badPid bool
	// swapOnCheck: ssh -O check replaces the socket entry with a copy (the
	// same pid, a new file) before it answers for the master.
	swapOnCheck bool
	refuseSudo  bool
}

// socketStandIn puts a stand-in ssh first on PATH that logs each call. As a
// master it starts a process with the master's arguments and records its pid
// at its ControlPath. When the path is taken it starts that process anyway,
// as the direct connection OpenSSH falls back to, records its pid in
// orphan.pid, and exits 0. Like OpenSSH, the master removes its socket on exit.
func socketStandIn(t *testing.T, o standIn) (log func() string, orphan func() int) {
	t.Helper()
	bin := t.TempDir()
	logPath := filepath.Join(bin, "log")
	orphanPath := filepath.Join(bin, "orphan.pid")
	take := ""
	if o.raced {
		take = `echo ` + strconv.Itoa(o.foreign) + ` > "$sock"; `
	}
	if o.takenDuring {
		take = `kensa_start_holder "$sock" -o ControlMaster=yes -o "ControlPath=$sock" </dev/null >/dev/null 2>&1; cat "$sock" > ` + filepath.Join(bin, "foreign.pid") + `; `
	}
	say := `echo "ControlSocket $sock already exists, disabling multiplexing" >&2; `
	start := `start_master "$@"`
	if o.joined {
		// Every argument kept, each -o joined with its option.
		start = `j=; o=; for a do if [ "$a" = -o ]; then o=1; elif [ -n "$o" ]; then j="$j -o$a"; o=; else j="$j $a"; fi; done; kensa_start_holder "$sock" $j </dev/null >/dev/null 2>&1; cat "$sock" > ` + filepath.Join(bin, "joined.pid")
	}
	joinedHolder := `j=; o=; for a do if [ "$a" = -o ]; then o=1; elif [ -n "$o" ]; then j="$j -o$a"; o=; else j="$j $a"; fi; done; sh -c '` + sshtest.Holder + `' ssh-master $j </dev/null >/dev/null 2>&1 & `
	if o.deaf {
		start = joinedHolder + `echo $! > ` + filepath.Join(bin, "deaf.pid")
	}
	if o.noMasterOption {
		start = `j=; for a do if [ "$a" = ControlMaster=yes ]; then j=${j% -o}; else j="$j $a"; fi; done; kensa_start_holder "$sock" $j </dev/null >/dev/null 2>&1`
	}
	if o.twin {
		start = `kensa_start_holder ` + filepath.Join(bin, "twin.pid") + ` "$@" </dev/null >/dev/null 2>&1; j=; o=; for a do if [ "$a" = -o ]; then o=1; elif [ -n "$o" ]; then j="$j -o$a"; o=; else j="$j $a"; fi; done; kensa_start_holder "$sock" $j </dev/null >/dev/null 2>&1`
	}
	if o.fail {
		start = `exit 255`
	}
	if o.ownFails {
		start = `start_master "$@"; exit 255`
	}
	// The process ssh forks runs the holder in a subshell, with no exec, so
	// it carries ssh's arguments, the mark among them, from the moment it
	// exists: a forked process that then execs reads an empty
	// /proc/<pid>/cmdline while it is in execve.
	fallback := `( ` + sshtest.Holder + ` ) </dev/null >/dev/null 2>&1 & echo $! > ` + orphanPath + `; exit 0`
	if o.takenFails {
		fallback = `exit 255`
	}
	check := ""
	if o.badPid {
		check = `check_master() { echo "Master running (pid=99999999999999999999)" >&2; exit 0; }
`
	}
	if o.swapOnCheck {
		check = `check_master() { pid=$(cat "$sock" 2>/dev/null); [ -n "$pid" ] || exit 255; cp -- "$sock" "$sock.swap" && mv -f -- "$sock.swap" "$sock" || exit 255; echo "Master running (pid=$pid)" >&2; exit 0; }
`
	}
	if o.quiet {
		say = ""
	}
	probe := "exit 0"
	if o.refuseSudo {
		probe = "exit 1"
	}
	script := `#!/bin/sh
` + standInMaster + check + `
sock=; for a do case "$a" in ControlPath=*) sock=${a#ControlPath=};; esac; done
resolved=$sock
if [ "$1 $2" = "-O exit" ]; then
  resolved=$(readlink "$sock") || exit 255
  [ "$sock" -ef "$resolved" ] || exit 255
fi
echo "$1 $2 $resolved" >> ` + logPath + `
if [ "$1" = -fN ]; then
  ` + take + `if [ -e "$sock" ]; then ` + say + fallback + `; fi
  ` + start + `; exit 0
fi
[ "$1 $2" = "-O check" ] && check_master
[ "$1 $2" = "-O exit" ] && exit_master
[ -e "$sock" ] || exit 255
` + probe + `
`
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	log = func() string { b, _ := os.ReadFile(logPath); return string(b) }
	orphan = func() int {
		b, _ := os.ReadFile(orphanPath)
		n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		return n
	}
	return log, orphan
}

func shortSocketDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "kn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func fixedSuffix(t *testing.T, suffixes ...string) {
	t.Helper()
	old := socketSuffix
	i := 0
	socketSuffix = func() (string, error) {
		s := suffixes[i%len(suffixes)]
		i++
		return s, nil
	}
	t.Cleanup(func() { socketSuffix = old })
}

// alive reports whether pid is a running process (not a zombie).
func alive(pid int) bool {
	if pid <= 0 || syscall.Kill(pid, 0) != nil {
		return false
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	return len(f) > 0 && f[0] != "Z"
}

func gone(pid int) bool {
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if !alive(pid) {
			return true
		}
	}
	return false
}

// Each Connect to one host gets its own private directory and socket, so one
// transport's Close never ends another's master, and Close removes the
// directory.
//
// @spec ssh-connection
// @ac AC-07
func TestEveryConnectGetsItsOwnSocket(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-07")
	log, _ := socketStandIn(t, standIn{})
	cfg := Config{Host: "h.invalid", User: "u", SocketDir: shortSocketDir(t), ConnectTimeout: 5 * time.Second}
	a, err := Connect(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Connect(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if a.socketPath == b.socketPath || filepath.Dir(a.socketPath) == filepath.Dir(b.socketPath) {
		t.Fatalf("two Connects share a socket or its directory: %s and %s", a.socketPath, b.socketPath)
	}
	for _, tr := range []*Transport{a, b} {
		info, err := os.Lstat(filepath.Dir(tr.socketPath))
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("socket directory of %s: %v %v", tr.socketPath, info, err)
		}
	}
	_ = a.Close()
	if _, err := b.Run(context.Background(), "true"); err != nil {
		t.Fatalf("the first transport's Close ended the second's master: %v\n%s", err, log())
	}
	_ = b.Close()
	for _, tr := range []*Transport{a, b} {
		if _, err := os.Lstat(filepath.Dir(tr.socketPath)); err == nil {
			t.Errorf("Close left the socket directory of %s", tr.socketPath)
		}
	}
}

// A directory a crashed run left behind, with its orphan master's socket,
// is never adopted: Connect makes a directory of its own and leaves the
// orphan alone.
//
// @spec ssh-connection
// @ac AC-08
func TestConnectNeverAdoptsAnOrphanMaster(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-08")
	log, _ := socketStandIn(t, standIn{})
	dir := shortSocketDir(t)
	cfg := Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: dir, ConnectTimeout: 5 * time.Second}
	if err := os.Mkdir(filepath.Join(dir, "kensa-0rphan00"), 0o700); err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(dir, "kensa-0rphan00", "m")
	l, err := net.Listen("unix", orphan)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	fixedSuffix(t, "0rphan00", "0wn00000")
	tr, err := Connect(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()
	if tr.socketPath != filepath.Join(dir, "kensa-0wn00000", "m") || strings.Contains(log(), orphan) {
		t.Fatalf("Connect used the orphan's directory (%s):\n%s", tr.socketPath, log())
	}
	if _, err := os.Lstat(orphan); err != nil {
		t.Fatalf("the orphan's socket was touched: %v", err)
	}
}

// A taken name is never used, and a taken socket is never adopted. When the
// socket is taken while ssh starts, Connect refuses whether or not ssh says
// it disabled multiplexing (LogLevel QUIET silences it): the master that
// answers is not the one it started. Either way it ends the process ssh
// forked, sends the other master no exit, and leaves its socket alone.
//
// @spec ssh-connection
// @ac AC-10
func TestConnectRefusesATakenSocket(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-10")
	t.Run("every name taken", func(t *testing.T) {
		log, _ := socketStandIn(t, standIn{})
		fixedSuffix(t, "taken000")
		dir := shortSocketDir(t)
		taken := filepath.Join(dir, "kensa-taken000")
		if err := os.Mkdir(taken, 0o700); err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("unix", filepath.Join(taken, "m"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		cfg := Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: dir, ConnectTimeout: 5 * time.Second}
		if tr, err := Connect(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "every name tried was taken") {
			t.Fatalf("Connect with every name taken: %v, %v", tr, err)
		}
		if got := log(); got != "" {
			t.Errorf("ssh ran with every name taken:\n%s", got)
		}
		if _, err := os.Lstat(filepath.Join(taken, "m")); err != nil {
			t.Errorf("the taken socket was removed: %v", err)
		}
	})
	foreign := func(t *testing.T) int {
		t.Helper()
		other, err := os.StartProcess("/bin/sleep", []string{"sleep", "120"}, &os.ProcAttr{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = other.Kill(); _, _ = other.Wait() })
		return other.Pid
	}
	// A process that carries this path but is not a master, such as a
	// multiplexing client of the other connection, is not this connection's
	// master either, even under LogLevel QUIET: Connect sends it nothing,
	// leaves it and its socket, and ends only what its own ssh forked.
	t.Run("answered by a process that only names the path", func(t *testing.T) {
		dir := shortSocketDir(t)
		path := filepath.Join(dir, "kensa-client00", "m")
		other, err := os.StartProcess("/bin/sh", []string{"sh", "-c", sshtest.Holder, "ssh", "-o", "ControlMaster=no", "-o", "ControlPath=" + path, "h.invalid"}, &os.ProcAttr{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = other.Signal(syscall.SIGTERM); _, _ = other.Wait() })
		log, orphan := socketStandIn(t, standIn{raced: true, quiet: true, foreign: other.Pid})
		fixedSuffix(t, "client00")
		cfg := Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: dir, ConnectTimeout: 5 * time.Second}
		if tr, err := Connect(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "is not the one this connection started") {
			t.Fatalf("Connect took a process that only names its path for its master: %v, %v", tr, err)
		}
		leftAlone(t, log(), path, other.Pid)
		if pid := orphan(); pid == 0 || !gone(pid) {
			t.Errorf("the process ssh forked (pid %d) still runs", pid)
		}
	})
	// When ssh reports the path taken, or, under LogLevel QUIET, the master
	// answering there is not a process this Connect started, the master is
	// another process's: Connect sends it nothing, leaves it and its
	// socket, and ends only the process its own ssh forked.
	for _, quiet := range []bool{false, true} {
		name := "taken while ssh starts"
		want := "disabling multiplexing"
		if quiet {
			name += ", LogLevel QUIET"
			want = "is not the one this connection started"
		}
		t.Run(name, func(t *testing.T) {
			other := foreign(t)
			log, orphan := socketStandIn(t, standIn{raced: true, quiet: quiet, foreign: other})
			fixedSuffix(t, "raced000")
			dir := shortSocketDir(t)
			cfg := Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: dir, ConnectTimeout: 5 * time.Second}
			path := filepath.Join(dir, "kensa-raced000", "m")
			if tr, err := Connect(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("Connect over a socket taken while ssh started: %v, %v", tr, err)
			}
			if pid := orphan(); pid == 0 || !gone(pid) {
				t.Errorf("the process ssh forked (pid %d) still runs", pid)
			}
			leftAlone(t, log(), path, other)
		})
	}
	// The other process carries this path and the master's options, so the
	// argv match alone counts it: it was there before this Connect's ssh
	// ran, so it is left (as is the one answering).
	t.Run("taken by a process with the master's options, LogLevel QUIET", func(t *testing.T) {
		dir := shortSocketDir(t)
		path := filepath.Join(dir, "kensa-argvmas0", "m")
		other, err := os.StartProcess("/bin/sh", []string{"sh", "-c", sshtest.Holder, "ssh-master", "-o", "ControlMaster=yes", "-o", "ControlPath=" + path}, &os.ProcAttr{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = other.Kill(); _, _ = other.Wait() })
		bystander, err := os.StartProcess("/bin/sh", []string{"sh", "-c", sshtest.Holder, "ssh-master", "-o", "ControlMaster=yes", "-o", "ControlPath=" + path}, &os.ProcAttr{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = bystander.Kill(); _, _ = bystander.Wait() })
		log, orphan := socketStandIn(t, standIn{raced: true, quiet: true, foreign: other.Pid})
		fixedSuffix(t, "argvmas0")
		cfg := Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: dir, ConnectTimeout: 5 * time.Second}
		if tr, err := Connect(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "is not the one this connection started") {
			t.Fatalf("Connect: %v, %v", tr, err)
		}
		leftAlone(t, log(), path, other.Pid)
		if !alive(bystander.Pid) {
			t.Error("Connect ended a process it did not start that carries the master's options")
		}
		if pid := orphan(); pid == 0 || !gone(pid) {
			t.Errorf("the process ssh forked (pid %d) still runs", pid)
		}
	})
}

// A process that takes the path while Connect's ssh starts carries the
// master's options but not the Connect's mark: under LogLevel QUIET it is
// refused as another's, sent nothing, and left with its socket, while the
// direct connection Connect's ssh forked is ended.
//
// @spec ssh-connection
// @ac AC-10
func TestConnectLeavesAMasterThatTookItsPathWhileSSHStarted(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-10")
	log, orphan := socketStandIn(t, standIn{takenDuring: true, quiet: true})
	fixedSuffix(t, "during00")
	dir := shortSocketDir(t)
	path := filepath.Join(dir, "kensa-during00", "m")
	cfg := Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: dir, ConnectTimeout: 5 * time.Second}
	tr, err := Connect(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "is not the one this connection started; refusing it, and leaving it and its socket") {
		t.Fatalf("Connect over a path taken while ssh started: %v, %v", tr, err)
	}
	standIn, err := exec.LookPath("ssh")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(standIn), "foreign.pid"))
	other, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if other == 0 {
		t.Fatal("the stand-in recorded no foreign pid")
	}
	t.Cleanup(func() { _ = syscall.Kill(other, syscall.SIGKILL) })
	leftAlone(t, log(), path, other)
	if pid := orphan(); pid == 0 || !gone(pid) {
		t.Errorf("the process ssh forked (pid %d) still runs", pid)
	}
}

// An entry that replaces the socket while ssh -O check runs is not the
// socket this Connect's master bound, even when the master that answers is
// this Connect's own. Connect refuses it, sends no exit through it, ends its
// own marked master and leaves the replacing entry, and the directory that
// holds it, in place.
//
// @spec ssh-connection
// @ac AC-10
func TestConnectRefusesASocketReplacedDuringItsOwnershipCheck(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-10")
	log, _ := socketStandIn(t, standIn{swapOnCheck: true, quiet: true})
	fixedSuffix(t, "swapchk0")
	dir := shortSocketDir(t)
	path := filepath.Join(dir, "kensa-swapchk0", "m")
	cfg := Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: dir, ConnectTimeout: 5 * time.Second}
	tr, err := Connect(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "control socket changed during ownership check") {
		if tr != nil {
			_ = tr.Close()
		}
		t.Fatalf("Connect over a socket replaced during its ownership check: %v, %v", tr, err)
	}
	if !strings.Contains(log(), "-O check "+path) {
		t.Fatalf("the ownership check did not run against %s:\n%s", path, log())
	}
	if strings.Contains(log(), "-O exit") {
		t.Errorf("Connect sent an exit through the replaced socket:\n%s", log())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the replacing entry was removed: %v", err)
	}
	own, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if own <= 0 {
		t.Fatalf("the replacing entry holds no pid: %q", b)
	}
	t.Cleanup(func() { _ = syscall.Kill(own, syscall.SIGKILL) })
	if !gone(own) {
		t.Errorf("the refusal left its own master (pid %d) running", own)
	}
}

// recordedPID reads and validates a pid the stand-in recorded beside itself.
// It does not signal that numeric pid later, after the process may have gone.
func recordedPID(t *testing.T, name string) int {
	t.Helper()
	standIn, err := exec.LookPath("ssh")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(standIn), name))
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if pid <= 0 {
		t.Fatalf("the stand-in recorded no pid in %s", name)
	}
	return pid
}

// pidAt also installs cleanup for tests that leave the stand-in running.
func pidAt(t *testing.T, name string) int {
	t.Helper()
	pid := recordedPID(t, name)
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	return pid
}

// A master that carries this Connect's mark is this Connect's, but it is
// used only when it is also the process that carries ControlMaster=yes and
// the ControlPath as Kensa passed them. Otherwise Connect refuses it as its
// own: it sends the exit through its own socket and ends every process that
// carries its mark, so nothing it started stays up.
//
// @spec ssh-connection
// @ac AC-11
func TestConnectRefusesItsOwnMasterWithoutTheMasterOptions(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-11")
	const want = "its command line does not carry ControlMaster=yes and ControlPath as Kensa passed them"
	t.Run("a master whose command line lost ControlMaster=yes", func(t *testing.T) {
		log, _ := socketStandIn(t, standIn{noMasterOption: true, quiet: true})
		fixedSuffix(t, "nomast00")
		dir := shortSocketDir(t)
		path := filepath.Join(dir, "kensa-nomast00", "m")
		cfg := Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: dir, ConnectTimeout: 5 * time.Second}
		tr, err := Connect(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), want) {
			if tr != nil {
				_ = tr.Close()
			}
			t.Fatalf("Connect used a master that carries only the ControlPath: %v, %v", tr, err)
		}
		exitsOnlyItsOwnPath(t, log(), path)
		if _, err := os.Lstat(filepath.Dir(path)); err == nil {
			t.Error("the refusal left the Connect's directory")
		}
	})
	t.Run("a joined master beside a process with the exact options", func(t *testing.T) {
		log, _ := socketStandIn(t, standIn{twin: true, quiet: true})
		fixedSuffix(t, "twinmas0")
		dir := shortSocketDir(t)
		path := filepath.Join(dir, "kensa-twinmas0", "m")
		cfg := Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: dir, ConnectTimeout: 5 * time.Second}
		tr, err := Connect(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), want) {
			if tr != nil {
				_ = tr.Close()
			}
			t.Fatalf("Connect used a master whose own command line lacks the options, because another process has them: %v, %v", tr, err)
		}
		exitsOnlyItsOwnPath(t, log(), path)
		if twin := pidAt(t, "twin.pid"); !gone(twin) {
			t.Errorf("the refusal left pid %d, which carries this Connect's mark", twin)
		}
	})
}

// When no master answers at the path after ssh started one, Connect refuses,
// and still ends every process that carries its mark: here one whose joined
// command line no option match finds, and which no exit through the socket
// reaches.
//
// @spec ssh-connection
// @ac AC-11
func TestARefusalWithNoMasterEndsWhatItsSSHForked(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-11")
	_, _ = socketStandIn(t, standIn{deaf: true, quiet: true})
	fixedSuffix(t, "deafmas0")
	dir := shortSocketDir(t)
	cfg := Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: dir, ConnectTimeout: 5 * time.Second}
	tr, err := Connect(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "no master answers at control socket") {
		if tr != nil {
			_ = tr.Close()
		}
		t.Fatalf("Connect with no master answering: %v, %v", tr, err)
	}
	if deaf := pidAt(t, "deaf.pid"); !gone(deaf) {
		t.Errorf("the refusal left pid %d, which its own ssh forked and which carries its mark", deaf)
	}
	if _, err := os.Lstat(filepath.Join(dir, "kensa-deafmas0")); err == nil {
		t.Error("the refusal left the Connect's directory")
	}
}

// A refusal acts through the socket, removes it, or ends a process by its
// options only once the master answering there is shown to carry this
// Connect's mark. Without that proof (a connect that failed, no master
// answering, a pid that cannot be read) the socket may be another
// connection's: Connect sends it nothing, leaves it and the processes that
// name it, and ends only the processes that carry its mark.
//
// @spec ssh-connection
// @ac AC-10
func TestARefusalWithoutProofOfItsOwnMasterLeavesTheOthers(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-10")
	foreignAt := func(t *testing.T) int {
		t.Helper()
		other := pidAt(t, "foreign.pid")
		t.Cleanup(func() { _ = syscall.Kill(other, syscall.SIGKILL) })
		return other
	}
	for _, quiet := range []bool{false, true} {
		name := "taken, then the connect fails"
		want := "was taken by another connection"
		if quiet {
			name += ", LogLevel QUIET"
			want = "ssh: connect failed"
		}
		t.Run(name, func(t *testing.T) {
			suffix := "tfail000"
			if quiet {
				suffix = "tfailq00"
			}
			log, _ := socketStandIn(t, standIn{takenDuring: true, takenFails: true, quiet: quiet})
			fixedSuffix(t, suffix)
			dir := shortSocketDir(t)
			path := filepath.Join(dir, "kensa-"+suffix, "m")
			cfg := Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: dir, ConnectTimeout: 5 * time.Second}
			if tr, err := Connect(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("Connect over a path taken before its connect failed: %v, %v", tr, err)
			}
			leftAlone(t, log(), path, foreignAt(t))
		})
	}
	t.Run("the master's pid cannot be read", func(t *testing.T) {
		log, orphan := socketStandIn(t, standIn{takenDuring: true, quiet: true, badPid: true})
		fixedSuffix(t, "badpid00")
		dir := shortSocketDir(t)
		path := filepath.Join(dir, "kensa-badpid00", "m")
		cfg := Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: dir, ConnectTimeout: 5 * time.Second}
		if tr, err := Connect(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "master pid") {
			t.Fatalf("Connect with an unreadable master pid: %v, %v", tr, err)
		}
		leftAlone(t, log(), path, foreignAt(t))
		if pid := orphan(); pid == 0 || !gone(pid) {
			t.Errorf("the process ssh forked (pid %d) still runs", pid)
		}
	})
	t.Run("no master answers, beside a process with the path's options", func(t *testing.T) {
		log, _ := socketStandIn(t, standIn{deaf: true, quiet: true})
		fixedSuffix(t, "deafmas1")
		dir := shortSocketDir(t)
		path := filepath.Join(dir, "kensa-deafmas1", "m")
		other, err := os.StartProcess("/bin/sh", []string{"sh", "-c", sshtest.Holder, "ssh-master", "-o", "ControlMaster=yes", "-o", "ControlPath=" + path}, &os.ProcAttr{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = other.Kill(); _, _ = other.Wait() })
		if tr, err := Connect(context.Background(), standInConfig(dir)); err == nil || !strings.Contains(err.Error(), "no master answers at control socket") {
			t.Fatalf("Connect with no master answering: %v, %v", tr, err)
		}
		if strings.Contains(log(), "-O exit") {
			t.Errorf("Connect sent an exit with no master of its own shown:\n%s", log())
		}
		if !alive(other.Pid) {
			t.Error("Connect ended a process it did not start that carries the path's options")
		}
		if deaf := pidAt(t, "deaf.pid"); !gone(deaf) {
			t.Errorf("the refusal left pid %d, which carries its mark", deaf)
		}
	})
	// Control: the connect fails after ssh started this Connect's own
	// master, which carries the mark, so it is refused as its own.
	t.Run("control: its own master, then the connect fails", func(t *testing.T) {
		log, _ := socketStandIn(t, standIn{ownFails: true, quiet: true})
		fixedSuffix(t, "ownfail0")
		dir := shortSocketDir(t)
		path := filepath.Join(dir, "kensa-ownfail0", "m")
		if tr, err := Connect(context.Background(), standInConfig(dir)); err == nil || !strings.Contains(err.Error(), "ssh: connect failed") {
			t.Fatalf("Connect whose ssh failed: %v, %v", tr, err)
		}
		exitsOnlyItsOwnPath(t, log(), path)
		if _, err := os.Lstat(filepath.Dir(path)); err == nil {
			t.Error("the refusal left the Connect's directory")
		}
	})
}

func standInConfig(dir string) Config {
	return Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: dir, ConnectTimeout: 5 * time.Second}
}

// The mark goes right after -fN, after PermitLocalCommand=no, so the
// LocalCommand that carries it never runs.
//
// @spec ssh-connection
// @ac AC-11
func TestMasterArgsCarryTheMarkInAnOptionThatRunsNothing(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-11")
	args := markArgs(masterArgs(Config{Host: "h", Port: 22}, "/tmp/sock"), "kensa-connect-0011")
	want := []string{"-fN", "-o", "PermitLocalCommand=no", "-o", "LocalCommand=#kensa-connect-0011", "-o", "ControlMaster=yes"}
	if strings.Join(args[:len(want)], " ") != strings.Join(want, " ") {
		t.Fatalf("args begin %q, want %q", args[:len(want)], want)
	}
}

// leftAlone fails unless the refused Connect sent no exit through path, left
// the socket at path, and left other, the process answering there, running.
func leftAlone(t *testing.T, log, path string, other int) {
	t.Helper()
	if strings.Contains(log, "-O exit") {
		t.Errorf("Connect sent the other connection's master an exit:\n%s", log)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Errorf("the other connection's socket was removed: %v", err)
	}
	if !alive(other) {
		t.Error("Connect ended the other connection's master")
	}
}

// exitsOnlyItsOwnPath fails unless the stand-in's log shows an exit sent,
// and every exit names path, the refused Connect's own socket.
func exitsOnlyItsOwnPath(t *testing.T, log, path string) {
	t.Helper()
	sent := false
	for _, line := range strings.Split(log, "\n") {
		if strings.HasPrefix(line, "-O exit ") {
			sent = true
			if line != "-O exit "+path {
				t.Errorf("an exit was sent to another path: %q", line)
			}
		}
	}
	if !sent {
		t.Errorf("the refusal sent no exit to its own socket %s:\n%s", path, log)
	}
}

// The socket path is checked against Kensa's limit before ssh runs: a
// path of exactly ControlPathLimit characters connects, and one character
// more is refused with a message that names the limit, leaving nothing
// behind.
//
// @spec ssh-connection
// @ac AC-09
func TestControlPathLengthBoundary(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-09")
	// The path is SocketDir + "/kensa-" + 8 + "/m-agent".
	const rest = len("/kensa-00000000/m-agent")
	for _, over := range []int{0, 1} {
		t.Run("limit+"+strconv.Itoa(over), func(t *testing.T) {
			log, _ := socketStandIn(t, standIn{})
			base := shortSocketDir(t)
			pad := ControlPathLimit + over - rest - len(base) - 1
			if pad < 1 {
				t.Fatalf("temporary directory %s is too long for the boundary", base)
			}
			dir := filepath.Join(base, strings.Repeat("p", pad))
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			fixedSuffix(t, "00000000")
			cfg := Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: dir, SocketTag: "agent", ConnectTimeout: 5 * time.Second}
			tr, err := Connect(context.Background(), cfg)
			if over == 0 {
				if err != nil {
					t.Fatalf("a %d-character path was refused: %v", ControlPathLimit, err)
				}
				if len(tr.socketPath) != ControlPathLimit {
					t.Fatalf("path %s is %d characters", tr.socketPath, len(tr.socketPath))
				}
				_ = tr.Close()
				return
			}
			if err == nil || !strings.Contains(err.Error(), "over Kensa's limit of 90") {
				t.Fatalf("a %d-character path: %v, %v", ControlPathLimit+1, tr, err)
			}
			if got := log(); got != "" {
				t.Errorf("ssh ran for a path over the limit:\n%s", got)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 0 {
				t.Errorf("a refused Connect left %v", entries)
			}
		})
	}
}

// The master sends keepalives, so a middlebox's idle timer does not drop it
// and a dropped connection fails closed within minutes. Its log level is
// pinned, so an ssh_config LogLevel QUIET cannot hide "disabling
// multiplexing".
//
// @spec ssh-connection
// @ac AC-06
func TestMasterSendsKeepalives(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-06")
	args := masterArgs(Config{Host: "h", Port: 22}, "/tmp/sock")
	if !hasOption(args, "ServerAliveInterval=60") || !hasOption(args, "ServerAliveCountMax=3") {
		t.Fatalf("master args: %s", strings.Join(args, " "))
	}
	if !hasOption(args, "LogLevel=ERROR") {
		t.Fatalf("master log level not pinned: %s", strings.Join(args, " "))
	}
}
