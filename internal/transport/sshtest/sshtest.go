// Package sshtest models an OpenSSH ControlMaster for the stand-in ssh
// programs tests put on PATH. Connect asks the master at its socket for its
// pid (ssh -O check) and accepts it only when that process was started with
// the master's arguments, so a stand-in must start such a process, as
// ssh -fN forks the master, and answer -O check and -O exit for it.
//
// The model keeps the master's pid in a file at the ControlPath. Only tests
// import this package.
package sshtest

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Holder is the script of the process that stands in for a master: given
// the master's arguments after its name, it waits, and on SIGTERM it ends
// its sleep too, so no process outlives the master it stands for.
const Holder = `trap "kill \$c 2>/dev/null; wait \$c; exit 0" TERM; sleep 60 & c=$!; wait $c`

// SockEnv names the environment variable that gives PublishingHolder the
// path where it records its pid.
const SockEnv = "KENSA_TEST_MASTER_SOCK"

// PublishingHolder is Holder whose first action records its own pid at the
// path in SockEnv: written to a temporary name, then renamed, so a reader
// sees the whole pid or none. A process can run this only after its exec
// has finished, so the pid is never published while the process's command
// line can still read empty. A parent's $! or a started child's pid can be
// read during that window, and Connect's single scan for the master then
// finds no process with the master's arguments and refuses it.
const PublishingHolder = `echo $$ > "$` + SockEnv + `.$$" && mv -f -- "$` + SockEnv + `.$$" "$` + SockEnv + `" || exit 1; ` + Holder

// HolderShell defines kensa_start_holder, a shell function a stand-in
// calls as kensa_start_holder PIDFILE ARGS... It starts a PublishingHolder
// named ssh-master with ARGS in the background, which records its own pid at
// PIDFILE, and returns once that file is not empty, so the holder's exec has
// finished and its command line is in place. It exits 255 if no pid is
// recorded within about 30 s. The caller's redirections apply to the holder.
const HolderShell = `
kensa_start_holder() {
  kensa_pidfile=$1; shift
  ` + SockEnv + `=$kensa_pidfile sh -c '` + PublishingHolder + `' ssh-master "$@" &
  kensa_n=0; until [ -s "$kensa_pidfile" ]; do [ "$kensa_n" -lt 3000 ] || exit 255; kensa_n=$((kensa_n+1)); sleep 0.01; done
}
`

// MasterShell defines kensa_master, a shell function a stand-in script
// calls first with its arguments, and HolderShell. For a master (-fN) it
// starts a holder with the master's arguments through kensa_start_holder,
// which records the holder's pid at the ControlPath, and exits 0; it
// answers -O check and -O exit as ssh does; for any other call it returns,
// with $sock set to the ControlPath. It also defines kensa_unwrap, which
// replaces $last, a command the transport sent, with the script inside it:
// the transport starts every script as
// exec /usr/bin/env -i PATH=... /bin/sh -c 'umask 022; <script>', and a
// stand-in matches on the script.
const MasterShell = HolderShell + `
kensa_unwrap() {
  case $last in "exec /usr/bin/env -i "*) eval "set -- ${last#exec }"; for last do :; done; last=${last#"umask 022; "};; esac
}
kensa_master() {
  sock=; for a do case "$a" in ControlPath=*) sock=${a#ControlPath=};; esac; done
  case "$1 $2" in
    "-O check") pid=$(cat "$sock" 2>/dev/null); [ -n "$pid" ] || exit 255; echo "Master running (pid=$pid)" >&2; exit 0;;
    "-O exit")
      pid=$(cat "$sock" 2>/dev/null)
      [ -n "$pid" ] && kill "$pid" 2>/dev/null
      resolved=$(readlink "$sock") && [ "$sock" -ef "$resolved" ] && rm -f -- "$resolved"
      exit 0;;
  esac
  if [ "$1" = -fN ]; then
    kensa_start_holder "$sock" "$@" </dev/null >/dev/null 2>&1; exit 0
  fi
}
`

// ControlPath returns the ControlPath among args, or "".
func ControlPath(args []string) string {
	for _, a := range args {
		if strings.HasPrefix(a, "ControlPath=") {
			return strings.TrimPrefix(a, "ControlPath=")
		}
	}
	return ""
}

// StartMaster starts a PublishingHolder whose command line is the master's
// args, as ssh -fN leaves a master behind, and returns once that process
// has recorded its own pid at the ControlPath. Start can return while the
// child's exec is still finishing, so the pid is not written from here. It
// returns the exit code for the stand-in: 255 if the holder ends or records
// no pid within about 30 s.
//
// It never reaps the holder: an ended holder is seen through exited, and
// the zombie is left to the stand-in's own exit, as with a released holder.
func StartMaster(args []string) int {
	sock := ControlPath(args)
	cmd := exec.Command("sh", append([]string{"-c", PublishingHolder, "ssh-master"}, args...)...)
	cmd.Env = append(os.Environ(), SockEnv+"="+sock)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 255
	}
	pid := cmd.Process.Pid
	want := strconv.Itoa(pid)
	for range 3000 {
		if b, err := os.ReadFile(sock); err == nil && strings.TrimSpace(string(b)) == want {
			_ = cmd.Process.Release()
			return 0
		}
		if exited(pid) {
			return 255
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = cmd.Process.Release()
	return 255
}

// exited reports whether the child with this pid has ended, without
// reaping it. A child that its parent has not waited for keeps its pid, so
// the pid names no other process, and /proc shows it in state Z. A missing
// entry also means it has ended. Any other read error reports false, and
// the caller's bound ends the wait.
func exited(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	// The state follows the command name, which may itself hold ") ".
	i := bytes.LastIndexByte(b, ')')
	if i < 0 || i+2 >= len(b) {
		return false
	}
	return b[i+2] == 'Z' || b[i+2] == 'X'
}

// Control answers ssh -O check and -O exit for the master at the
// ControlPath. handled is false for any other call.
func Control(args []string) (code int, handled bool) {
	if len(args) < 2 || args[0] != "-O" {
		return 0, false
	}
	b, _ := os.ReadFile(ControlPath(args))
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	switch args[1] {
	case "check":
		if pid <= 0 {
			return 255, true
		}
		fmt.Fprintf(os.Stderr, "Master running (pid=%d)\r\n", pid)
		return 0, true
	case "exit":
		if pid > 0 {
			_ = syscall.Kill(pid, syscall.SIGTERM)
		}
		return 0, true
	}
	return 0, false
}
