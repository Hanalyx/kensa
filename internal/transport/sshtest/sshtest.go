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
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// Holder is the script of the process that stands in for a master: given
// the master's arguments after its name, it waits, and on SIGTERM it ends
// its sleep too, so no process outlives the master it stands for.
const Holder = `trap "kill \$c 2>/dev/null; wait \$c; exit 0" TERM; sleep 60 & c=$!; wait $c`

// MasterShell defines kensa_master, a shell function a stand-in script
// calls first with its arguments. For a master (-fN) it forks a process
// with the master's arguments, records its pid at the ControlPath and exits
// 0; it answers -O check and -O exit as ssh does; for any other call it
// returns, with $sock set to the ControlPath.
const MasterShell = `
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
    sh -c '` + Holder + `' ssh-master "$@" </dev/null >/dev/null 2>&1 & echo $! > "$sock"; exit 0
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

// StartMaster forks a process whose command line is the master's args and
// records its pid at the ControlPath, as ssh -fN leaves a master behind. It
// returns the exit code for the stand-in.
func StartMaster(args []string) int {
	sock := ControlPath(args)
	cmd := exec.Command("sh", append([]string{"-c", Holder, "ssh-master"}, args...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 255
	}
	if err := os.WriteFile(sock, []byte(strconv.Itoa(cmd.Process.Pid)), 0o600); err != nil {
		return 255
	}
	_ = cmd.Process.Release()
	return 0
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
