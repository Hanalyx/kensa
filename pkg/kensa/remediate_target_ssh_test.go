package kensa

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/internal/transport/sshmux"
	"github.com/Hanalyx/kensa/internal/transport/sshtest"
)

// Service.RemediateWithProgress always connects through the bundled
// ssh.Factory, so its test runs the real SSH transport against this
// fixture: the test executable stands in for `ssh` when the state variable
// below names a state file. Each `ssh` invocation is a separate process, so
// the fixture host's sysctl values, files and command log live in that file
// between invocations. Only the argument forms the transport builds for a
// host with no user, port 22 and no key are accepted.

const targetSSHState = "KENSA_TEST_REMEDIATE_TARGET_SSH_STATE"

// connectMark matches the option that marks a master's ssh processes as one
// Connect's own: a fresh random value per Connect, so only its form is fixed.
var connectMark = regexp.MustCompile(`^LocalCommand=#kensa-connect-[0-9a-f]{16}$`)

func init() {
	if path := os.Getenv(targetSSHState); path != "" {
		os.Exit(runTargetSSH(path, os.Args[1:]))
	}
}

// targetSSHFile is the fixture host's state between `ssh` invocations.
type targetSSHFile struct {
	Name       string
	Sysctl     map[string]string
	Files      map[string]string
	Commands   []string
	Unexpected []string
}

func runTargetSSH(path string, args []string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 255
	}
	var st targetSSHFile
	if err := json.Unmarshal(data, &st); err != nil {
		return 255
	}
	save := func(code int) int {
		out, err := json.Marshal(st)
		if err != nil || os.WriteFile(path, out, 0o600) != nil {
			return 255
		}
		return code
	}
	reject := func() int {
		st.Unexpected = append(st.Unexpected, fmt.Sprintf("unexpected ssh invocation %q", args))
		return save(255)
	}
	controlPath := func(arg string) bool { return strings.HasPrefix(arg, "ControlPath=") }
	switch {
	case len(args) == 24 && controlPath(args[8]) && connectMark.MatchString(args[4]):
		want := []string{"-fN", "-o", "PermitLocalCommand=no", "-o", args[4], "-o", "ControlMaster=yes", "-o", args[8], "-o", "LogLevel=ERROR", "-o", "ControlPersist=14400",
			"-o", "ServerAliveInterval=60", "-o", "ServerAliveCountMax=3",
			"-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=30", "-p", "22", st.Name}
		if !reflect.DeepEqual(args, want) {
			return reject()
		}
		return sshtest.StartMaster(args)
	case len(args) == 9 && controlPath(args[5]):
		if !reflect.DeepEqual(args, append(append([]string{"-O", args[1]}, sshmux.ClientOptions(strings.TrimPrefix(args[5], "ControlPath="))...), st.Name)) {
			return reject()
		}
		if code, handled := sshtest.Control(args); handled {
			return code
		}
		return reject()
	case len(args) == 10 && controlPath(args[3]) &&
		reflect.DeepEqual(args[:9], append(sshmux.ClientOptions(strings.TrimPrefix(args[3], "ControlPath=")), "-p", "22", st.Name)):
	default:
		return reject()
	}

	h := &targetHost{name: st.Name, sysctl: st.Sysctl, files: st.Files}
	h.fail = func(format string, a ...any) { st.Unexpected = append(st.Unexpected, fmt.Sprintf(format, a...)) }
	h.answers = h.enumerate()
	command, wrapped := targetenv.Unwrap(args[len(args)-1])
	if !wrapped {
		return reject()
	}
	res, err := h.Run(context.Background(), command)
	st.Commands = append(st.Commands, command)
	if err != nil {
		return save(255)
	}
	fmt.Fprint(os.Stdout, res.Stdout)
	fmt.Fprint(os.Stderr, res.Stderr)
	return save(res.ExitCode)
}

// installTargetSSH puts the test executable first on PATH as `ssh`, backed
// by a fresh fixture host named name. The returned function reads the host's
// final state. Any rejected invocation fails the test at cleanup.
func installTargetSSH(t *testing.T, name string) func() targetSSHFile {
	t.Helper()
	dir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, filepath.Join(dir, "ssh")); err != nil {
		t.Fatal(err)
	}
	fresh := newTargetHost(t, name)
	state := filepath.Join(dir, "state.json")
	data, err := json.Marshal(targetSSHFile{Name: name, Sysctl: fresh.sysctl, Files: fresh.files})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(targetSSHState, state)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	read := func() targetSSHFile {
		var st targetSSHFile
		data, err := os.ReadFile(state)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	t.Cleanup(func() {
		for _, u := range read().Unexpected {
			t.Errorf("ssh fixture: %s", u)
		}
	})
	return read
}
