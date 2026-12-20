package kensa

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/check"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/detect"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"github.com/Hanalyx/kensa/internal/transport/sshtest"
)

// The test executable stands in for ssh when this variable names a
// directory. It models a ControlMaster by a file at its ControlPath holding
// the pid of a process started with the master's arguments (sshtest): a
// master is up while the file exists, Close removes it, and a command over a
// missing master exits 255. Like OpenSSH, a second master on a taken path
// starts nothing and exits 0 after "disabling multiplexing".
const socketSSHDir = "KENSA_TEST_SOCKET_SSH_DIR"

func init() {
	if dir := os.Getenv(socketSSHDir); dir != "" {
		os.Exit(runSocketSSH(dir, os.Args[1:]))
	}
}

func appendLine(path, line string) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		_, _ = fmt.Fprintln(f, line)
		_ = f.Close()
	}
}

func countLines(path, prefix string) int {
	b, _ := os.ReadFile(path)
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

func waitForSocketSSH(cond func() bool) {
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && !cond(); {
		time.Sleep(10 * time.Millisecond)
	}
}

func runSocketSSH(dir string, args []string) int {
	log := filepath.Join(dir, "log")
	sock := ""
	for _, a := range args {
		if strings.HasPrefix(a, "ControlPath=") {
			sock = strings.TrimPrefix(a, "ControlPath=")
		}
	}
	exists := func() bool { _, err := os.Lstat(sock); return err == nil }
	switch {
	case len(args) > 0 && args[0] == "-fN":
		code := 0
		if exists() {
			appendLine(log, "master-collided "+sock)
			fmt.Fprintf(os.Stderr, "ControlSocket %s already exists, disabling multiplexing\n", sock)
		} else {
			if code = sshtest.StartMaster(args); code != 0 {
				return code
			}
			appendLine(log, "master "+sock)
		}
		// Hold each Connect until both runs have connected.
		waitForSocketSSH(func() bool { return countLines(log, "master") >= 2 })
		return code
	case len(args) > 1 && args[0] == "-O" && args[1] == "exit":
		appendLine(log, "exit "+sock)
		code, _ := sshtest.Control(args)
		return code
	case len(args) > 1 && args[0] == "-O":
		code, _ := sshtest.Control(args)
		return code
	}
	cmd, wrapped := targetenv.Unwrap(args[len(args)-1])
	if !wrapped {
		fmt.Fprintf(os.Stderr, "command not in the clean form: %q\n", args[len(args)-1])
		return 255
	}
	if strings.Contains(cmd, "second.key") {
		// The second run's check waits until the first run has closed.
		waitForSocketSSH(func() bool { return countLines(log, "exit") >= 1 })
	}
	if !exists() {
		fmt.Fprintf(os.Stderr, "Control socket connect(%s): No such file or directory\n", sock)
		return 255
	}
	appendLine(log, "cmd "+sock+" "+cmd)
	switch {
	case cmd == detect.OSReleaseCommand:
		fmt.Print("ID=rocky\nVERSION_ID=\"9.8\"\n")
	case strings.HasPrefix(cmd, check.SysctlReadPrefix):
		fmt.Print("0\n")
	}
	return 0
}

// Two runs against one host in one process each get their own master: the
// first run's Close must not end the master the second run is still using.
//
// @spec ssh-connection
// @ac AC-07
func TestConcurrentRunsToOneHostKeepTheirOwnMasters(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-07")
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, filepath.Join(bin, "ssh")); err != nil {
		t.Fatal(err)
	}
	sockets, err := os.MkdirTemp("", "kn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockets) })
	t.Setenv(socketSSHDir, dir)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	t.Setenv("TMPDIR", sockets)
	t.Setenv("KENSA_SIGNING_KEY", "")
	t.Setenv("KENSA_NO_AGENT", "1")

	svc, err := Default(context.Background(), filepath.Join(dir, "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Close() }()
	rule := func(id, key string) []*api.Rule {
		return []*api.Rule{{ID: id, Severity: "medium", Implementations: []api.Implementation{{Default: true,
			Check: api.Check{Method: "sysctl_value", Params: api.Params{"key": key, "expected": "0"}}}}}}
	}
	host := api.HostConfig{Hostname: "fixture.invalid", User: "fixture"}
	var wg sync.WaitGroup
	results := make([]*api.ScanResult, 2)
	errs := make([]error, 2)
	for i, key := range []string{"first.key", "second.key"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = svc.Scan(context.Background(), host, rule(key, key))
		}()
	}
	wg.Wait()
	b, _ := os.ReadFile(filepath.Join(dir, "log"))
	for i := range results {
		if errs[i] != nil {
			t.Fatalf("run %d: %v\nssh log:\n%s", i, errs[i], b)
		}
		if len(results[i].Outcomes) != 1 || results[i].Outcomes[0].Status != api.CompliancePass {
			t.Errorf("run %d outcomes: %+v\nssh log:\n%s", i, results[i].Outcomes, b)
		}
	}
	if countLines(filepath.Join(dir, "log"), "master-collided") != 0 {
		t.Errorf("a run's master collided with the other's:\n%s", b)
	}
}
