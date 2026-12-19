package ssh

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/targetenv"
)

// Close ends this Connect's master even when the control socket is gone and
// `ssh -O exit` cannot reach it: the master carries the Connect's mark.
//
// @spec ssh-connection
// @ac AC-07
func TestCloseEndsItsMasterWhenTheSocketIsGone(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-07")
	socketStandIn(t, standIn{})
	cfg := Config{Host: "h.invalid", User: "u", SocketDir: shortSocketDir(t), ConnectTimeout: 5 * time.Second}
	tr, err := Connect(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(tr.socketPath)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || !alive(pid) {
		t.Fatalf("master pid %q: %v", raw, err)
	}
	if err := os.Remove(tr.socketPath); err != nil {
		t.Fatal(err)
	}
	_ = tr.Close()
	if !gone(pid) {
		t.Errorf("Close left this Connect's master (pid %d) running after its socket was removed", pid)
	}
	if _, err := os.Lstat(tr.socketDir); err == nil {
		t.Errorf("Close left the socket directory %s", tr.socketDir)
	}
}

// A transport built without Connect has no mark, and its Close ends no
// process: an empty mark would match every process of this user.
//
// @spec ssh-connection
// @ac AC-07
func TestCloseWithoutAMarkEndsNothing(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-07")
	p, err := os.StartProcess("/bin/sleep", []string{"sleep", "30"}, &os.ProcAttr{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Kill(); _, _ = p.Wait() })
	bin := t.TempDir()
	log := filepath.Join(bin, "exit.log")
	if err := os.WriteFile(bin+"/ssh", []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '"+log+"'\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	socket := filepath.Join(bin, "m")
	if err := os.WriteFile(socket, []byte("foreign socket stand-in"), 0o600); err != nil {
		t.Fatal(err)
	}
	tr := &Transport{cfg: Config{Host: "h.invalid"}, socketPath: socket, socketDir: bin}
	_ = tr.Close()
	if !alive(p.Pid) {
		t.Fatal("Close of a transport with no mark ended another process")
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Errorf("Close of an unmarked transport sent an exit: %v", err)
	}
	if _, err := os.Stat(socket); err != nil {
		t.Errorf("Close of an unmarked transport removed the foreign socket: %v", err)
	}
}
