package ssh

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/targetenv"
	"github.com/Hanalyx/kensa/internal/transport/sshmux"
)

func indexOfPair(args []string, a, b string) int {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == a && args[i+1] == b {
			return i
		}
	}
	return -1
}

// countingListener accepts TCP connections on 127.0.0.1, closes each at
// once and counts them: any connection is one ssh opened on its own.
func countingListener(t *testing.T) (port int, accepted *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted = &atomic.Int32{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, accepted
}

// A command over a ControlMaster whose socket is gone, stale or not a
// master fails as a transport loss, with remote completion unknown, and
// never opens a connection of its own: the address may now reach another
// machine than the one the master reached. That holds under the operator's
// own ssh_config for Run and Close, which run through a wrapper on PATH that
// passes -F with each config below (with -F, ssh reads neither ~/.ssh/config
// nor /etc/ssh/ssh_config); a ProxyJump or ProxyCommand in it points at a
// second counting listener. A control run under each config, a client
// without the forbidding options, must connect, so a config that was not in
// effect cannot pass. Put and Get run scp, which starts its compiled-in ssh
// and so bypasses the wrapper: here they are checked under the default
// config only, and TestEveryMasterClientForbidsADirectConnection pins their
// argument lists.
//
// @spec ssh-connection
// @ac AC-01
func TestNoDirectConnectionWhenTheControlSocketIsGone(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-01")
	realSSH, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh not installed")
	}
	if _, err := exec.LookPath("scp"); err != nil {
		t.Skip("scp not installed")
	}
	short, err := os.MkdirTemp("", "kn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	jumpPort, jumped := countingListener(t)
	configs := map[string]string{
		"no config":                   "",
		"ControlMaster yes":           "Host *\n  ControlMaster yes\n",
		"ControlMaster auto, persist": "Host *\n  ControlMaster auto\n  ControlPersist 600\n",
		"ProxyJump":                   "Host 127.0.0.1\n  ProxyJump kensa@localhost:" + strconv.Itoa(jumpPort) + "\n",
		"ProxyCommand":                "Host *\n  ProxyCommand nc 127.0.0.1 " + strconv.Itoa(jumpPort) + "\n",
		"Match autoask and ProxyJump": "Match host 127.0.0.1\n  ControlMaster autoask\n  ProxyJump kensa@localhost:" + strconv.Itoa(jumpPort) + "\n",
	}
	sockets := map[string]func(t *testing.T, sock string){
		"removed": func(*testing.T, string) {},
		"stale": func(t *testing.T, sock string) {
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			ln.(*net.UnixListener).SetUnlinkOnClose(false)
			_ = ln.Close()
		},
		"not a master": func(t *testing.T, sock string) {
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					_ = c.Close()
				}
			}()
		},
	}
	n := 0
	for cname, config := range configs {
		for sname, prep := range sockets {
			n++
			t.Run(cname+"/"+sname, func(t *testing.T) {
				if cname == "ProxyCommand" {
					if _, err := exec.LookPath("nc"); err != nil {
						t.Skip("the ProxyCommand positive control requires nc")
					}
				}
				bin := t.TempDir()
				cfg := filepath.Join(bin, "config")
				if err := os.WriteFile(cfg, []byte(config), 0o600); err != nil {
					t.Fatal(err)
				}
				wrapper := "#!/bin/sh\nexec " + realSSH + " -F " + cfg + " \"$@\"\n"
				if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(wrapper), 0o700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
				targetenv.UseTestPath(t, os.Getenv("PATH"))
				port, accepted := countingListener(t)
				sock := filepath.Join(short, strconv.Itoa(n))
				prep(t, sock)
				tr := &Transport{cfg: Config{Host: "127.0.0.1", Port: port, User: "kensa"}, socketPath: sock}
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()

				call, finish := tr.BeginTransactionCall(ctx)
				res, err := tr.Run(call, "echo reached")
				if res != nil || !errors.Is(err, ErrConnectionLost) {
					t.Fatalf("Run did not fail as a transport loss: result=%+v err=%v", res, err)
				}
				if ack, problem := finish(); ack || problem == nil {
					t.Fatalf("Run's completion acknowledged: ack=%v problem=%v", ack, problem)
				}
				local := filepath.Join(t.TempDir(), "f")
				if err := os.WriteFile(local, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				call, finish = tr.BeginTransactionCall(ctx)
				if err := tr.Put(call, local, "/tmp/kensa-put", 0o600); err == nil {
					t.Fatal("Put succeeded without the master")
				}
				if ack, _ := finish(); ack {
					t.Fatal("Put's completion acknowledged")
				}
				if err := tr.Get(ctx, "/etc/hostname", filepath.Join(t.TempDir(), "g")); err == nil {
					t.Fatal("Get succeeded without the master")
				}
				out, _ := exec.CommandContext(ctx, "ssh", append(tr.reuseArgs(), "true")...).CombinedOutput()
				if err := tr.Close(); err != nil {
					t.Fatal(err)
				}
				if n := accepted.Load(); n != 0 {
					t.Fatalf("ssh opened %d direct connection(s) to the address (last output %q)", n, out)
				}
				if n := jumped.Load(); n != 0 {
					t.Fatalf("ssh opened %d connection(s) through the configured jump (last output %q)", n, out)
				}
				// Control: the same config is live. A client of the master without
				// the forbidding options connects on its own.
				control := []string{"-o", "BatchMode=yes", "-o", "ControlMaster=no", "-o", "ControlPath=" + sock, "-p", strconv.Itoa(port), "kensa@127.0.0.1", "true"}
				_ = exec.CommandContext(ctx, "ssh", control...).Run()
				if accepted.Load()+jumped.Load() == 0 {
					t.Fatal("control: a client without the options opened no connection, so this config was not in effect")
				}
				accepted.Store(0)
				jumped.Store(0)
			})
		}
	}
}

// Every argument list for a client of the master carries the options that
// forbid a direct connection; only the master itself connects.
//
// @spec ssh-connection
// @ac AC-01
func TestEveryMasterClientForbidsADirectConnection(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-01")
	tr := &Transport{cfg: Config{Host: "h", Port: 2222, User: "u"}, socketPath: "/run/k.sock"}
	for name, args := range map[string][]string{
		"run":     tr.reuseArgs(),
		"scp put": tr.scpArgs("/l", "u@h:/r"),
		"scp get": tr.scpArgs("u@h:/r", "/l"),
	} {
		for _, want := range []string{"ControlMaster=no", "ControlPath=/run/k.sock", "ProxyCommand=" + sshmux.NoDirectConnection} {
			if !hasOption(args, want) {
				t.Errorf("%s lacks -o %s: %q", name, want, args)
			}
		}
	}
	if a := tr.scpArgs("/l", "u@h:/r"); indexOfPair(a, "-P", strconv.Itoa(2222)) < 0 {
		t.Errorf("scp port: %q", a)
	}
	if hasOption(masterArgs(Config{Host: "h", Port: 22}, "/run/k.sock"), "ProxyCommand="+sshmux.NoDirectConnection) {
		t.Error("the master itself must connect")
	}
}
