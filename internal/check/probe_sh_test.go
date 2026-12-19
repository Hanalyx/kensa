package check

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// shTransport runs each command with sh on this machine, after replacing
// host paths with paths in a temporary tree, with bin first on PATH.
// Commands in canned are answered without running.
type shTransport struct {
	t      *testing.T
	subst  [][2]string
	bin    string
	canned map[string]api.CommandResult
}

func (s *shTransport) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if r, ok := s.canned[cmd]; ok {
		return &r, nil
	}
	for _, p := range s.subst {
		cmd = strings.ReplaceAll(cmd, p[0], p[1])
	}
	c := exec.CommandContext(ctx, "sh", "-c", cmd)
	c.Env = append(os.Environ(), "PATH="+s.bin+":"+os.Getenv("PATH"))
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		return nil, err
	}
	// Like the ssh transport, drop one trailing newline (the agent drops
	// them all), so a reader sees output as production gives it.
	return &api.CommandResult{ExitCode: code, Stdout: strings.TrimSuffix(out.String(), "\n"), Stderr: strings.TrimSuffix(errb.String(), "\n")}, nil
}

func (s *shTransport) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (s *shTransport) Get(context.Context, string, string) error              { return nil }
func (s *shTransport) ControlChannelSensitive() bool                          { return false }
func (s *shTransport) Close() error                                           { return nil }

func needNonRoot(t *testing.T) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("permission denials need a non-root user")
	}
	if _, err := exec.LookPath("find"); err != nil {
		t.Skip("needs find")
	}
}

func mk(t *testing.T, p string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(p, 0o755) })
}

func touch(t *testing.T, p string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(p, 0o644) })
}

func script(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// file_absent's probe proves absence from a listing it could read, and
// follows symbolic links; anything it cannot prove is denied.
//
// @spec check-outcome-contract
// @ac AC-03
func TestAbsentProbe_RealShell(t *testing.T) {
	t.Run("check-outcome-contract/AC-03", func(t *testing.T) {})
	needNonRoot(t)
	root := t.TempDir()
	mk(t, root+"/open", 0o755)
	touch(t, root+"/open/file", 0o644)
	touch(t, root+"/plainfile", 0o644)
	mk(t, root+"/hidden", 0o755)
	touch(t, root+"/hidden/secret", 0o644)
	mustLink(t, "missing-target", root+"/open/dangling")
	mustLink(t, root+"/hidden/secret", root+"/open/to-hidden")
	mustLink(t, root+"/hidden/none", root+"/open/to-hidden-none")
	mustLink(t, "loop-b", root+"/open/loop-a")
	mustLink(t, "loop-a", root+"/open/loop-b")
	mk(t, root+"/searchonly", 0o755)
	mk(t, root+"/hidden", 0o000)
	mk(t, root+"/searchonly", 0o311)
	tr := &shTransport{t: t}
	for _, c := range []struct {
		path, want string
	}{
		{root + "/open/file", "present"},
		{root + "/open/none", "absent"},
		{root + "/open/none/deeper", "absent"},
		{root + "/plainfile/child", "absent"},
		{root + "/open/dangling", "absent"},
		// Not provable: the directory can be searched but not listed.
		{root + "/searchonly/none", "denied"},
		// A link whose target sits in a directory the scan cannot search.
		{root + "/open/to-hidden-none", "denied"},
		{root + "/open/loop-a", "denied"},
		{root + "/hidden/none", "denied"},
	} {
		t.Run(strings.TrimPrefix(c.path, root), func(t *testing.T) {
			res, err := tr.Run(context.Background(), fileAbsentCommand(c.path))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.TrimSpace(res.Stdout); got != c.want || res.ExitCode != 0 {
				t.Fatalf("got %q (exit %d, stderr %q), want %q", got, res.ExitCode, res.Stderr, c.want)
			}
		})
	}
}

func mustLink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// moduleTree is a module index under root for the running kernel, with a
// fake modprobe that prints what kmod prints for out and exits code.
func moduleTree(t *testing.T) (tr *shTransport, rel string, kdir string) {
	t.Helper()
	needNonRoot(t)
	out, err := exec.Command("uname", "-r").Output()
	if err != nil {
		t.Skip("no uname")
	}
	rel = strings.TrimSpace(string(out))
	root := t.TempDir()
	bin := t.TempDir()
	kdir = root + "/lib/modules/" + rel
	mk(t, kdir, 0o755)
	touch(t, kdir+"/modules.dep", 0o644)
	touch(t, kdir+"/modules.dep.bin", 0o644)
	touch(t, kdir+"/modules.alias", 0o644)
	subst := [][2]string{{"/lib/modules/", root + "/lib/modules/"}}
	for _, d := range modprobeConfigDirs {
		subst = append(subst, [2]string{"'" + d + "'", "'" + root + d + "'"})
	}
	return &shTransport{t: t, subst: subst, bin: bin}, rel, kdir
}

// kmod prints "not found" both for a module outside the index and for an
// index it cannot read, so "not found" passes only after the index is
// proved readable or absent.
//
// @spec check-kernel-module-state
// @ac AC-06
func TestKernelModuleState_ModuleIndexMustBeReadable(t *testing.T) {
	t.Run("check-kernel-module-state/AC-06", func(t *testing.T) {})
	t.Log("// @spec check-outcome-contract\n// @ac AC-03")
	chk := api.Check{Method: "kernel_module_state", Params: api.Params{"name": "kfake", "state": "disabled"}}
	notFound := `printf 'modprobe: FATAL: Module kfake not found in directory %s\n' "/lib/modules/$(uname -r)"; exit 1` + "\n"
	insmod := `echo "insmod /lib/modules/$(uname -r)/kernel/kfake.ko"` + "\n"
	for _, c := range []struct {
		name     string
		setup    func(t *testing.T, kdir string)
		modprobe string
		want     string
	}{
		{"index readable, not in it", func(*testing.T, string) {}, notFound, "pass"},
		{"index readable, loadable", func(*testing.T, string) {}, insmod, "fail"},
		{"release directory absent", func(t *testing.T, kdir string) {
			if err := os.RemoveAll(kdir); err != nil {
				t.Fatal(err)
			}
		}, notFound, "pass"},
		{"release directory 0700 to another user (not searchable)", func(t *testing.T, kdir string) { mk(t, kdir, 0o000) }, notFound, "error"},
		{"release directory searchable, not readable", func(t *testing.T, kdir string) { mk(t, kdir, 0o311) }, notFound, "error"},
		{"modules.dep.bin unreadable", func(t *testing.T, kdir string) { touch(t, kdir+"/modules.dep.bin", 0o000) }, notFound, "error"},
		{"modules.alias unreadable", func(t *testing.T, kdir string) { touch(t, kdir+"/modules.alias", 0o000) }, notFound, "error"},
		{"no modules.dep or modules.dep.bin", func(t *testing.T, kdir string) {
			_ = os.Remove(kdir + "/modules.dep")
			_ = os.Remove(kdir + "/modules.dep.bin")
		}, notFound, "error"},
		{"lib/modules not searchable", func(t *testing.T, kdir string) { mk(t, filepath.Dir(kdir), 0o000) }, notFound, "error"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr, _, kdir := moduleTree(t)
			script(t, tr.bin, "modprobe", c.modprobe)
			c.setup(t, kdir)
			res, err := Run(context.Background(), tr, chk)
			if got := verdict(res, err); got != c.want {
				t.Fatalf("%s (detail %q, err %v), want %s", got, res.Detail, err, c.want)
			}
		})
	}
}

// unitTree builds three unit directories (one with a space in its path)
// and a systemd-analyze that lists them.
func unitTree(t *testing.T) (tr *shTransport, dirs []string) {
	t.Helper()
	needNonRoot(t)
	root := t.TempDir()
	bin := t.TempDir()
	dirs = []string{root + "/etc/systemd/system", root + "/run/systemd unit dir", root + "/usr/lib/systemd/system"}
	for _, d := range dirs {
		mk(t, d, 0o755)
	}
	script(t, bin, "systemd-analyze", "printf '%s\\n' '"+strings.Join(dirs, "' '")+"'\n")
	return &shTransport{t: t, bin: bin}, dirs
}

// The absence proof covers enablement links in *.wants, *.requires and
// *.upholds directories and an instance's template, follows linked
// directories, and refuses a link loop.
//
// @spec check-outcome-contract
// @ac AC-10
func TestUnitFiles_WantsTemplatesAndLinks(t *testing.T) {
	t.Run("check-outcome-contract/AC-10", func(t *testing.T) {})
	for _, c := range []struct {
		name  string
		unit  string
		setup func(t *testing.T, root string, dirs []string)
		want  string
	}{
		{"nothing anywhere", "kensa-fx@one", func(*testing.T, string, []string) {}, "absent absent absent"},
		{"instance enabled through a wants link, template elsewhere", "kensa-fx@one", func(t *testing.T, _ string, d []string) {
			mk(t, d[0]+"/getty.target.wants", 0o755)
			mustLink(t, "/nonexistent/kensa-fx@.service", d[0]+"/getty.target.wants/kensa-fx@one.service")
		}, "present absent absent"},
		{"template file only", "kensa-fx@one", func(t *testing.T, _ string, d []string) {
			touch(t, d[2]+"/kensa-fx@.service", 0o644)
		}, "absent absent present"},
		{"plain unit required through requires", "kensa-fx.socket", func(t *testing.T, _ string, d []string) {
			mk(t, d[1]+"/sockets.target.requires", 0o755)
			mustLink(t, "/nonexistent/kensa-fx.socket", d[1]+"/sockets.target.requires/kensa-fx.socket")
		}, "absent present absent"},
		{"upholds", "kensa-fx", func(t *testing.T, _ string, d []string) {
			mk(t, d[0]+"/multi-user.target.upholds", 0o755)
			mustLink(t, "/nonexistent/kensa-fx.service", d[0]+"/multi-user.target.upholds/kensa-fx.service")
		}, "present absent absent"},
		{"same name in a drop-in directory is not the unit", "kensa-fx", func(t *testing.T, _ string, d []string) {
			mk(t, d[0]+"/other.service.d", 0o755)
			touch(t, d[0]+"/other.service.d/kensa-fx.service", 0o644)
		}, "absent absent absent"},
		{"a linked wants directory pointing at a directory the scan cannot read", "kensa-fx", func(t *testing.T, root string, d []string) {
			mk(t, root+"/hiddenwants", 0o755)
			mustLink(t, root+"/hiddenwants", d[0]+"/multi-user.target.wants")
			mk(t, root+"/hiddenwants", 0o000)
		}, "denied absent absent"},
		{"a link loop", "kensa-fx", func(t *testing.T, _ string, d []string) {
			mustLink(t, ".", d[0]+"/loop")
		}, "denied absent absent"},
		{"a unit directory the scan cannot read", "kensa-fx", func(t *testing.T, _ string, d []string) {
			mk(t, d[2], 0o000)
		}, "absent absent denied"},
		{"a name holding pattern characters matches only itself", "kensa\\x2dfx", func(t *testing.T, _ string, d []string) {
			touch(t, d[0]+"/kensaAx2dfx.service", 0o644)
		}, "absent absent absent"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr, dirs := unitTree(t)
			c.setup(t, filepath.Dir(filepath.Dir(filepath.Dir(dirs[0]))), dirs)
			answers, err := readUnitFiles(context.Background(), tr, c.unit)
			if err != nil {
				t.Fatal(err)
			}
			words := map[pathAnswer]string{pathPresent: "present", pathAbsent: "absent", pathDenied: "denied"}
			var got []string
			for _, a := range answers {
				got = append(got, words[a])
			}
			if strings.Join(got, " ") != c.want {
				t.Fatalf("got %v, want %s", got, c.want)
			}
		})
	}
}

// service_state enabled: false with no answer from systemctl does not pass
// for an instance enabled through a wants link.
//
// @spec check-outcome-contract
// @ac AC-10
func TestServiceStateFalse_InstanceEnabledThroughWants(t *testing.T) {
	t.Run("check-outcome-contract/AC-10", func(t *testing.T) {})
	tr, dirs := unitTree(t)
	mk(t, dirs[0]+"/getty.target.wants", 0o755)
	mustLink(t, "/usr/lib/systemd/system/serial-getty@.service", dirs[0]+"/getty.target.wants/serial-getty@ttyS0.service")
	tr.canned = map[string]api.CommandResult{isEnabledCommand("serial-getty@ttyS0"): {ExitCode: 1}}
	chk := api.Check{Method: "service_state", Params: api.Params{"name": "serial-getty@ttyS0", "enabled": false}}
	res, err := Run(context.Background(), tr, chk)
	if got := verdict(res, err); got != "error" {
		t.Fatalf("%s (detail %q, err %v), want error", got, res.Detail, err)
	}
}
