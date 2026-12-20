package mountoptionset

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/kernelio"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/targetenv"
)

// modeRecorder records the mode each AtomicReplace was asked for.
type modeRecorder struct {
	*kernelio.FakeSysctlTransport
	modes []fs.FileMode
}

func (m *modeRecorder) AtomicReplace(ctx context.Context, p string, mode fs.FileMode, c []byte) error {
	m.modes = append(m.modes, mode)
	return m.FakeSysctlTransport.AtomicReplace(ctx, p, mode, c)
}

// In agent mode an existing fstab keeps its mode (here 0640) through Apply and
// Rollback; 0644 applies only to a file the handler creates. fsatomic keeps
// its owner, group and label.
// @spec handler-mount-option-set
// @ac AC-09
func TestApplyKernel_ExistingFstabModeKept(t *testing.T) {
	t.Run("handler-mount-option-set/AC-09", func(t *testing.T) {})
	saved := existingMode
	existingMode = func(p string, fallback fs.FileMode) fs.FileMode {
		if p == fstabPath {
			return 0o640
		}
		return fallback
	}
	t.Cleanup(func() { existingMode = saved })
	f := &modeRecorder{FakeSysctlTransport: kernelio.NewFakeSysctl()}
	f.Files[fstabPath] = "UUID=bbbb /tmp ext4 defaults 0 2\n"
	h := New()
	params := api.Params{"mount_point": "/tmp", "options": []interface{}{"nodev"}}
	pre, err := h.Capture(context.Background(), f, params)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := h.Apply(context.Background(), f, params, pre); err != nil || !res.Success {
		t.Fatalf("Apply: %v %+v", err, res)
	}
	f.RunResults = map[string]*api.CommandResult{"findmnt -rno OPTIONS '/tmp'": {Stdout: "rw,relatime\n"}}
	if rb, err := h.Rollback(context.Background(), f, pre); err != nil || !rb.Success {
		t.Fatalf("Rollback: %v %+v", err, rb)
	}
	if len(f.modes) != 2 || f.modes[0] != 0o640 || f.modes[1] != 0o640 {
		t.Errorf("AtomicReplace modes %v, want [0640 0640]", f.modes)
	}
}

// Over the shell, where the kernel reports SELinux enabled, the temporary
// fstab takes the old one's label before the mv, on Apply and Rollback; a
// failed copy fails the command with fstab unchanged.
// @spec handler-mount-option-set
// @ac AC-09
func TestShell_FstabLabelCopiedOrRefused(t *testing.T) {
	t.Run("handler-mount-option-set/AC-09", func(t *testing.T) {})
	ctx := context.Background()
	enforce := filepath.Join(t.TempDir(), "enforce")
	if err := os.WriteFile(enforce, []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	saved := selinuxEnforce
	selinuxEnforce = enforce
	t.Cleanup(func() { selinuxEnforce = saved })
	bin, log := t.TempDir(), filepath.Join(t.TempDir(), "chcon.log")
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("mount", "exit 0")
	write("findmnt", "echo rw,relatime")
	// The stub runs with a clean environment, so a marker file, not a
	// variable, makes it fail.
	failMark := filepath.Join(bin, "chcon.fail")
	write("chcon", `echo "$@" >> `+log+`; [ ! -e `+failMark+` ]`)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))

	file := filepath.Join(t.TempDir(), "fstab")
	const content = "/dev/sda1 /tmp xfs defaults 0 0\n"
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	tr := shellFstab{Transport: local.New(), to: file}
	params := api.Params{"mount_point": "/tmp", "options": "nodev"}
	h := New()
	pre, err := h.Capture(ctx, tr, params)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := h.Apply(ctx, tr, params, pre); err != nil || !res.Success {
		t.Fatalf("Apply: %v %+v", err, res)
	}
	if rb, err := h.Rollback(ctx, tr, pre); err != nil || !rb.Success {
		t.Fatalf("Rollback: %v %+v", err, rb)
	}
	b, _ := os.ReadFile(log)
	if strings.Count(string(b), "--reference="+file+" "+file+".kensa.tmp") != 2 {
		t.Errorf("chcon --reference must run on Apply and Rollback; log:\n%s", b)
	}

	if err := os.WriteFile(failMark, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := h.Apply(ctx, tr, params, pre)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(file); res.Success || string(got) != content {
		t.Errorf("a failed label copy must fail Apply with fstab unchanged: success=%v fstab=%q", res.Success, got)
	}
}

// shellFstab runs the shell path (no fsatomic methods) against a fstab in a
// temporary directory instead of /etc/fstab.
type shellFstab struct {
	api.Transport
	to string
}

func (s shellFstab) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	return s.Transport.Run(ctx, strings.ReplaceAll(cmd, "/etc/fstab", s.to))
}

// Over the shell, the temporary fstab takes the owner before the mode: chown
// clears setgid on a group-executable file, so a 2755 fstab keeps its setgid
// only when the chmod comes second. (No real fstab carries setgid; the order is what is tested.)
// @spec handler-mount-option-set
// @ac AC-09
func TestShell_FstabOwnerCopiedBeforeMode(t *testing.T) {
	t.Run("handler-mount-option-set/AC-09", func(t *testing.T) {})
	ctx := context.Background()
	saved := selinuxEnforce
	selinuxEnforce = filepath.Join(t.TempDir(), "absent")
	t.Cleanup(func() { selinuxEnforce = saved })
	bin := t.TempDir()
	for name, body := range map[string]string{"mount": "exit 0", "findmnt": "echo rw,relatime"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	file := filepath.Join(t.TempDir(), "fstab")
	if err := os.WriteFile(file, []byte("/dev/sda1 /tmp xfs defaults 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o755|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(file); fi.Mode()&os.ModeSetgid == 0 {
		t.Skip("setgid not settable here")
	}
	tr := shellFstab{Transport: local.New(), to: file}
	params := api.Params{"mount_point": "/tmp", "options": "nodev"}
	h := New()
	pre, err := h.Capture(ctx, tr, params)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := h.Apply(ctx, tr, params, pre); err != nil || !res.Success {
		t.Fatalf("Apply: %v %+v", err, res)
	}
	if fi, _ := os.Stat(file); fi.Mode()&os.ModeSetgid == 0 {
		t.Errorf("after Apply the mode is %v; setgid lost", fi.Mode())
	}
	if rb, err := h.Rollback(ctx, tr, pre); err != nil || !rb.Success {
		t.Fatalf("Rollback: %v %+v", err, rb)
	}
	if fi, _ := os.Stat(file); fi.Mode()&os.ModeSetgid == 0 {
		t.Errorf("after Rollback the mode is %v; setgid lost", fi.Mode())
	}
}
