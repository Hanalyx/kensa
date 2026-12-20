package mountoptionset_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/mountoptionset"
	"github.com/Hanalyx/kensa/internal/targetenv"
)

// rooted runs every command under a real sh with every occurrence of a fixed system path rewritten
// into a test directory, for handlers whose target path is not a parameter.
type rooted struct {
	api.Transport
	from, to string
}

func (r rooted) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	return r.Transport.Run(ctx, strings.ReplaceAll(cmd, r.from, r.to))
}

// linkPair makes a regular file holding content and a symbolic link to it
// named name in dir, as authselect lays out /etc/pam.d/system-auth.
func linkPair(t *testing.T, dir, name, content string) (link, real string) {
	t.Helper()
	real = filepath.Join(dir, name+".real")
	link = filepath.Join(dir, name)
	if err := os.WriteFile(real, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	return link, real
}

// intact fails unless link is still a symbolic link and real still holds
// content: sed -i would have replaced the link with an edited regular file.
func intact(t *testing.T, link, real, content string) {
	t.Helper()
	fi, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("%s is no longer a symbolic link (mode %v)", link, fi.Mode())
	}
	got, err := os.ReadFile(real)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != content {
		t.Errorf("%s changed: %q, want %q", real, got, content)
	}
}

func refusedStep(t *testing.T, what string, res *api.StepResult, err error) {
	t.Helper()
	if err == nil && res != nil && res.Success {
		t.Errorf("%s must refuse; detail: %s", what, res.Detail)
	}
}

func refusedRollback(t *testing.T, res *api.RollbackResult, err error) {
	t.Helper()
	if err == nil && res != nil && res.Success {
		t.Errorf("Rollback must refuse; detail: %s", res.Detail)
	}
}

// Over direct SSH, mount_option_set rewrites /etc/fstab with awk > tmp && mv,
// which would replace a linked fstab with a regular file. Capture, Apply and
// Rollback refuse before any rewrite or remount.
// @spec handler-mount-option-set
// @ac AC-06
func TestDirect_SymlinkedFstabIsRefusedAndLeftLinked(t *testing.T) {
	t.Run("handler-mount-option-set/AC-06", func(t *testing.T) {})
	const content = "/dev/sda1 /tmp xfs defaults 0 0\n"
	dir := t.TempDir()
	link, real := linkPair(t, dir, "fstab", content)
	tr := rooted{Transport: local.New(), from: "/etc/fstab", to: link}
	h := mountoptionset.New()
	params := api.Params{"mount_point": "/tmp", "options": "nodev"}

	if _, err := h.Capture(context.Background(), tr, params); err == nil {
		t.Error("Capture of a symbolic link must refuse")
	}
	res, err := h.Apply(context.Background(), tr, params, nil)
	refusedStep(t, "Apply", res, err)
	rb, err := h.Rollback(context.Background(), tr, &api.PreState{Mechanism: "mount_option_set", Capturable: true,
		Data: map[string]interface{}{"mount_point": "/tmp", "prior_line": "/dev/sda1 /tmp xfs defaults 0 0", "option": "nodev"}})
	refusedRollback(t, rb, err)
	intact(t, link, real, content)
}

// hardLinked makes a regular file holding content with a second name, as a
// host that links one config into two places would have.
func hardLinked(t *testing.T, dir, name, content string) (file, alias string) {
	t.Helper()
	file = filepath.Join(dir, name)
	alias = filepath.Join(dir, name+".alias")
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file, alias); err != nil {
		t.Fatal(err)
	}
	return file, alias
}

// stillLinked fails unless file and alias are still one inode holding content:
// sed -i or mv would have given file a new inode and left alias behind.
func stillLinked(t *testing.T, file, alias, content string) {
	t.Helper()
	a, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.Stat(alias)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(a, b) {
		t.Errorf("%s was replaced: it no longer shares an inode with %s", file, alias)
	}
	for _, p := range []string{file, alias} {
		if got, _ := os.ReadFile(p); string(got) != content {
			t.Errorf("%s changed: %q", p, got)
		}
	}
}

// awk > tmp && mv gives /etc/fstab a new inode, splitting a hard link.
// Capture and Apply refuse a hard-linked fstab before any rewrite or remount.
// @spec handler-mount-option-set
// @ac AC-07
func TestDirect_HardLinkedFstabIsRefused(t *testing.T) {
	t.Run("handler-mount-option-set/AC-07", func(t *testing.T) {})
	const content = "/dev/sda1 /tmp xfs defaults 0 0\n"
	file, alias := hardLinked(t, t.TempDir(), "fstab", content)
	tr := rooted{Transport: local.New(), from: "/etc/fstab", to: file}
	h := mountoptionset.New()
	params := api.Params{"mount_point": "/tmp", "options": "nodev"}
	if _, err := h.Capture(context.Background(), tr, params); err == nil {
		t.Error("Capture of a hard-linked fstab must refuse")
	}
	res, err := h.Apply(context.Background(), tr, params, nil)
	refusedStep(t, "Apply", res, err)
	stillLinked(t, file, alias, content)
}

// awk > tmp && mv gives /etc/fstab the session umask's mode and the caller as
// owner; neither was restored. The rewrite now copies both from the file it
// replaces, on Apply and on Rollback.
// @spec handler-mount-option-set
// @ac AC-08
func TestDirect_RewriteKeepsFstabMode(t *testing.T) {
	t.Run("handler-mount-option-set/AC-08", func(t *testing.T) {})
	bin := t.TempDir()
	for name, body := range map[string]string{"mount": "exit 0", "findmnt": "echo rw,relatime"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "fstab")
	if err := os.WriteFile(file, []byte("/dev/sda1 /tmp xfs defaults 0 0\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o640); err != nil {
		t.Fatal(err)
	}
	tr := rooted{Transport: local.New(), from: "/etc/fstab", to: file}
	h := mountoptionset.New()
	params := api.Params{"mount_point": "/tmp", "options": "nodev"}
	pre, err := h.Capture(ctx, tr, params)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := h.Apply(ctx, tr, params, pre); err != nil || !res.Success {
		t.Fatalf("Apply: %v %+v", err, res)
	}
	if fi, _ := os.Stat(file); fi.Mode().Perm() != 0o640 {
		t.Errorf("after Apply fstab is %v, want 0640", fi.Mode().Perm())
	}
	if rb, err := h.Rollback(ctx, tr, pre); err != nil || !rb.Success {
		t.Fatalf("Rollback: %v %+v", err, rb)
	}
	fi, _ := os.Stat(file)
	got, _ := os.ReadFile(file)
	if fi.Mode().Perm() != 0o640 || string(got) != "/dev/sda1 /tmp xfs defaults 0 0\n" {
		t.Errorf("after Rollback: mode %v content %q", fi.Mode().Perm(), got)
	}
}

// A guard refusal at Capture is reported as the refusal, not as a missing
// fstab entry.
// @spec handler-mount-option-set
// @ac AC-07
func TestDirect_CaptureRefusalNamesTheReason(t *testing.T) {
	t.Run("handler-mount-option-set/AC-07", func(t *testing.T) {})
	const content = "/dev/sda1 /tmp xfs defaults 0 0\n"
	file, _ := hardLinked(t, t.TempDir(), "fstab", content)
	tr := rooted{Transport: local.New(), from: "/etc/fstab", to: file}
	_, err := mountoptionset.New().Capture(context.Background(), tr, api.Params{"mount_point": "/tmp", "options": "nodev"})
	if err == nil || !strings.Contains(err.Error(), "hard links") || strings.Contains(err.Error(), "no matching fstab entry") {
		t.Errorf("Capture must report the refusal itself; got %v", err)
	}
}
