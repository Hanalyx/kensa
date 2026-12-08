package configset_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/configset"
)

// shellOnly hides the local transport's fsatomic and kernel-IO methods, so the
// handler takes its shell path while every command runs under a real sh.
type shellOnly struct{ api.Transport }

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

// Over direct SSH, sed -i would replace a linked config file with a regular file
// and leave the file it pointed to unedited. Capture, Apply and Rollback refuse.
// @spec handler-config-set
// @ac AC-10
func TestDirect_SymlinkedConfigIsRefusedAndLeftLinked(t *testing.T) {
	t.Run("handler-config-set/AC-10", func(t *testing.T) {})
	const content = "PermitRootLogin yes\n"
	link, real := linkPair(t, t.TempDir(), "sshd_config", content)
	tr := shellOnly{local.New()}
	h := configset.New()
	params := api.Params{"path": link, "key": "PermitRootLogin", "value": "no", "separator": " "}

	if _, err := h.Capture(context.Background(), tr, params); err == nil {
		t.Error("Capture of a symbolic link must refuse")
	}
	res, err := h.Apply(context.Background(), tr, params, nil)
	refusedStep(t, "Apply", res, err)
	rb, err := h.Rollback(context.Background(), tr, &api.PreState{Mechanism: "config_set", Capturable: true,
		Data: map[string]interface{}{"file": link, "key": "PermitRootLogin", "line_existed": true, "prior_line": "PermitRootLogin yes"}})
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

// Over direct SSH, sed -i gives the edited file a new inode, which splits a
// hard link and drops extended attributes other than the SELinux label (a
// user.* attribute here). Capture and Apply refuse such a file.
// @spec handler-config-set
// @ac AC-11
func TestDirect_HardLinkOrXattrIsRefusedBeforeSedReplacesTheInode(t *testing.T) {
	t.Run("handler-config-set/AC-11", func(t *testing.T) {})
	const content = "PermitRootLogin yes\n"
	tr := shellOnly{local.New()}
	h := configset.New()

	file, alias := hardLinked(t, t.TempDir(), "sshd_config", content)
	params := api.Params{"path": file, "key": "PermitRootLogin", "value": "no", "separator": " "}
	if _, err := h.Capture(context.Background(), tr, params); err == nil {
		t.Error("Capture of a hard-linked file must refuse")
	}
	res, err := h.Apply(context.Background(), tr, params, nil)
	refusedStep(t, "Apply", res, err)
	stillLinked(t, file, alias, content)

	x := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(x, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(x, "user.kensa-test", []byte("1"), 0); err != nil {
		t.Skipf("filesystem refuses user xattrs: %v", err)
	}
	params["path"] = x
	if _, err := h.Capture(context.Background(), tr, params); err == nil {
		t.Error("Capture of a file with a user xattr must refuse")
	}
	res, err = h.Apply(context.Background(), tr, params, nil)
	refusedStep(t, "Apply", res, err)
	if v, err := unix.Getxattr(x, "user.kensa-test", make([]byte, 8)); err != nil || v != 1 {
		t.Errorf("the user xattr was lost: n=%d err=%v", v, err)
	}
}
