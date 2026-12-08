package pammoduleconfigure_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/pammoduleconfigure"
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

// pam_module_configure edits /etc/pam.d/<service> with sed -i on every transport.
// On an authselect-managed host that file is a symbolic link, which sed -i
// would replace with a regular file. Capture, Apply and Rollback refuse.
// @spec handler-pam-module-configure
// @ac AC-04
func Test_AuthselectLinkIsRefusedAndLeftLinked(t *testing.T) {
	t.Run("handler-pam-module-configure/AC-04", func(t *testing.T) {})
	const content = "auth required pam_env.so\n"
	dir := t.TempDir()
	link, real := linkPair(t, dir, "system-auth", content)
	tr := rooted{Transport: local.New(), from: "/etc/pam.d/", to: dir + "/"}
	h := pammoduleconfigure.New()
	params := api.Params{"service": "system-auth", "type": "auth", "control": "required", "module": "pam_faillock.so", "args": "preauth"}

	if _, err := h.Capture(context.Background(), tr, params); err == nil {
		t.Error("Capture of a symbolic link must refuse")
	}
	res, err := h.Apply(context.Background(), tr, params, nil)
	refusedStep(t, "Apply", res, err)
	rb, err := h.Rollback(context.Background(), tr, &api.PreState{Mechanism: "pam_module_configure", Capturable: true,
		Data: map[string]interface{}{"service": "system-auth", "path": "/etc/pam.d/system-auth", "prior_content": content}})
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

// sed -i gives /etc/pam.d/<service> a new inode, splitting a hard link.
// Capture and Apply refuse a hard-linked service file.
// @spec handler-pam-module-configure
// @ac AC-05
func Test_HardLinkedServiceFileIsRefused(t *testing.T) {
	t.Run("handler-pam-module-configure/AC-05", func(t *testing.T) {})
	const content = "auth required pam_env.so\n"
	dir := t.TempDir()
	file, alias := hardLinked(t, dir, "system-auth", content)
	tr := rooted{Transport: local.New(), from: "/etc/pam.d/", to: dir + "/"}
	h := pammoduleconfigure.New()
	params := api.Params{"service": "system-auth", "type": "auth", "control": "required", "module": "pam_env.so", "args": "debug"}
	if _, err := h.Capture(context.Background(), tr, params); err == nil {
		t.Error("Capture of a hard-linked file must refuse")
	}
	res, err := h.Apply(context.Background(), tr, params, nil)
	refusedStep(t, "Apply", res, err)
	stillLinked(t, file, alias, content)
}
