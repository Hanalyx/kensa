package pammodulearg_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/pammodulearg"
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

// Over direct SSH, pam_module_arg edits each file with sed -i.bak. On an
// authselect-managed host /etc/pam.d/system-auth is a symbolic link, which
// sed -i would replace with a regular file, so authselect no longer owns it,
// and rollback writes into that regular file without restoring the link. A rule
// over two files refuses at Capture, before the first (regular) file changes.
// @spec handler-pam-module-arg
// @ac AC-08
func TestDirect_AuthselectLinkIsRefusedBeforeAnyFileChanges(t *testing.T) {
	t.Run("handler-pam-module-arg/AC-08", func(t *testing.T) {})
	const content = "auth required pam_faillock.so preauth\n"
	dir := t.TempDir()
	first := filepath.Join(dir, "password-auth")
	if err := os.WriteFile(first, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	link, real := linkPair(t, dir, "system-auth", content)
	tr := shellOnly{local.New()}
	h := pammodulearg.New()
	params := api.Params{"module": "pam_faillock.so", "arg": "deny=3", "action": "ensure",
		"files": []interface{}{first, link}}

	if _, err := h.Capture(context.Background(), tr, params); err == nil {
		t.Error("Capture over a symbolic link must refuse")
	}
	// Apply alone (no Capture) still refuses the linked file.
	res, err := h.Apply(context.Background(), tr, api.Params{"module": "pam_faillock.so", "arg": "deny=3",
		"action": "ensure", "files": []interface{}{link}}, nil)
	refusedStep(t, "Apply", res, err)
	rb, err := h.Rollback(context.Background(), tr, &api.PreState{Mechanism: "pam_module_arg", Capturable: true,
		Data: map[string]interface{}{"module": "pam_faillock.so",
			"files_content": map[string]interface{}{link: content},
			"files_existed": map[string]interface{}{link: true}}})
	refusedRollback(t, rb, err)
	intact(t, link, real, content)
	if got, _ := os.ReadFile(first); string(got) != content {
		t.Errorf("the regular file changed: %q", got)
	}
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

// Over direct SSH, sed -i.bak gives each PAM file a new inode, splitting a hard
// link. Capture and Apply refuse a hard-linked file.
// @spec handler-pam-module-arg
// @ac AC-09
func TestDirect_HardLinkedPAMFileIsRefused(t *testing.T) {
	t.Run("handler-pam-module-arg/AC-09", func(t *testing.T) {})
	const content = "auth required pam_faillock.so preauth\n"
	file, alias := hardLinked(t, t.TempDir(), "system-auth", content)
	tr := shellOnly{local.New()}
	h := pammodulearg.New()
	params := api.Params{"module": "pam_faillock.so", "arg": "deny=3", "action": "ensure", "files": []interface{}{file}}
	if _, err := h.Capture(context.Background(), tr, params); err == nil {
		t.Error("Capture of a hard-linked file must refuse")
	}
	res, err := h.Apply(context.Background(), tr, params, nil)
	refusedStep(t, "Apply", res, err)
	stillLinked(t, file, alias, content)
}

// A refusal on a later file must not come after an earlier file was edited:
// the engine does not reverse a failed step. Every file is checked in one
// read-only command before the first sed.
// @spec handler-pam-module-arg
// @ac AC-10
func TestDirect_LaterFileRefusalLeavesEarlierFileUnedited(t *testing.T) {
	t.Run("handler-pam-module-arg/AC-10", func(t *testing.T) {})
	const content = "password sufficient pam_unix.so shadow\n"
	dir := t.TempDir()
	first := filepath.Join(dir, "system-auth")
	if err := os.WriteFile(first, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	second, alias := hardLinked(t, dir, "password-auth", content)
	tr := shellOnly{local.New()}
	params := api.Params{"module": "pam_unix.so", "arg": "sha512", "action": "ensure", "files": []interface{}{first, second}}
	res, err := pammodulearg.New().Apply(context.Background(), tr, params, nil)
	refusedStep(t, "Apply", res, err)
	if got, _ := os.ReadFile(first); string(got) != content {
		t.Errorf("%s was edited before the refusal: %q", first, got)
	}
	stillLinked(t, second, alias, content)
}

// A rollback over two files, the second of which became a symbolic link after
// apply, is refused before either file is restored, on both transports.
// @spec handler-pam-module-arg
// @ac AC-11
func TestRollback_LinkOnSecondFileRefusesBeforeAnyRestore(t *testing.T) {
	t.Run("handler-pam-module-arg/AC-11", func(t *testing.T) {})
	const content = "password sufficient pam_unix.so shadow\n"
	for name, tr := range map[string]api.Transport{"direct": shellOnly{local.New()}, "agent": local.New()} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			first, second := filepath.Join(dir, "a-system-auth"), filepath.Join(dir, "b-password-auth")
			for _, f := range []string{first, second} {
				if err := os.WriteFile(f, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			h := pammodulearg.New()
			params := api.Params{"module": "pam_unix.so", "arg": "sha512", "action": "ensure", "files": []interface{}{first, second}}
			pre, err := h.Capture(ctx, tr, params)
			if err != nil {
				t.Fatal(err)
			}
			if res, err := h.Apply(ctx, tr, params, pre); err != nil || !res.Success {
				t.Fatalf("Apply: %v %+v", err, res)
			}
			applied, _ := os.ReadFile(first)
			real := filepath.Join(dir, "elsewhere")
			if err := os.WriteFile(real, []byte("other\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(second); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, second); err != nil {
				t.Fatal(err)
			}
			// Files restore in map order, so one rollback may meet the link
			// first by chance; ten attempts make that near-impossible.
			for i := 0; i < 10; i++ {
				rb, err := h.Rollback(ctx, tr, pre)
				if err != nil {
					t.Fatal(err)
				}
				if rb.Success || !strings.Contains(rb.Detail, "before any restore") {
					t.Fatalf("rollback %d must refuse before any restore: %+v", i+1, rb)
				}
				if got, _ := os.ReadFile(first); string(got) != string(applied) {
					t.Fatalf("rollback %d restored %s before the refusal: %q", i+1, first, got)
				}
			}
			if got, _ := os.ReadFile(real); string(got) != "other\n" {
				t.Errorf("the link's target was written: %q", got)
			}
		})
	}
}
