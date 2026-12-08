package configappend_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/configappend"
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

// Over direct SSH, config_append appends through a link but rolls a legacy
// pre-state back with sed -i, which would replace the link with a regular file.
// It refuses a linked file at Capture, Apply and Rollback, so it never applies
// a change its rollback would refuse.
// @spec handler-config-append
// @ac AC-07
func TestDirect_SymlinkedFileIsRefusedAndLeftLinked(t *testing.T) {
	t.Run("handler-config-append/AC-07", func(t *testing.T) {})
	const content = "# header\n"
	link, real := linkPair(t, t.TempDir(), "limits.conf", content)
	tr := shellOnly{local.New()}
	h := configappend.New()
	params := api.Params{"path": link, "line": "* hard core 0"}

	if _, err := h.Capture(context.Background(), tr, params); err == nil {
		t.Error("Capture of a symbolic link must refuse")
	}
	res, err := h.Apply(context.Background(), tr, params, nil)
	refusedStep(t, "Apply", res, err)
	for name, data := range map[string]map[string]interface{}{
		"whole file": {"path": link, "line": "* hard core 0", "was_present": false, "prior_content": content, "file_existed": true},
		"legacy sed": {"path": link, "line": "* hard core 0", "was_present": false},
	} {
		rb, err := h.Rollback(context.Background(), tr, &api.PreState{Mechanism: "config_append", Capturable: true, Data: data})
		if err == nil && rb != nil && rb.Success {
			t.Errorf("%s rollback through a symbolic link must refuse; detail: %s", name, rb.Detail)
		}
	}
	intact(t, link, real, content)
}
