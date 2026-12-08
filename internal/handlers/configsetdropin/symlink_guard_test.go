package configsetdropin_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/configsetdropin"
)

// shellOnly hides the local transport's fsatomic and kernel-IO methods, so the
// handler takes its direct-SSH path while every command runs under a real sh.
type shellOnly struct{ api.Transport }

// [ -e ] is false for a dangling link, so without the guard Capture recorded
// the drop-in as absent, Apply wrote at the link's target, and Rollback
// removed only the link and reported a clean rollback. Capture and Apply now
// refuse the link, and Rollback refuses a pre-state an earlier release wrote
// through one.
// @spec handler-config-set-dropin
// @ac AC-08
func TestDirect_DanglingLinkAtDropinIsRefused(t *testing.T) {
	t.Run("handler-config-set-dropin/AC-08", func(t *testing.T) {})
	ctx := context.Background()
	dir := t.TempDir()
	dropin := filepath.Join(dir, "kensa.conf")
	target := filepath.Join(dir, "elsewhere.conf")
	params := api.Params{"dir": dir, "file": "kensa.conf", "key": "LimitNOFILE", "value": "65536"}
	h := configsetdropin.New()
	tr := shellOnly{local.New()}

	pre, err := h.Capture(ctx, tr, params) // absent, before any link
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, dropin); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Capture(ctx, tr, params); err == nil {
		t.Error("Capture of a dangling link must refuse")
	}
	if res, err := h.Apply(ctx, tr, params, nil); err == nil && res.Success {
		t.Errorf("Apply through a dangling link must refuse; detail: %s", res.Detail)
	}
	if _, err := os.Lstat(target); err == nil {
		t.Errorf("Apply wrote %s through the link", target)
	}

	// An earlier release wrote through the link; rollback must not remove
	// only the link and call the host restored.
	if err := os.WriteFile(target, []byte("LimitNOFILE=65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rb, err := h.Rollback(ctx, tr, pre)
	if err == nil && rb.Success {
		t.Errorf("Rollback through a link must refuse; detail: %s", rb.Detail)
	}
	if fi, err := os.Lstat(dropin); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link at %s must be left in place: %v", dropin, err)
	}
}
