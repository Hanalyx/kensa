package kernelmoduledisable_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/kernelmoduledisable"
)

// rooted runs every command under a real sh, through the shell path (it hides
// the local transport's fsatomic and kernel-IO methods), with /etc/modprobe.d/
// moved into a test directory.
type rooted struct {
	api.Transport
	to string
}

func (r rooted) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	return r.Transport.Run(ctx, strings.ReplaceAll(cmd, "/etc/modprobe.d/", r.to+"/"))
}

// printf > path follows a link at the drop-in; a dangling one was captured as
// absent and "restored" by removing only the link. Capture, Apply and
// Rollback now refuse a link there.
// @spec handler-kernel-module-disable
// @ac AC-06
func TestDirect_SymlinkedDropinIsRefused(t *testing.T) {
	t.Run("handler-kernel-module-disable/AC-06", func(t *testing.T) {})
	ctx := context.Background()
	dir := t.TempDir()
	tr := rooted{Transport: local.New(), to: dir}
	const module = "kensatestmod"
	dropin := filepath.Join(dir, "kensa-disable-"+module+".conf")
	target := filepath.Join(dir, "elsewhere.conf")
	params := api.Params{"name": module}
	h := kernelmoduledisable.New()

	pre, err := h.Capture(ctx, tr, params)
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
		t.Errorf("Apply must refuse; detail: %s", res.Detail)
	}
	if _, err := os.Lstat(target); err == nil {
		t.Errorf("Apply wrote %s through the link", target)
	}
	if err := os.WriteFile(target, []byte("blacklist "+module+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rb, err := h.Rollback(ctx, tr, pre); err == nil && rb.Success {
		t.Errorf("Rollback through a link must refuse; detail: %s", rb.Detail)
	}
	if fi, err := os.Lstat(dropin); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link at %s must be left in place: %v", dropin, err)
	}
}
