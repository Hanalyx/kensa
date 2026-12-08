package configset_test

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/configset"
)

// In agent mode config_set replaces the file with a new inode. Its group (100
// here, not the writer's own) must survive Apply and Rollback, or rollback
// reports success with the group changed.
// @spec footprint-funnel
// @ac AC-09
func TestAgent_ConfigSetKeepsTheGroup(t *testing.T) {
	t.Run("footprint-funnel/AC-09", func(t *testing.T) {})
	g := -1
	gs, _ := os.Getgroups()
	for _, x := range gs {
		if x != os.Getgid() {
			g = x
			break
		}
	}
	if g < 0 {
		t.Skip("no supplementary group")
	}
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "rsyslog.conf")
	if err := os.WriteFile(file, []byte("KensaKey no\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(file, -1, g); err != nil {
		t.Fatal(err)
	}
	group := func() int { fi, _ := os.Stat(file); return int(fi.Sys().(*syscall.Stat_t).Gid) }
	h := configset.New()
	params := api.Params{"path": file, "key": "KensaKey", "value": "yes", "separator": " "}
	tr := local.New()
	pre, err := h.Capture(ctx, tr, params)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := h.Apply(ctx, tr, params, pre); err != nil || !res.Success {
		t.Fatalf("Apply: %v %+v", err, res)
	}
	if group() != g {
		t.Errorf("after Apply the group is %d, want %d", group(), g)
	}
	if rb, err := h.Rollback(ctx, tr, pre); err != nil || !rb.Success {
		t.Fatalf("Rollback: %v %+v", err, rb)
	}
	if b, _ := os.ReadFile(file); group() != g || string(b) != "KensaKey no\n" {
		t.Errorf("after Rollback group %d content %q, want %d and the original", group(), b, g)
	}
}
