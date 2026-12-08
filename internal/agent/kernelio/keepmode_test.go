package kernelio_test

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Hanalyx/kensa/internal/agent/kernelio"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
)

// A handler that passes a fixed mode (sysctl_set, kernel_module_disable,
// dconf_set, audit_rule_set) must not change the mode, owner or group of a
// file it replaces; the fixed mode applies only when the file is created.
// @spec footprint-funnel
// @ac AC-09
func TestWriteFile_ReplaceKeepsModeAndGroup(t *testing.T) {
	t.Run("footprint-funnel/AC-09", func(t *testing.T) {})
	ctx := context.Background()
	dir := t.TempDir()
	existing := filepath.Join(dir, "99-kensa.conf")
	if err := os.WriteFile(existing, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(existing, 0o600); err != nil {
		t.Fatal(err)
	}
	g := -1
	if gs, _ := os.Getgroups(); len(gs) > 0 {
		for _, x := range gs {
			if x != os.Getgid() {
				g = x
				break
			}
		}
	}
	if g >= 0 {
		if err := os.Chown(existing, -1, g); err != nil {
			t.Fatal(err)
		}
	}
	if err := kernelio.WriteFile(ctx, local.New(), existing, 0o644, []byte("new\n")); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(existing)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("replaced file mode %v, want 0600 kept", fi.Mode().Perm())
	}
	if g >= 0 && int(fi.Sys().(*syscall.Stat_t).Gid) != g {
		t.Errorf("replaced file group %d, want %d kept", fi.Sys().(*syscall.Stat_t).Gid, g)
	}
	created := filepath.Join(dir, "60-new.conf")
	if err := kernelio.WriteFile(ctx, local.New(), created, 0o644, []byte("x\n")); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(created); fi.Mode().Perm() != 0o644 {
		t.Errorf("created file mode %v, want the fixed 0644", fi.Mode().Perm())
	}
}
