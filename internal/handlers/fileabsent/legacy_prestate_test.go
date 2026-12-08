package fileabsent_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/fileabsent"
)

func legacyPre(path, mode string) *api.PreState {
	return &api.PreState{Mechanism: "file_absent", Capturable: true, Data: map[string]interface{}{
		"path": path, "file_existed": true, "content": "deny\n", "mode": mode, "owner": "", "group": "", "selinux": "",
	}}
}

// An earlier release captured through a symbolic link: stat -c recorded the
// link's own mode, 777, and its Apply removed the link. At rollback the path
// is absent, so the leaf guard passes, and re-creating the file at 0777
// would make a world-writable file. A pre-state without the marker this
// release records, holding mode 777, is refused on both transports.
// @spec handler-file-absent
// @ac AC-09
func TestRollback_LegacyPreStateWithLinkModeIsRefused(t *testing.T) {
	t.Run("handler-file-absent/AC-09", func(t *testing.T) {})
	for name, tr := range map[string]api.Transport{"direct": direct(), "agent": local.New()} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cron.deny")
			rb, err := fileabsent.New().Rollback(context.Background(), tr, legacyPre(path, "777"))
			if err == nil && rb.Success {
				t.Fatalf("rollback must refuse; detail: %s", rb.Detail)
			}
			if err == nil && (!strings.Contains(rb.Detail, "0777") || !strings.Contains(rb.Detail, "as a link to its original target")) {
				t.Errorf("the refusal must say why; detail: %s", rb.Detail)
			}
			if _, err := os.Lstat(path); err == nil {
				t.Errorf("%s was re-created", path)
			}
		})
	}
}

// A legacy pre-state with any other mode cannot have come from a link, and a
// pre-state this release captured is trusted at any mode.
// @spec handler-file-absent
// @ac AC-09
func TestRollback_OtherPreStatesStillRestore(t *testing.T) {
	t.Run("handler-file-absent/AC-09", func(t *testing.T) {})
	ctx := context.Background()
	tr := direct()
	path := filepath.Join(t.TempDir(), "cron.deny")
	if rb, err := fileabsent.New().Rollback(ctx, tr, legacyPre(path, "600")); err != nil || !rb.Success {
		t.Fatalf("legacy 0600 pre-state: %v %+v", err, rb)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("want 0600 file: %v %v", fi, err)
	}

	real := filepath.Join(t.TempDir(), "world")
	if err := os.WriteFile(real, []byte("x\n"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(real, 0o777); err != nil {
		t.Fatal(err)
	}
	pre, err := fileabsent.New().Capture(ctx, tr, api.Params{"path": real})
	if err != nil {
		t.Skipf("capture needs an xattr reader on this host: %v", err)
	}
	if err := os.Remove(real); err != nil {
		t.Fatal(err)
	}
	if rb, err := fileabsent.New().Rollback(ctx, tr, pre); err != nil || !rb.Success {
		t.Fatalf("a current pre-state at 0777 must restore: %v %+v", err, rb)
	}
}
