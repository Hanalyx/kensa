package sysctlset

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/fsatomic"
	"github.com/Hanalyx/kensa/internal/agent/kernelio"
)

// probe stands in for the real file-identity probe in every test of this
// package, so no test reads the host's own files.
var probe = map[string]struct {
	reason string
	err    error
}{}

func init() {
	identityLoss = func(p string) (string, error) { r := probe[p]; return r.reason, r.err }
}

// The kernel-IO path replaces the persist drop-in with a new inode. A drop-in
// whose identity that would lose (an ACL, an xattr, a hard link) is refused
// before anything changes, including the runtime value written first.
// @spec handler-sysctl-set
// @ac AC-07
func TestApplyKernel_PersistFileIdentityRefusesBeforeRuntimeWrite(t *testing.T) {
	t.Run("handler-sysctl-set/AC-07", func(t *testing.T) {})
	const persist = "/etc/sysctl.d/99-kensa-test.conf"
	for name, r := range map[string]struct {
		reason string
		err    error
	}{
		"hard link":   {reason: "has 2 hard links"},
		"probe error": {err: errors.New("flistxattr: EIO")},
	} {
		t.Run(name, func(t *testing.T) {
			probe[persist] = r
			defer delete(probe, persist)
			f := kernelio.NewFakeSysctl()
			f.Files[persist] = "net.ipv4.ip_forward = 1\n"
			res, err := New().Apply(context.Background(), f,
				api.Params{"key": "net.ipv4.ip_forward", "value": "0", "persist_file": persist}, nil)
			if res != nil || !errors.Is(err, api.ErrRefused) {
				t.Fatalf("Apply must refuse before any change: res=%+v err=%v", res, err)
			}
			if len(f.Runtime) != 0 || f.Files[persist] != "net.ipv4.ip_forward = 1\n" {
				t.Fatalf("refusal must come before any change: runtime=%v file=%q", f.Runtime, f.Files[persist])
			}
		})
	}
}

// With the real probe, a persist drop-in that is a symbolic link is refused
// before the runtime value is written.
// @spec handler-sysctl-set
// @ac AC-08
func TestApplyKernel_SymlinkedPersistFileRefusesBeforeRuntimeWrite(t *testing.T) {
	t.Run("handler-sysctl-set/AC-08", func(t *testing.T) {})
	saved := identityLoss
	identityLoss = fsatomic.IdentityLoss
	defer func() { identityLoss = saved }()
	dir := t.TempDir()
	persist := filepath.Join(dir, "99-kensa.conf")
	if err := os.Symlink(filepath.Join(dir, "elsewhere.conf"), persist); err != nil {
		t.Fatal(err)
	}
	f := kernelio.NewFakeSysctl()
	res, err := New().Apply(context.Background(), f,
		api.Params{"key": "net.ipv4.conf.all.log_martians", "value": "1", "persist_file": persist}, nil)
	if res != nil || !errors.Is(err, api.ErrRefused) {
		t.Fatalf("Apply must refuse before any change: res=%+v err=%v", res, err)
	}
	if reason := strings.TrimSuffix(err.Error(), ": "+api.ErrRefused.Error()); !strings.Contains(reason, "symbolic link") {
		t.Fatalf("Apply must refuse naming the link; reason: %s", reason)
	}
	if len(f.Runtime) != 0 || len(f.Files) != 0 {
		t.Fatalf("refusal must come before any change: runtime=%v files=%v", f.Runtime, f.Files)
	}
}
