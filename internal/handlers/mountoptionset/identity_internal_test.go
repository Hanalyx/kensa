package mountoptionset

import (
	"context"
	"errors"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/kernelio"
)

// probe stands in for the real file-identity probe in every test of this
// package, so no test reads the host's own /etc/fstab.
var probe = map[string]struct {
	reason string
	err    error
}{}

func init() {
	identityLoss = func(p string) (string, error) { r := probe[p]; return r.reason, r.err }
}

// The kernel-IO path replaces /etc/fstab with a new inode. An fstab whose
// identity that would lose is refused before it is rewritten or remounted.
// @spec handler-mount-option-set
// @ac AC-05
func TestApplyKernel_FstabIdentityRefusesBeforeRewrite(t *testing.T) {
	t.Run("handler-mount-option-set/AC-05", func(t *testing.T) {})
	const before = "UUID=bbbb /tmp ext4 defaults 0 2\n"
	for name, r := range map[string]struct {
		reason string
		err    error
	}{
		"xattr":       {reason: "carries extended attributes (user.backup)"},
		"probe error": {err: errors.New("flistxattr: EIO")},
	} {
		t.Run(name, func(t *testing.T) {
			probe[fstabPath] = r
			defer delete(probe, fstabPath)
			f := kernelio.NewFakeSysctl()
			f.Files[fstabPath] = before
			res, err := New().Apply(context.Background(), f,
				api.Params{"mount_point": "/tmp", "options": []interface{}{"nodev"}}, nil)
			if err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if res.Success || f.Files[fstabPath] != before || len(f.Runs) != 0 {
				t.Fatalf("Apply must refuse before rewriting or remounting: success=%v fstab=%q runs=%v", res.Success, f.Files[fstabPath], f.Runs)
			}
		})
	}
}
