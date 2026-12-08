package kernelmoduledisable

import (
	"context"
	"errors"
	"testing"

	"github.com/Hanalyx/kensa/api"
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

// The kernel-IO path replaces the blacklist drop-in with a new inode. A
// drop-in whose identity that would lose (an ACL, an xattr, a hard link) is
// refused before the file is written or the module unloaded.
// @spec handler-kernel-module-disable
// @ac AC-05
func TestApplyKernel_DropinIdentityRefusesBeforeWrite(t *testing.T) {
	t.Run("handler-kernel-module-disable/AC-05", func(t *testing.T) {})
	const dropin = "/etc/modprobe.d/kensa-disable-usb-storage.conf"
	for name, r := range map[string]struct {
		reason string
		err    error
	}{
		"acl":         {reason: "carries extended attributes (system.posix_acl_access)"},
		"probe error": {err: errors.New("flistxattr: EIO")},
	} {
		t.Run(name, func(t *testing.T) {
			probe[dropin] = r
			defer delete(probe, dropin)
			f := kernelio.NewFakeSysctl()
			f.Files[dropin] = "# admin\n"
			res, err := New().Apply(context.Background(), f, api.Params{"name": "usb-storage"}, nil)
			if err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if res.Success {
				t.Fatalf("Apply must refuse; detail: %s", res.Detail)
			}
			if f.Files[dropin] != "# admin\n" || len(f.DeletedModules) != 0 {
				t.Fatalf("refusal must come before any change: file=%q unloaded=%v", f.Files[dropin], f.DeletedModules)
			}
		})
	}
}
