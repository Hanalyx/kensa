package filepermissions_test

import (
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/filepermissions"
	"github.com/Hanalyx/kensa/internal/targetenv"
)

// file_permissions runs chown and chmod through the shell in agent mode and
// over direct SSH alike, so these real-shell tests cover both.
func sh() api.Transport { return local.New() }

func me(t *testing.T) (string, string) {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	g, err := user.LookupGroupId(u.Gid)
	if err != nil {
		t.Skip(err)
	}
	return u.Username, g.Name
}

func linked(t *testing.T) (link, real string) {
	t.Helper()
	dir := t.TempDir()
	real = filepath.Join(dir, "shadow.real")
	link = filepath.Join(dir, "shadow")
	if err := os.WriteFile(real, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(real, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	return link, real
}

func perm(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// @spec handler-file-permissions
// @ac AC-09
func TestCapture_SymlinkLeafRefuses(t *testing.T) {
	t.Run("handler-file-permissions/AC-09", func(t *testing.T) {})
	link, _ := linked(t)
	_, err := filepermissions.New().Capture(context.Background(), sh(), api.Params{"path": link, "mode": "0640"})
	if !errors.Is(err, api.ErrCaptureIncomplete) {
		t.Fatalf("Capture of a symlinked target: err = %v, want ErrCaptureIncomplete", err)
	}
}

// An earlier release captured stat -c without -L, so a symlinked target's
// pre-state holds the link's 0777. Rolling it back ran chmod through the link.
// @spec handler-file-permissions
// @ac AC-09
func TestRollback_LegacySymlinkPreStateDoesNotChmodTheTarget(t *testing.T) {
	t.Run("handler-file-permissions/AC-09", func(t *testing.T) {})
	link, real := linked(t)
	pre := &api.PreState{Mechanism: "file_permissions", Capturable: true, Data: map[string]interface{}{
		"path": link, "mode": "0777", "owner": "", "group": "", "selinux_context": "",
	}}
	res, err := filepermissions.New().Rollback(context.Background(), sh(), pre)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if perm(t, real) != 0o600 || res.Success {
		t.Fatalf("rollback through a symlink: real mode=%o success=%v; want 600 unchanged and a refusal (%s)", perm(t, real), res.Success, res.Detail)
	}
}

// @spec handler-file-permissions
// @ac AC-09
func TestApply_SymlinkLeafChangesNothing(t *testing.T) {
	t.Run("handler-file-permissions/AC-09", func(t *testing.T) {})
	link, real := linked(t)
	res, err := filepermissions.New().Apply(context.Background(), sh(), api.Params{"path": link, "mode": "0644"}, nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if perm(t, real) != 0o600 || res.Success {
		t.Fatalf("apply through a symlink: real mode=%o success=%v; want 600 unchanged and a refusal", perm(t, real), res.Success)
	}
}

// A find root that is a symbolic link into a directory others can write is
// refused. Before, find -P skipped it silently and the capture succeeded.
// @spec handler-file-permissions
// @ac AC-09
func TestFindCapture_UnsafeRootLinkRefuses(t *testing.T) {
	t.Run("handler-file-permissions/AC-09", func(t *testing.T) {})
	dir := t.TempDir()
	target := filepath.Join(dir, "open")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o777); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "lib")
	if err := os.Symlink(target, root); err != nil {
		t.Fatal(err)
	}
	_, err := filepermissions.New().Capture(context.Background(), sh(), api.Params{
		"find_paths": []interface{}{root}, "find_type": "d", "mode": "0755",
	})
	if !errors.Is(err, api.ErrCaptureIncomplete) {
		t.Fatalf("Capture with an unsafe symlinked find root: err = %v, want ErrCaptureIncomplete", err)
	}
}

// Merged-usr: /lib is a root-owned link into /usr/lib on current RHEL and
// Ubuntu. It must not refuse.
// @spec handler-file-permissions
// @ac AC-09
func TestFindCapture_MergedUsrRootPasses(t *testing.T) {
	t.Run("handler-file-permissions/AC-09", func(t *testing.T) {})
	fi, err := os.Lstat("/lib")
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Skip("/lib is not a symbolic link on this host")
	}
	_, err = filepermissions.New().Capture(context.Background(), sh(), api.Params{
		"find_paths": []interface{}{"/lib", "/usr/lib"}, "find_type": "d", "find_args": "! -group root", "group": "root",
	})
	if err != nil {
		t.Fatalf("Capture with the merged-usr /lib root: %v", err)
	}
}

// A captured member that has since become a symbolic link is refused on
// rollback, rather than chmod'ing whatever it now points to.
// @spec handler-file-permissions
// @ac AC-09
func TestFindRollback_MemberNowALinkIsRefused(t *testing.T) {
	t.Run("handler-file-permissions/AC-09", func(t *testing.T) {})
	owner, group := me(t)
	link, real := linked(t)
	pre := &api.PreState{Mechanism: "file_permissions", Capturable: true, Data: map[string]interface{}{
		"find_based": true, "find_paths": []interface{}{"/"},
		"files": []interface{}{map[string]interface{}{
			"path": link, "mode": "0777", "owner": owner, "uid": "", "group": group, "gid": "",
		}},
	}}
	res, err := filepermissions.New().Rollback(context.Background(), sh(), pre)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if perm(t, real) != 0o600 || res.Success {
		t.Fatalf("find rollback through a symlink: real mode=%o success=%v; want 600 unchanged and a refusal", perm(t, real), res.Success)
	}
}

func fakeGetcap(t *testing.T, body string) {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "getcap"), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
}

// chown makes the kernel clear a file capability, and rollback's chown cannot
// put it back. A rule that declares an owner or group refuses such a file; a
// mode-only rule does not chown and is not refused.
// @spec handler-file-permissions
// @ac AC-09
func TestCapture_CapabilityRefusedOnlyWhenOwnershipChanges(t *testing.T) {
	t.Run("handler-file-permissions/AC-09", func(t *testing.T) {})
	owner, group := me(t)
	p := filepath.Join(t.TempDir(), "ping")
	if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeGetcap(t, `for f; do echo "$f cap_net_raw=ep"; done`)
	h := filepermissions.New()

	_, err := h.Capture(context.Background(), sh(), api.Params{"path": p, "owner": owner, "group": group})
	if !errors.Is(err, api.ErrCaptureIncomplete) || !strings.Contains(err.Error(), "capability") {
		t.Fatalf("single path, chown: err = %v, want ErrCaptureIncomplete naming the capability", err)
	}
	if _, err := h.Capture(context.Background(), sh(), api.Params{"path": p, "mode": "0755"}); err != nil {
		t.Fatalf("single path, mode only: %v", err)
	}
	_, err = h.Capture(context.Background(), sh(), api.Params{
		"find_paths": []interface{}{filepath.Dir(p)}, "find_type": "f", "group": group,
	})
	if !errors.Is(err, api.ErrCaptureIncomplete) || !strings.Contains(err.Error(), "capability") {
		t.Fatalf("find-based, chgrp: err = %v, want ErrCaptureIncomplete naming the capability", err)
	}
	if _, err := h.Capture(context.Background(), sh(), api.Params{
		"find_paths": []interface{}{filepath.Dir(p)}, "find_type": "f", "mode": "0755",
	}); err != nil {
		t.Fatalf("find-based, mode only: %v", err)
	}
}
