package fsatomic

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// otherGroup returns a group the test process belongs to other than its
// primary one, so a file can be given it without privilege.
func otherGroup(t *testing.T) int {
	t.Helper()
	gs, err := os.Getgroups()
	if err != nil {
		t.Skip(err)
	}
	for _, g := range gs {
		if g != os.Getgid() {
			return g
		}
	}
	t.Skip("the test process has no supplementary group")
	return 0
}

func statOf(t *testing.T, p string) *syscall.Stat_t {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t)
}

// AtomicReplace publishes a new inode. It must carry the replaced file's
// group, keep setgid (the chown comes before the mode), and copy its label.
// @spec footprint-funnel
// @ac AC-09
func TestAtomicReplace_KeepsOwnerGroupSetgidAndLabel(t *testing.T) {
	t.Run("footprint-funnel/AC-09", func(t *testing.T) {})
	g := otherGroup(t)
	saved := labelXattr
	labelXattr = "user.kensa-label"
	t.Cleanup(func() { labelXattr = saved })

	p := filepath.Join(t.TempDir(), "rsyslog.conf")
	if err := os.WriteFile(p, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(p, -1, g); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o755|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(p, labelXattr, []byte("system_u:object_r:syslog_conf_t:s0\x00"), 0); err != nil {
		t.Skipf("user xattrs unsupported here: %v", err)
	}
	before := statOf(t, p)
	if before.Mode&0o7777 != 0o2755 {
		t.Fatalf("setup: mode %o, want 2755", before.Mode&0o7777)
	}
	// Callers pass the raw bits FileModeBits produces.
	if err := AtomicReplace(context.Background(), p, FileModeBits(os.FileMode(0o755)|os.ModeSetgid), []byte("new\n")); err != nil {
		t.Fatalf("AtomicReplace: %v", err)
	}
	after := statOf(t, p)
	if after.Ino == before.Ino {
		t.Fatal("expected a new inode")
	}
	if int(after.Gid) != g || after.Uid != before.Uid {
		t.Errorf("owner %d:%d, want %d:%d", after.Uid, after.Gid, before.Uid, g)
	}
	if after.Mode&0o7777 != 0o2755 {
		t.Errorf("mode %o, want 2755 (setgid kept)", after.Mode&0o7777)
	}
	buf := make([]byte, 256)
	n, err := unix.Getxattr(p, labelXattr, buf)
	if err != nil {
		t.Errorf("label not copied: %v", err)
	} else if string(buf[:n]) != "system_u:object_r:syslog_conf_t:s0\x00" {
		t.Errorf("label not copied: %q", buf[:n])
	}
}

// When the label cannot be copied, nothing is published: the target keeps its
// bytes and inode, and no temporary file is left.
// @spec footprint-funnel
// @ac AC-09
func TestAtomicReplace_LabelCopyFailureLeavesTargetUntouched(t *testing.T) {
	t.Run("footprint-funnel/AC-09", func(t *testing.T) {})
	saved, savedSet := labelXattr, fsetxattr
	labelXattr = "user.kensa-label"
	fsetxattr = func(int, string, []byte, int) error { return unix.EACCES }
	t.Cleanup(func() { labelXattr, fsetxattr = saved, savedSet })

	dir := t.TempDir()
	p := filepath.Join(dir, "rsyslog.conf")
	if err := os.WriteFile(p, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(p, labelXattr, []byte("x"), 0); err != nil {
		t.Skipf("user xattrs unsupported here: %v", err)
	}
	before := statOf(t, p)
	err := AtomicReplace(context.Background(), p, 0o644, []byte("new\n"))
	if err == nil || !errors.Is(err, unix.EACCES) {
		t.Fatalf("want the label failure, got %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "old\n" || statOf(t, p).Ino != before.Ino {
		t.Errorf("target changed: %q", b)
	}
	if es, _ := os.ReadDir(dir); len(es) != 1 {
		t.Errorf("temporary file left behind: %v", es)
	}
}

// A target without the label attribute is replaced normally and the new file
// gets none.
// @spec footprint-funnel
// @ac AC-09
func TestAtomicReplace_NoLabelCopiesNothing(t *testing.T) {
	t.Run("footprint-funnel/AC-09", func(t *testing.T) {})
	saved := labelXattr
	labelXattr = "user.kensa-label"
	t.Cleanup(func() { labelXattr = saved })
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("old\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := AtomicReplace(context.Background(), p, 0o640, []byte("new\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.Getxattr(p, labelXattr, make([]byte, 64)); !errors.Is(err, unix.ENODATA) {
		t.Errorf("no label expected, got %v", err)
	}
}

// A path with a ".." component is refused before any open: the walk would
// follow the lexically cleaned path, not the kernel's reading of it.
// @spec handler-file-permissions
// @ac AC-15
func TestPrimitives_RefuseADotDotComponent(t *testing.T) {
	t.Run("handler-file-permissions/AC-15", func(t *testing.T) {})
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := dir + "/sub/../target"
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := AtomicReplace(context.Background(), p, 0o644, []byte("new\n")); err == nil {
		t.Error("AtomicReplace must refuse a '..' component")
	}
	if _, err := SymlinkOnPath(p); err == nil {
		t.Error("SymlinkOnPath must refuse a '..' component")
	}
	if got, _ := os.ReadFile(target); string(got) != "old\n" {
		t.Errorf("target changed: %q", got)
	}
}
