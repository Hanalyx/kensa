package footprint

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func notImmutable(string) (bool, error) { return false, nil }

func one(path string) *Footprint {
	fp := New()
	fp.Add(Entry{Path: path, Op: OpModify})
	return fp
}

func plainFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func wantRefused(t *testing.T, got []string, path, reason string) {
	t.Helper()
	if len(got) != 1 || !strings.HasPrefix(got[0], path+": ") || !strings.Contains(got[0], reason) {
		t.Fatalf("Unrestorable = %q, want one item for %s naming %q", got, path, reason)
	}
}

// The native writers publish a new inode (or unlink the file), so a hard link
// would be split from its other names and could not be rejoined by rollback.
// @spec footprint-funnel
// @ac AC-07
func TestUnrestorable_HardLinkedFileRefuses(t *testing.T) {
	t.Run("footprint-funnel/AC-07", func(t *testing.T) {})
	p := plainFile(t)
	if err := os.Link(p, p+".alias"); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, Unrestorable(one(p), notImmutable), p, "hard link")
}

// Any extended attribute other than security.selinux is lost on the new inode.
// @spec footprint-funnel
// @ac AC-07
func TestUnrestorable_UserXattrRefuses(t *testing.T) {
	t.Run("footprint-funnel/AC-07", func(t *testing.T) {})
	p := plainFile(t)
	if err := unix.Setxattr(p, "user.kensa-test", []byte("1"), 0); err != nil {
		t.Skipf("filesystem refuses user xattrs: %v", err)
	}
	wantRefused(t, Unrestorable(one(p), notImmutable), p, "user.kensa-test")
}

// posixACL encodes an access ACL: owner rw, a named user r, group r, mask r,
// other none. A named entry makes it a real ACL, not one the mode bits hold.
func posixACL(uid uint32) []byte {
	entry := func(tag, perm uint16, id uint32) []byte {
		b := make([]byte, 8)
		binary.LittleEndian.PutUint16(b[0:], tag)
		binary.LittleEndian.PutUint16(b[2:], perm)
		binary.LittleEndian.PutUint32(b[4:], id)
		return b
	}
	const undefined = 0xffffffff
	out := []byte{2, 0, 0, 0}
	out = append(out, entry(0x01, 6, undefined)...) // user::rw-
	out = append(out, entry(0x02, 4, uid)...)       // user:<uid>:r--
	out = append(out, entry(0x04, 4, undefined)...) // group::r--
	out = append(out, entry(0x10, 4, undefined)...) // mask::r--
	out = append(out, entry(0x20, 0, undefined)...) // other::---
	return out
}

// @spec footprint-funnel
// @ac AC-07
func TestUnrestorable_ACLRefuses(t *testing.T) {
	t.Run("footprint-funnel/AC-07", func(t *testing.T) {})
	p := plainFile(t)
	if err := unix.Setxattr(p, "system.posix_acl_access", posixACL(uint32(os.Getuid())), 0); err != nil {
		t.Skipf("filesystem refuses ACLs: %v", err)
	}
	wantRefused(t, Unrestorable(one(p), notImmutable), p, "system.posix_acl_access")
}

// Controls: a plain file, an absent path (one the step will create) and a
// directory (MkdirAll leaves an existing directory alone) are not refused.
// @spec footprint-funnel
// @ac AC-07
func TestUnrestorable_PlainAbsentAndDirectoryPass(t *testing.T) {
	t.Run("footprint-funnel/AC-07", func(t *testing.T) {})
	p := plainFile(t)
	fp := New()
	fp.Add(Entry{Path: p, Op: OpModify})
	fp.Add(Entry{Path: p + ".new", Op: OpCreate})
	dir := t.TempDir()
	if err := unix.Setxattr(dir, "user.kensa-test", []byte("1"), 0); err == nil {
		fp.Add(Entry{Path: dir, Op: OpModify})
	}
	if got := Unrestorable(fp, notImmutable); len(got) != 0 {
		t.Fatalf("Unrestorable = %q, want none", got)
	}
}

// A probe that cannot answer refuses: not knowing whether rollback can restore
// the file is not evidence that it can.
// @spec footprint-funnel
// @ac AC-05
func TestUnrestorable_ProbeErrorRefuses(t *testing.T) {
	t.Run("footprint-funnel/AC-05", func(t *testing.T) {})
	p := plainFile(t)
	got := Unrestorable(one(p), func(string) (bool, error) { return false, errors.New("ioctl failed") })
	wantRefused(t, got, p, "ioctl failed")
}

// The fsatomic primitives refuse a symbolic link at any component, but only
// when they reach that write, which can follow earlier writes in the same
// step. The gate therefore refuses a link at the leaf, dangling or not, and
// a link among the parents, before the first write.
// @spec footprint-funnel
// @ac AC-08
func TestUnrestorable_SymlinkAnywhereOnThePathRefuses(t *testing.T) {
	t.Run("footprint-funnel/AC-08", func(t *testing.T) {})
	dir := t.TempDir()
	real := plainFile(t)
	leaf := filepath.Join(dir, "password-auth")
	if err := os.Symlink(real, leaf); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, Unrestorable(one(leaf), notImmutable), leaf, "symbolic link")

	dangling := filepath.Join(dir, "99-kensa.conf")
	if err := os.Symlink(filepath.Join(dir, "nowhere"), dangling); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, Unrestorable(one(dangling), notImmutable), dangling, "symbolic link")

	realDir := t.TempDir()
	linkDir := filepath.Join(dir, "rules.d")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	under := filepath.Join(linkDir, "50-kensa.rules")
	wantRefused(t, Unrestorable(one(under), notImmutable), under, "symbolic link")
}

// A step that writes a regular file and then a link is refused as a whole,
// naming only the link, so the regular file is never written.
// @spec footprint-funnel
// @ac AC-08
func TestUnrestorable_MixedStepNamesTheLink(t *testing.T) {
	t.Run("footprint-funnel/AC-08", func(t *testing.T) {})
	dir := t.TempDir()
	sys := filepath.Join(dir, "system-auth")
	if err := os.WriteFile(sys, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pw := filepath.Join(dir, "password-auth")
	if err := os.Symlink(filepath.Join(t.TempDir(), "password-auth"), pw); err != nil {
		t.Fatal(err)
	}
	fp := New()
	fp.Add(Entry{Path: sys, Op: OpModify})
	fp.Add(Entry{Path: pw, Op: OpModify})
	wantRefused(t, Unrestorable(fp, notImmutable), pw, "symbolic link")
}
