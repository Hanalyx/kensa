package fileabsent_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/fileabsent"
	"github.com/Hanalyx/kensa/internal/targetenv"
)

// shellOnly hides the local transport's fsatomic methods, so the handler takes
// its direct-SSH path while every command runs under a real sh on real files.
type shellOnly struct{ api.Transport }

func direct() api.Transport { return shellOnly{local.New()} }

// fakeTools puts stand-ins for getfattr and getcap first on PATH.
func fakeTools(t *testing.T, getfattr, getcap string) {
	t.Helper()
	bin := t.TempDir()
	for name, body := range map[string]string{"getfattr": getfattr, "getcap": getcap} {
		if body == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
}

const selinuxOnly = `printf '# file: %s\nsecurity.selinux="system_u:object_r:etc_t:s0"\n' "$6"`

func denyFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "cron.deny")
	if err := os.WriteFile(p, []byte("bob\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A file removed over the shell is re-created by rollback as a new inode,
// which carries none of the old ACLs or extended attributes. Such a file is
// refused at capture.
// @spec handler-file-absent
// @ac AC-08
func TestDirectCapture_ExtendedAttributeRefuses(t *testing.T) {
	t.Run("handler-file-absent/AC-08", func(t *testing.T) {})
	p := denyFile(t)
	fakeTools(t, `printf '# file: %s\nsystem.posix_acl_access=0sAgAAAAEABgD/////\n' "$6"`, "")
	_, err := fileabsent.New().Capture(context.Background(), direct(), api.Params{"path": p})
	if !errors.Is(err, api.ErrCaptureIncomplete) || !strings.Contains(err.Error(), "system.posix_acl_access") {
		t.Fatalf("Capture of a file with an ACL: err = %v, want ErrCaptureIncomplete naming the ACL", err)
	}
	if _, statErr := os.Stat(p); statErr != nil {
		t.Fatalf("the file must be left in place: %v", statErr)
	}
}

// @spec handler-file-absent
// @ac AC-08
func TestDirectCapture_HardLinkRefuses(t *testing.T) {
	t.Run("handler-file-absent/AC-08", func(t *testing.T) {})
	p := denyFile(t)
	if err := os.Link(p, p+".alias"); err != nil {
		t.Fatal(err)
	}
	fakeTools(t, selinuxOnly, "")
	_, err := fileabsent.New().Capture(context.Background(), direct(), api.Params{"path": p})
	if !errors.Is(err, api.ErrCaptureIncomplete) || !strings.Contains(err.Error(), "hard link") {
		t.Fatalf("Capture of a hard-linked file: err = %v, want ErrCaptureIncomplete naming the hard links", err)
	}
}

// @spec handler-file-absent
// @ac AC-08
func TestDirectCapture_PlainFileAndAbsentFilePass(t *testing.T) {
	t.Run("handler-file-absent/AC-08", func(t *testing.T) {})
	p := denyFile(t)
	fakeTools(t, selinuxOnly, "")
	if _, err := fileabsent.New().Capture(context.Background(), direct(), api.Params{"path": p}); err != nil {
		t.Fatalf("Capture of a plain file: %v", err)
	}
	if _, err := fileabsent.New().Capture(context.Background(), direct(), api.Params{"path": p + ".none"}); err != nil {
		t.Fatalf("Capture of an absent file: %v", err)
	}
}

// The same file_absent rollback that re-creates a removed file would, for a
// pre-state an earlier release captured through a symlink, write the target's
// bytes and the link's 0777 mode through the link. It must refuse instead.
// @spec handler-file-absent
// @ac AC-08
func TestDirectRollback_LegacySymlinkPreStateDoesNotChmodTheTarget(t *testing.T) {
	t.Run("handler-file-absent/AC-08", func(t *testing.T) {})
	dir := t.TempDir()
	real := filepath.Join(dir, "at.deny.real")
	link := filepath.Join(dir, "at.deny")
	if err := os.WriteFile(real, []byte("bob\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	pre := &api.PreState{Mechanism: "file_absent", Capturable: true, Data: map[string]interface{}{
		"path": link, "file_existed": true, "content": "bob\n",
		"mode": "777", "owner": "", "group": "", "selinux": "",
	}}
	res, err := fileabsent.New().Rollback(context.Background(), direct(), pre)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	fi, _ := os.Stat(real)
	if fi.Mode().Perm() != 0o600 || res.Success {
		t.Fatalf("rollback through a symlink: real mode=%o success=%v; want 600 unchanged and a refusal (%s)", fi.Mode().Perm(), res.Success, res.Detail)
	}
}

// @spec handler-file-absent
// @ac AC-08
func TestDirectCapture_SymlinkLeafRefuses(t *testing.T) {
	t.Run("handler-file-absent/AC-08", func(t *testing.T) {})
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	link := filepath.Join(dir, "cron.deny")
	if err := os.WriteFile(real, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	fakeTools(t, selinuxOnly, "")
	_, err := fileabsent.New().Capture(context.Background(), direct(), api.Params{"path": link})
	if !errors.Is(err, api.ErrCaptureIncomplete) {
		t.Fatalf("Capture of a symlinked target: err = %v, want ErrCaptureIncomplete", err)
	}
}
