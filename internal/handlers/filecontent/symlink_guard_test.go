package filecontent_test

import (
	"context"
	"errors"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
)

// shellOnly hides the local transport's fsatomic methods, so the handler takes
// its direct-SSH path while every command runs under a real sh on real files.
type shellOnly struct{ api.Transport }

func direct() api.Transport { return shellOnly{local.New()} }

// motdLink makes the reproduction's layout: a regular 0644 file and a symbolic
// link to it, whose own mode is 0777.
func motdLink(t *testing.T) (link, real string) {
	t.Helper()
	dir := t.TempDir()
	real = filepath.Join(dir, "motd.real")
	link = filepath.Join(dir, "motd")
	if err := os.WriteFile(real, []byte("original\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(real, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	return link, real
}

func modeOf(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// A pre-state an earlier release wrote for a symlinked target records the
// link's own mode, 0777. Rolling it back over the shell ran chmod through the
// link and left the real file world-writable while reporting success. The
// rollback must now refuse, leaving the real file as it is.
// @spec handler-file-content
// @ac AC-08
func TestDirectRollback_LegacySymlinkPreStateDoesNotChmodTheTarget(t *testing.T) {
	t.Run("handler-file-content/AC-08", func(t *testing.T) {})
	link, real := motdLink(t)
	pre := &api.PreState{Mechanism: "file_content", Capturable: true, Data: map[string]interface{}{
		"path": link, "file_existed": true, "content": "original\n",
		"mode": "777", "owner": "", "group": "", "selinux": "",
	}}
	res, err := filecontent.New().Rollback(context.Background(), direct(), pre)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if got := modeOf(t, real); got != 0o644 {
		t.Fatalf("real file mode = %o after rollback through a symlink, want 644 unchanged", got)
	}
	if res.Success {
		t.Fatalf("rollback through a symlink must not report success; detail: %s", res.Detail)
	}
	if !strings.Contains(res.Detail, "symbolic link") {
		t.Errorf("detail should name the symbolic link: %s", res.Detail)
	}
}

// @spec handler-file-content
// @ac AC-08
func TestDirectCapture_SymlinkLeafRefusesBeforeMutation(t *testing.T) {
	t.Run("handler-file-content/AC-08", func(t *testing.T) {})
	link, _ := motdLink(t)
	_, err := filecontent.New().Capture(context.Background(), direct(), api.Params{"path": link, "content": "new\n", "mode": "0644"})
	if !errors.Is(err, api.ErrCaptureIncomplete) {
		t.Fatalf("Capture on a symlinked target: err = %v, want ErrCaptureIncomplete", err)
	}
}

// @spec handler-file-content
// @ac AC-08
func TestDirectApply_SymlinkLeafWritesNothing(t *testing.T) {
	t.Run("handler-file-content/AC-08", func(t *testing.T) {})
	link, real := motdLink(t)
	res, err := filecontent.New().Apply(context.Background(), direct(), api.Params{"path": link, "content": "new\n", "mode": "0600"}, nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	b, _ := os.ReadFile(real)
	if res.Success || string(b) != "original\n" || modeOf(t, real) != 0o644 {
		t.Fatalf("Apply through a symlink: success=%v content=%q mode=%o; want refusal with the real file unchanged", res.Success, b, modeOf(t, real))
	}
}

// Control: a regular file still captures, applies and rolls back over the
// shell, with its mode restored.
// @spec handler-file-content
// @ac AC-08
func TestDirect_RegularFileRoundTrip(t *testing.T) {
	t.Run("handler-file-content/AC-08", func(t *testing.T) {})
	p := filepath.Join(t.TempDir(), "motd")
	if err := os.WriteFile(p, []byte("original\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	h := filecontent.New()
	params := api.Params{"path": p, "content": "new\n", "mode": "0644"}
	pre, err := h.Capture(context.Background(), direct(), params)
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if res, err := h.Apply(context.Background(), direct(), params, pre); err != nil || !res.Success {
		t.Fatalf("Apply: %v %+v", err, res)
	}
	if res, err := h.Rollback(context.Background(), direct(), pre); err != nil || !res.Success {
		t.Fatalf("Rollback: %v %+v", err, res)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "original\n" || modeOf(t, p) != 0o640 {
		t.Fatalf("after rollback content=%q mode=%o, want original and 640", b, modeOf(t, p))
	}
}

// fakeGetcap puts a getcap stand-in first on PATH.
func fakeGetcap(t *testing.T, body string) {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "getcap"), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
}

// Over the shell, writing a file makes the kernel clear its file capability,
// and rollback cannot restore one. A target that carries one is refused at
// capture.
// @spec handler-file-content
// @ac AC-08
func TestDirectCapture_FileCapabilityRefuses(t *testing.T) {
	t.Run("handler-file-content/AC-08", func(t *testing.T) {})
	p := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeGetcap(t, `echo "$1 cap_net_raw=ep"`)
	_, err := filecontent.New().Capture(context.Background(), direct(), api.Params{"path": p, "content": "y"})
	if !errors.Is(err, api.ErrCaptureIncomplete) || !strings.Contains(err.Error(), "capability") {
		t.Fatalf("Capture on a file with a capability: err = %v, want ErrCaptureIncomplete naming the capability", err)
	}
	fakeGetcap(t, "exit 0")
	if _, err := filecontent.New().Capture(context.Background(), direct(), api.Params{"path": p, "content": "y"}); err != nil {
		t.Fatalf("Capture without a capability: %v", err)
	}
}
