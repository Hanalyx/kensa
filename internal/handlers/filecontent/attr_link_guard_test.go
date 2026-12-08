package filecontent_test

import (
	"context"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
)

// swapAfterWrite is the agent transport with one change: right after the
// atomic write it replaces the path with a link to target, so the next
// command names a link.
type swapAfterWrite struct {
	*local.Transport
	target string
}

func (s swapAfterWrite) AtomicReplace(ctx context.Context, p string, m fs.FileMode, c []byte) error {
	if err := s.Transport.AtomicReplace(ctx, p, m, c); err != nil {
		return err
	}
	if err := os.Remove(p); err != nil {
		return err
	}
	return os.Symlink(s.target, p)
}

// In agent mode the owner, mode and label are restored by a shell command
// after the atomic write. That command checks the path for a link itself, so
// a path swapped for a link after the write is refused and the file the link
// points to keeps its mode.
// @spec handler-file-content
// @ac AC-11
func TestAgentRollback_AttributeRestoreRefusesALink(t *testing.T) {
	t.Run("handler-file-content/AC-11", func(t *testing.T) {})
	dir := t.TempDir()
	p := filepath.Join(dir, "target")
	outside := filepath.Join(dir, "outside")
	for _, f := range []string{p, outside} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(f, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pre := &api.PreState{Mechanism: "file_content", Capturable: true, Data: map[string]interface{}{
		"path": p, "file_existed": true, "leaf_checked": true, "content": "original\n", "mode": "0644",
		"owner": "x", "group": "x", "uid": strconv.Itoa(os.Getuid()), "gid": strconv.Itoa(os.Getgid())}}
	rb, err := filecontent.New().Rollback(context.Background(), swapAfterWrite{local.New(), outside}, pre)
	if err != nil || rb.Success || !strings.Contains(rb.Detail, "symbolic link") {
		t.Errorf("want a failed rollback naming the link: %v %+v", err, rb)
	}
	if fi, _ := os.Stat(outside); fi.Mode().Perm() != 0o600 {
		t.Errorf("the file behind the link is %v, want 0600", fi.Mode().Perm())
	}
}

// In agent mode Apply sets the owner by a shell command after the atomic
// write; that command checks the path for a link itself.
// @spec handler-file-content
// @ac AC-11
func TestAgentApply_ChownRefusesALink(t *testing.T) {
	t.Run("handler-file-content/AC-11", func(t *testing.T) {})
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "target")
	outside := filepath.Join(dir, "outside")
	for _, f := range []string{p, outside} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tr := swapAfterWrite{local.New(), outside}
	params := api.Params{"path": p, "content": "new\n", "owner": u.Username}
	h := filecontent.New()
	pre, err := h.Capture(context.Background(), tr, params)
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	res, err := h.Apply(context.Background(), tr, params, pre)
	if err != nil || res.Success || !strings.Contains(res.Detail, "symbolic link") {
		t.Errorf("want a failed apply naming the link: %v %+v", err, res)
	}
}

// passNamesCheck runs every command over the shell except the stand-alone
// owner-names check, which it reports as passed: a deadman runs recorded
// commands one by one and may go on past a failed check.
type passNamesCheck struct{ api.Transport }

func (p passNamesCheck) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if strings.HasPrefix(cmd, "getent ") {
		return &api.CommandResult{}, nil
	}
	return p.Transport.Run(ctx, cmd)
}

// The command that writes the content checks the recorded names itself, so
// a name that no longer resolves stops it before the write even when the
// stand-alone check before it did not stop the run.
// @spec handler-file-content
// @ac AC-10
func TestRollback_WriteCommandChecksNamesItself(t *testing.T) {
	t.Run("handler-file-content/AC-10", func(t *testing.T) {})
	p := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(p, []byte("applied\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pre := &api.PreState{Mechanism: "file_content", Capturable: true, Data: map[string]interface{}{
		"path": p, "file_existed": true, "leaf_checked": true, "content": "original\n",
		"mode": "0644", "owner": "kensa-no-such-user-4321", "group": "kensa-no-such-group-4321"}}
	rb, err := filecontent.New().Rollback(context.Background(), passNamesCheck{direct()}, pre)
	if err != nil || rb.Success {
		t.Errorf("want a failed rollback: %v %+v", err, rb)
	}
	if got, _ := os.ReadFile(p); string(got) != "applied\n" {
		t.Errorf("content written before the owner could be set: %q", got)
	}
}
