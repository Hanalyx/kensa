package cronjob_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/cronjob"
)

// shellOnly hides the local transport's fsatomic and kernel-IO methods, so the
// handler takes its direct-SSH path while every command runs under a real sh.
type shellOnly struct{ api.Transport }

func cronParams(file string) api.Params {
	return api.Params{"file": file, "schedule": "0 5 * * *", "user": "root", "command": "/usr/sbin/aide --check"}
}

// Over direct SSH, Apply's chmod 0644 followed a link and a dangling link was
// captured as absent. Capture, Apply and Rollback now refuse a link.
// @spec handler-cron-job
// @ac AC-05
func TestDirect_SymlinkedCronFileIsRefused(t *testing.T) {
	t.Run("handler-cron-job/AC-05", func(t *testing.T) {})
	ctx := context.Background()
	h := cronjob.New()
	tr := shellOnly{local.New()}

	dir := t.TempDir()
	file := filepath.Join(dir, "aide")
	target := filepath.Join(dir, "elsewhere")
	pre, err := h.Capture(ctx, tr, cronParams(file))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, file); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Capture(ctx, tr, cronParams(file)); err == nil {
		t.Error("Capture of a dangling link must refuse")
	}
	if res, err := h.Apply(ctx, tr, cronParams(file), nil); err == nil && res.Success {
		t.Errorf("Apply through a dangling link must refuse; detail: %s", res.Detail)
	}
	if _, err := os.Lstat(target); err == nil {
		t.Errorf("Apply wrote %s through the link", target)
	}
	if err := os.WriteFile(target, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err := h.Apply(ctx, tr, cronParams(file), nil); err == nil && res.Success {
		t.Errorf("Apply through a live link must refuse; detail: %s", res.Detail)
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o600 {
		t.Errorf("chmod followed the link: %s is %v", target, fi.Mode().Perm())
	}
	if rb, err := h.Rollback(ctx, tr, pre); err == nil && rb.Success {
		t.Errorf("Rollback through a link must refuse; detail: %s", rb.Detail)
	}
	if fi, err := os.Lstat(file); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link at %s must be left in place: %v", file, err)
	}
}

// Apply sets 0644; rollback must put back the mode the file had, not leave
// a 0600 file readable by everyone.
// @spec handler-cron-job
// @ac AC-06
func TestDirect_RollbackRestoresTheMode(t *testing.T) {
	t.Run("handler-cron-job/AC-06", func(t *testing.T) {})
	ctx := context.Background()
	h := cronjob.New()
	tr := shellOnly{local.New()}
	file := filepath.Join(t.TempDir(), "aide")
	if err := os.WriteFile(file, []byte("# old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	pre, err := h.Capture(ctx, tr, cronParams(file))
	if err != nil {
		t.Fatal(err)
	}
	if res, err := h.Apply(ctx, tr, cronParams(file), pre); err != nil || !res.Success {
		t.Fatalf("Apply: %v %+v", err, res)
	}
	if fi, _ := os.Stat(file); fi.Mode().Perm() != 0o644 {
		t.Fatalf("Apply should set 0644, got %v", fi.Mode().Perm())
	}
	if rb, err := h.Rollback(ctx, tr, pre); err != nil || !rb.Success {
		t.Fatalf("Rollback: %v %+v", err, rb)
	}
	fi, _ := os.Stat(file)
	got, _ := os.ReadFile(file)
	if fi.Mode().Perm() != 0o600 || string(got) != "# old\n" {
		t.Errorf("after rollback: mode %v content %q, want 0600 and the old content", fi.Mode().Perm(), got)
	}
}

// A pre-state recorded by an earlier release has no prior_mode. Rollback, over
// the shell and in agent mode alike, restores the content but cannot know the
// mode Apply replaced, so it reports a failed rollback rather than a clean
// one. A pre-state this release records carries the mode on either transport.
// @spec handler-cron-job
// @ac AC-07
func TestRollback_LegacyPreStateWithoutModeFails(t *testing.T) {
	t.Run("handler-cron-job/AC-07", func(t *testing.T) {})
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "kensa-test")
	if err := os.WriteFile(file, []byte("0 5 * * * root /bin/true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pre := &api.PreState{Mechanism: "cron_job", Capturable: true, Data: map[string]interface{}{
		"path": file, "file_existed": true, "prior_content": "# legacy\n"}}
	rb, err := cronjob.New().Rollback(ctx, shellOnly{local.New()}, pre)
	if err != nil {
		t.Fatal(err)
	}
	if rb.Success || rb.PartialRestore || !strings.Contains(rb.Detail, "mode is unknown") {
		t.Errorf("a legacy pre-state must fail, naming the unknown mode: %+v", rb)
	}
	if got, _ := os.ReadFile(file); string(got) != "# legacy\n" {
		t.Errorf("content not restored: %q", got)
	}
	if err := os.WriteFile(file, []byte("0 5 * * * root /bin/true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rb, err = cronjob.New().Rollback(ctx, local.New(), pre)
	if err != nil {
		t.Fatal(err)
	}
	if rb.Success || rb.PartialRestore || !strings.Contains(rb.Detail, "mode is unknown") {
		t.Errorf("in agent mode too, a legacy pre-state must fail, naming the unknown mode: %+v", rb)
	}
	if got, _ := os.ReadFile(file); string(got) != "# legacy\n" {
		t.Errorf("agent mode: content not restored: %q", got)
	}

	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	agentPre, err := cronjob.New().Capture(ctx, local.New(), cronParams(file))
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := agentPre.Data["prior_mode"].(string); m != "0600" {
		t.Errorf("an agent capture must record the mode as four octal digits; got %q", m)
	}
}
