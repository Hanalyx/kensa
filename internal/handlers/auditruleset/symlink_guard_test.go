package auditruleset_test

import (
	"context"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/auditruleset"
)

// rooted runs every command under a real sh, through the shell path (it hides
// the local transport's fsatomic and kernel-IO methods), with
// /etc/audit/rules.d moved into a test directory, so the duplicate-rule scan
// and the writes both see the test's files.
type rooted struct {
	api.Transport
	to string
}

func (r rooted) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	return r.Transport.Run(ctx, strings.ReplaceAll(cmd, "/etc/audit/rules.d", r.to))
}

// stubAudit puts auditctl and augenrules on PATH so no test touches the
// host's audit configuration.
func stubAudit(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	for name, body := range map[string]string{
		"auditctl":   "case \"$1\" in -s) echo 'enabled 1' ;; *) echo 'No rules' ;; esac",
		"augenrules": "exit 0",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
}

// printf > path follows a link at the rules.d drop-in; a dangling one was
// captured as absent and "restored" by removing only the link. Capture,
// Apply and Rollback now refuse a link there over direct SSH.
// @spec handler-audit-rule-set
// @ac AC-08
func TestDirect_SymlinkedRuleFileIsRefused(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-08", func(t *testing.T) {})
	stubAudit(t)
	ctx := context.Background()
	dir := t.TempDir()
	file := filepath.Join(dir, "50-kensa.rules")
	target := filepath.Join(dir, "elsewhere.rules")
	params := api.Params{"persist_file": "/etc/audit/rules.d/50-kensa.rules", "rule": "-w /etc/kensa-test -p wa -k kensa", "persist_only": true}
	h := auditruleset.New()
	tr := rooted{Transport: local.New(), to: dir}

	// The same Apply succeeds on a plain file, so the refusal below is the
	// link's doing.
	if res, err := h.Apply(ctx, tr, params, nil); err != nil || !res.Success {
		t.Fatalf("Apply on a plain path: %v %+v", err, res)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}

	pre, err := h.Capture(ctx, tr, params)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, file); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Capture(ctx, tr, params); err == nil {
		t.Error("Capture of a dangling link must refuse")
	}
	if res, err := h.Apply(ctx, tr, params, nil); err == nil && res.Success {
		t.Errorf("Apply must refuse; detail: %s", res.Detail)
	}
	if _, err := os.Lstat(target); err == nil {
		t.Errorf("Apply wrote %s through the link", target)
	}
	// A live link: the duplicate scan can read it, so only the guard stops
	// Apply writing through it.
	if err := os.WriteFile(target, []byte("# other rules\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if res, err := h.Apply(ctx, tr, params, nil); err == nil && res.Success {
		t.Errorf("Apply through a live link must refuse; detail: %s", res.Detail)
	}
	if got, _ := os.ReadFile(target); string(got) != "# other rules\n" {
		t.Errorf("Apply wrote through the live link: %q", got)
	}
	if err := os.WriteFile(target, []byte("-w /etc/kensa-test -p wa -k kensa\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if rb, err := h.Rollback(ctx, tr, pre); err == nil && rb.Success {
		t.Errorf("Rollback through a link must refuse; detail: %s", rb.Detail)
	}
	if fi, err := os.Lstat(file); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link at %s must be left in place: %v", file, err)
	}
}
