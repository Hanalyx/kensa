package dconfset_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/dconfset"
	"github.com/Hanalyx/kensa/internal/targetenv"
)

// rooted runs every command under a real sh, through the shell path, with
// /etc/dconf/ moved into a test directory.
type rooted struct {
	api.Transport
	to string
}

func (r rooted) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	return r.Transport.Run(ctx, strings.ReplaceAll(cmd, "/etc/dconf/", r.to+"/"))
}

// A link at the lock file is refused before the profile or the snippet is
// written, and a rollback refuses it before restoring the snippet: a refusal
// part way through would leave the host changed.
// @spec handler-dconf-set
// @ac AC-11
func TestDirect_SymlinkedLockRefusesBeforeAnyWrite(t *testing.T) {
	t.Run("handler-dconf-set/AC-11", func(t *testing.T) {})
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "dconf"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	ctx := context.Background()
	root := t.TempDir()
	tr := rooted{Transport: local.New(), to: root}
	locks := filepath.Join(root, "db", "local.d", "locks")
	if err := os.MkdirAll(locks, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "profile"), 0o755); err != nil {
		t.Fatal(err)
	}
	snippet := filepath.Join(root, "db", "local.d", "00-screensaver")
	lock := filepath.Join(locks, "00-screensaver")
	profile := filepath.Join(root, "profile", "local")
	params := api.Params{"schema": "org/gnome/desktop/screensaver", "key": "lock-enabled", "value": "true",
		"file": "00-screensaver", "db": "local", "lock": true}
	h := dconfset.New()

	pre, err := h.Capture(ctx, tr, params)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "elsewhere"), lock); err != nil {
		t.Fatal(err)
	}
	if res, err := h.Apply(ctx, tr, params, nil); err == nil && res.Success {
		t.Errorf("Apply must refuse; detail: %s", res.Detail)
	}
	for _, p := range []string{snippet, profile, filepath.Join(root, "elsewhere")} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s was written before the refusal", p)
		}
	}

	if err := os.WriteFile(snippet, []byte("[org/gnome/desktop/screensaver]\nlock-enabled=true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rb, err := h.Rollback(ctx, tr, pre); err == nil && rb.Success {
		t.Errorf("Rollback must refuse; detail: %s", rb.Detail)
	}
	if _, err := os.Stat(snippet); err != nil {
		t.Errorf("the snippet was removed before the refusal: %v", err)
	}
	if fi, err := os.Lstat(lock); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link at %s must be left in place: %v", lock, err)
	}
}

// In agent mode a rollback checks the lock and the snippet for a symbolic link
// before restoring either: the lock is restored first, so a link found at the
// snippet afterwards would leave the lock restored behind a plain failure.
// @spec handler-dconf-set
// @ac AC-12
func TestAgent_RollbackRefusesALinkedSnippetBeforeRestoringTheLock(t *testing.T) {
	t.Run("handler-dconf-set/AC-12", func(t *testing.T) {})
	dir := t.TempDir()
	lock := filepath.Join(dir, "lock")
	snippet := filepath.Join(dir, "snippet")
	elsewhere := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(lock, []byte("applied-lock\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(elsewhere, []byte("someone else's file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, snippet); err != nil {
		t.Fatal(err)
	}
	pre := &api.PreState{Mechanism: "dconf_set", Capturable: true, Data: map[string]interface{}{
		"file_path": snippet, "prior_content": "old-snippet\n", "file_existed": true,
		"lock_path": lock, "lock_content": "old-lock\n", "lock_existed": true}}
	rb, err := dconfset.New().Rollback(context.Background(), local.New(), pre)
	if err == nil && rb.Success {
		t.Fatalf("the rollback must refuse: %s", rb.Detail)
	}
	if got, _ := os.ReadFile(lock); string(got) != "applied-lock\n" {
		t.Errorf("the lock was restored before the refusal: %q", got)
	}
	if got, _ := os.ReadFile(elsewhere); string(got) != "someone else's file\n" {
		t.Errorf("the link's target was written: %q", got)
	}
}
