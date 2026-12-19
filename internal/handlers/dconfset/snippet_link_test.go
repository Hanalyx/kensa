package dconfset_test

import (
	"context"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"os"
	"path/filepath"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/dconfset"
)

// A link at the snippet is refused before the profile is created: the profile
// is written first, so a refusal found only at the snippet's own write would
// leave a new profile behind.
// @spec handler-dconf-set
// @ac AC-11
func TestDirect_SymlinkedSnippetRefusesBeforeTheProfileIsCreated(t *testing.T) {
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
	db := filepath.Join(root, "db", "local.d")
	if err := os.MkdirAll(db, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "profile"), 0o755); err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(root, "profile", "local")
	snippet := filepath.Join(db, "00-screensaver")
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("unchanged\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	params := api.Params{"schema": "org/gnome/desktop/screensaver", "key": "lock-enabled", "value": "true",
		"file": "00-screensaver", "db": "local"}
	h := dconfset.New()
	if _, err := h.Capture(ctx, tr, params); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, snippet); err != nil {
		t.Fatal(err)
	}
	if res, err := h.Apply(ctx, tr, params, nil); err == nil && res.Success {
		t.Errorf("Apply must refuse; detail: %s", res.Detail)
	}
	if _, err := os.Lstat(profile); err == nil {
		t.Errorf("the profile %s was created before the refusal", profile)
	}
	if b, _ := os.ReadFile(outside); string(b) != "unchanged\n" {
		t.Errorf("the link's target was written: %q", b)
	}
}
