package filecontent_test

import (
	"context"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"os"
	"os/user"
	"path/filepath"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
)

// Rollback sets the owner before the mode (2755 and 4755): chown clears setuid,
// and setgid on a group-executable file, even when it changes nothing, so a 2755 file restored with chmod first came
// back 0755 while the rollback reported success. Both transports, with the
// real chown to the test user's own owner and group.
// @spec handler-file-content
// @ac AC-09
func TestRollback_SetidFileKeepsItsModeAfterTheChown(t *testing.T) {
	t.Run("handler-file-content/AC-09", func(t *testing.T) {})
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	g, err := user.LookupGroupId(u.Gid)
	if err != nil {
		t.Skip(err)
	}
	for _, tc := range []struct {
		name string
		tr   api.Transport
		mode string
		want os.FileMode
	}{
		{"agent/2755", local.New(), "2755", 0o755 | os.ModeSetgid},
		{"direct/2755", direct(), "2755", 0o755 | os.ModeSetgid},
		{"agent/4755", local.New(), "4755", 0o755 | os.ModeSetuid},
		{"direct/4755", direct(), "4755", 0o755 | os.ModeSetuid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "setgid-target")
			if err := os.WriteFile(path, []byte("applied\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			pre := &api.PreState{Mechanism: "file_content", Capturable: true, Data: map[string]interface{}{
				"path": path, "file_existed": true, "leaf_checked": true, "content": "original\n",
				"mode": tc.mode, "owner": u.Username, "group": g.Name}}
			rb, err := filecontent.New().Rollback(context.Background(), tc.tr, pre)
			if err != nil || !rb.Success {
				t.Fatalf("rollback: %v %+v", err, rb)
			}
			fi, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := fi.Mode() & (os.ModePerm | os.ModeSetgid | os.ModeSetuid); got != tc.want {
				t.Errorf("mode after rollback %v, want %s", fi.Mode(), tc.mode)
			}
		})
	}
}

// When the owner, mode or label cannot be restored after the content was
// written, the rollback failed: PartialRestore would say the primary state
// was restored, and it was not.
// @spec handler-file-content
// @ac AC-09
func TestAgentRollback_AttributeFailureIsAFailedRollback(t *testing.T) {
	t.Run("handler-file-content/AC-09", func(t *testing.T) {})
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "chown"), []byte("#!/bin/sh\necho 'chown: forced failure' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	path := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(path, []byte("applied\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pre := &api.PreState{Mechanism: "file_content", Capturable: true, Data: map[string]interface{}{
		"path": path, "file_existed": true, "leaf_checked": true, "content": "original\n",
		"mode": "0644", "owner": "root", "group": "root"}}
	rb, err := filecontent.New().Rollback(context.Background(), local.New(), pre)
	if err != nil {
		t.Fatal(err)
	}
	if rb.Success || rb.PartialRestore {
		t.Errorf("want Success and PartialRestore false: %+v", rb)
	}
}
