package filepermissions_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handlers/filepermissions"
	"github.com/Hanalyx/kensa/internal/targetenv"
)

// chownTrap puts a chown on PATH that records each call in a log and fails,
// so a test sees whether rollback ran chown at all. The kernel clears a file
// capability on every chown, even one that changes nothing, so a mode-only
// restore must not run it.
func chownTrap(t *testing.T) string {
	t.Helper()
	bin, log := t.TempDir(), filepath.Join(t.TempDir(), "chown.log")
	script := fmt.Sprintf("#!/bin/sh\necho \"$@\" >> %s\necho 'chown called' >&2\nexit 1\n", log)
	if err := os.WriteFile(filepath.Join(bin, "chown"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	return log
}

func ids() (string, string) { return fmt.Sprint(os.Getuid()), fmt.Sprint(os.Getgid()) }

// A rollback whose captured owner and group equal the file's current ones runs
// no chown, single path and find, so a file capability survives it. When they
// differ, chown runs.
// @spec handler-file-permissions
// @ac AC-13
func TestRollback_UnchangedOwnerRunsNoChown(t *testing.T) {
	t.Run("handler-file-permissions/AC-13", func(t *testing.T) {})
	ctx := context.Background()
	owner, group := me(t)
	uid, gid := ids()
	dir := t.TempDir()
	file := filepath.Join(dir, "ping")
	if err := os.WriteFile(file, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	h := filepermissions.New()
	single := func(u, g string) *api.PreState {
		return &api.PreState{Mechanism: "file_permissions", Capturable: true, Data: map[string]interface{}{
			"path": file, "owner": owner, "group": group, "uid": u, "gid": g, "mode": "755"}}
	}
	find := func(u, g string) *api.PreState {
		return &api.PreState{Mechanism: "file_permissions", Capturable: true, Data: map[string]interface{}{
			"find_based": true, "find_paths": []interface{}{"/"}, "files": []interface{}{map[string]interface{}{
				"path": file, "owner": owner, "group": group, "uid": u, "gid": g, "mode": "755"}}}}
	}
	for name, pre := range map[string]func(string, string) *api.PreState{"single": single, "find": find} {
		t.Run(name, func(t *testing.T) {
			log := chownTrap(t)
			if err := os.Chmod(file, 0o700); err != nil {
				t.Fatal(err)
			}
			rb, err := h.Rollback(ctx, sh(), pre(uid, gid))
			if err != nil || !rb.Success {
				t.Fatalf("an unchanged owner must restore the mode without chown: %v %+v", err, rb)
			}
			if b, _ := os.ReadFile(log); len(b) > 0 {
				t.Errorf("chown ran with the owner unchanged: %s", b)
			}
			if fi, _ := os.Stat(file); fi.Mode().Perm() != 0o755 {
				t.Errorf("mode %v, want 0755", fi.Mode().Perm())
			}
			// Names only (no ids recorded): the same, compared by name.
			if rb, err := h.Rollback(ctx, sh(), pre("", "")); err != nil || !rb.Success {
				t.Fatalf("names-only pre-state with the owner unchanged: %v %+v", err, rb)
			}
			// A captured uid the file does not have, for any runner, root
			// included: chown must run.
			rb, err = h.Rollback(ctx, sh(), pre(strconv.Itoa(os.Getuid()+1), gid))
			if err != nil {
				t.Fatal(err)
			}
			if b, _ := os.ReadFile(log); !strings.Contains(string(b), file) || rb.Success {
				t.Errorf("a changed owner must run chown; log %q result %+v", b, rb)
			}
		})
	}
}
