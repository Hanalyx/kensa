package filepermissions_test

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/filepermissions"
)

// otherGroup returns a supplementary group of the test user, so an
// unprivileged chown can change a file's group for real.
func otherGroup(t *testing.T) int {
	t.Helper()
	gs, err := os.Getgroups()
	if err != nil {
		t.Skip(err)
	}
	for _, g := range gs {
		if g != os.Getgid() {
			return g
		}
	}
	t.Skip("the test user has no supplementary group")
	return 0
}

func statOf(t *testing.T, p string) (os.FileMode, int) {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode(), int(fi.Sys().(*syscall.Stat_t).Gid)
}

// stat prints UNKNOWN for an id with no name. Rollback chowns by the captured
// numeric ids, so a file whose owner or group has no name gets its owner and
// then its mode back; chown UNKNOWN failed and left the mode unrestored.
// Single path and find, over a real shell and a real chown.
// @spec handler-file-permissions
// @ac AC-16
func TestRollback_ChownsByCapturedIdsWhenTheNameIsUnknown(t *testing.T) {
	t.Run("handler-file-permissions/AC-16", func(t *testing.T) {})
	gid := otherGroup(t)
	uid := strconv.Itoa(os.Getuid())
	for _, find := range []bool{false, true} {
		name := map[bool]string{false: "single", true: "find"}[find]
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "target")
			if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
				t.Fatal(err)
			}
			rec := map[string]interface{}{"path": p, "mode": "2755",
				"owner": "UNKNOWN", "uid": uid, "group": "UNKNOWN", "gid": strconv.Itoa(gid)}
			data := rec
			if find {
				data = map[string]interface{}{"find_based": true, "find_paths": []interface{}{"/"}, "files": []interface{}{rec}}
			}
			pre := &api.PreState{Mechanism: "file_permissions", Capturable: true, Data: data}
			rb, err := filepermissions.New().Rollback(context.Background(), local.New(), pre)
			if err != nil || !rb.Success {
				t.Fatalf("rollback: %v %+v", err, rb)
			}
			mode, g := statOf(t, p)
			if g != gid || mode&(os.ModePerm|os.ModeSetgid) != 0o755|os.ModeSetgid {
				t.Errorf("after rollback mode %v gid %d, want 2755 gid %d", mode, g, gid)
			}
		})
	}
}

// A pre-state with only a name, and that name UNKNOWN, cannot be put back:
// the rollback refuses before changing any member.
// @spec handler-file-permissions
// @ac AC-16
func TestFindRollback_UnknownNameWithoutIdsRefusesBeforeAnyChange(t *testing.T) {
	t.Run("handler-file-permissions/AC-16", func(t *testing.T) {})
	dir := t.TempDir()
	first, second := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, p := range []string{first, second} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pre := &api.PreState{Mechanism: "file_permissions", Capturable: true, Data: map[string]interface{}{
		"find_based": true, "find_paths": []interface{}{"/"}, "files": []interface{}{
			map[string]interface{}{"path": first, "mode": "644"},
			map[string]interface{}{"path": second, "mode": "644", "owner": "UNKNOWN", "group": "UNKNOWN"},
		}}}
	rb, err := filepermissions.New().Rollback(context.Background(), local.New(), pre)
	if err != nil {
		t.Fatal(err)
	}
	if rb.Success || !strings.Contains(rb.Detail, "refused before any change") {
		t.Errorf("want a refusal before any change: %+v", rb)
	}
	for _, p := range []string{first, second} {
		if m, _ := statOf(t, p); m.Perm() != 0o600 {
			t.Errorf("%s changed to %v", p, m)
		}
	}
	single := &api.PreState{Mechanism: "file_permissions", Capturable: true, Data: map[string]interface{}{
		"path": first, "mode": "644", "owner": "UNKNOWN", "group": "root"}}
	rb, err = filepermissions.New().Rollback(context.Background(), local.New(), single)
	if err != nil || rb.Success || !strings.Contains(rb.Detail, "refused before any change") {
		t.Errorf("single path: want a refusal before any change: %v %+v", err, rb)
	}
	if m, _ := statOf(t, first); m.Perm() != 0o600 {
		t.Errorf("single path changed to %v", m)
	}
}

// A names-only pre-state whose name no longer resolves refuses before any
// change, single path and find.
// @spec handler-file-permissions
// @ac AC-16
func TestRollback_NameThatNoLongerResolvesRefusesBeforeAnyChange(t *testing.T) {
	t.Run("handler-file-permissions/AC-16", func(t *testing.T) {})
	dir := t.TempDir()
	first, second := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, p := range []string{first, second} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gone := map[string]interface{}{"path": second, "mode": "644", "owner": "kensa-no-such-user-4321", "group": "kensa-no-such-group-4321"}
	for name, data := range map[string]map[string]interface{}{
		"single": {"path": first, "mode": "644", "owner": "kensa-no-such-user-4321", "group": "kensa-no-such-group-4321"},
		"find": {"find_based": true, "find_paths": []interface{}{dir}, "files": []interface{}{
			map[string]interface{}{"path": first, "mode": "644"}, gone}},
	} {
		t.Run(name, func(t *testing.T) {
			pre := &api.PreState{Mechanism: "file_permissions", Capturable: true, Data: data}
			rb, err := filepermissions.New().Rollback(context.Background(), local.New(), pre)
			if err != nil || rb.Success || !strings.Contains(rb.Detail, "refused before any change") {
				t.Errorf("want a refusal before any change: %v %+v", err, rb)
			}
			for _, p := range []string{first, second} {
				if m, _ := statOf(t, p); m.Perm() != 0o600 {
					t.Errorf("%s changed to %v", p, m)
				}
			}
		})
	}
}
