package filecontent_test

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
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
)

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

// Capture records the numeric owner and group, and rollback chowns by them:
// stat prints UNKNOWN for an id with no name, and chown UNKNOWN failed after
// the content was written, leaving the owner and mode unrestored. A
// pre-state with only the name UNKNOWN is refused before any change.
// @spec handler-file-content
// @ac AC-10
func TestRollback_ChownsByCapturedIds(t *testing.T) {
	t.Run("handler-file-content/AC-10", func(t *testing.T) {})
	gid := otherGroup(t)
	uid := strconv.Itoa(os.Getuid())
	for _, tc := range []struct {
		name string
		tr   api.Transport
	}{{"agent", local.New()}, {"direct", direct()}} {
		t.Run(tc.name+"/capture", func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "target")
			if err := os.WriteFile(p, []byte("old\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			pre, err := filecontent.New().Capture(context.Background(), tc.tr, api.Params{"path": p, "content": "new\n"})
			if err != nil {
				t.Fatal(err)
			}
			if pre.Data["uid"] != uid || pre.Data["gid"] != strconv.Itoa(os.Getgid()) {
				t.Errorf("capture uid %v gid %v, want %s %d", pre.Data["uid"], pre.Data["gid"], uid, os.Getgid())
			}
		})
		t.Run(tc.name+"/unknown-names", func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "target")
			if err := os.WriteFile(p, []byte("applied\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			pre := &api.PreState{Mechanism: "file_content", Capturable: true, Data: map[string]interface{}{
				"path": p, "file_existed": true, "leaf_checked": true, "content": "original\n",
				"mode": "2755", "owner": "UNKNOWN", "group": "UNKNOWN", "uid": uid, "gid": strconv.Itoa(gid)}}
			rb, err := filecontent.New().Rollback(context.Background(), tc.tr, pre)
			if err != nil || !rb.Success {
				t.Fatalf("rollback: %v %+v", err, rb)
			}
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if g := int(fi.Sys().(*syscall.Stat_t).Gid); g != gid || fi.Mode()&(os.ModePerm|os.ModeSetgid) != 0o755|os.ModeSetgid {
				t.Errorf("after rollback mode %v gid %d, want 2755 gid %d", fi.Mode(), g, gid)
			}
		})
		t.Run(tc.name+"/names-only-unknown", func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "target")
			if err := os.WriteFile(p, []byte("applied\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			pre := &api.PreState{Mechanism: "file_content", Capturable: true, Data: map[string]interface{}{
				"path": p, "file_existed": true, "leaf_checked": true, "content": "original\n",
				"mode": "0644", "owner": "UNKNOWN", "group": "UNKNOWN"}}
			rb, err := filecontent.New().Rollback(context.Background(), tc.tr, pre)
			if err != nil || rb.Success || !strings.Contains(rb.Detail, "refused before any change") {
				t.Errorf("want a refusal before any change: %v %+v", err, rb)
			}
			if got, _ := os.ReadFile(p); string(got) != "applied\n" {
				t.Errorf("content changed to %q", got)
			}
		})
	}
}

// A pre-state from an earlier release records names only. When a name no
// longer resolves on the host, rollback refuses before writing anything,
// rather than writing the content and failing at the chown.
// @spec handler-file-content
// @ac AC-10
func TestRollback_NameThatNoLongerResolvesRefusesBeforeAnyChange(t *testing.T) {
	t.Run("handler-file-content/AC-10", func(t *testing.T) {})
	for _, tc := range []struct {
		name string
		tr   api.Transport
	}{{"agent", local.New()}, {"direct", direct()}} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "target")
			if err := os.WriteFile(p, []byte("applied\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			pre := &api.PreState{Mechanism: "file_content", Capturable: true, Data: map[string]interface{}{
				"path": p, "file_existed": true, "leaf_checked": true, "content": "original\n",
				"mode": "0644", "owner": "kensa-no-such-user-4321", "group": "kensa-no-such-group-4321"}}
			rb, err := filecontent.New().Rollback(context.Background(), tc.tr, pre)
			if err != nil || rb.Success || !strings.Contains(rb.Detail, "refused before any change") {
				t.Errorf("want a refusal before any change: %v %+v", err, rb)
			}
			fi, _ := os.Stat(p)
			if got, _ := os.ReadFile(p); string(got) != "applied\n" || fi.Mode().Perm() != 0o600 {
				t.Errorf("file changed: %q %v", got, fi.Mode())
			}
		})
	}
}
