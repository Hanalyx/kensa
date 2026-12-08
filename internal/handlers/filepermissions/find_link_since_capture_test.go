package filepermissions_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handlers/filepermissions"
)

// A captured member that has become a link to a file outside the find root
// refuses Apply before any chown or chmod: the apply's chown and chmod name
// every member in one command and would follow the link.
// @spec handler-file-permissions
// @ac AC-09
func TestFindApply_MemberNowALinkRefusesBeforeAnyChange(t *testing.T) {
	t.Run("handler-file-permissions/AC-09", func(t *testing.T) {})
	ctx := context.Background()
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.conf"), filepath.Join(dir, "b.conf")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o644); err != nil {
		t.Fatal(err)
	}
	params := api.Params{"find_paths": []interface{}{dir}, "find_type": "f", "mode": "0600"}
	h := filepermissions.New()
	pre, err := h.Capture(ctx, sh(), params)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(b); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, b); err != nil {
		t.Fatal(err)
	}
	res, err := h.Apply(ctx, sh(), params, pre)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.Success {
		t.Errorf("Apply must refuse a member that is now a link; detail: %s", res.Detail)
	}
	if got := perm(t, outside); got != 0o644 {
		t.Errorf("the link's target outside the root is %o, want 644 unchanged", got)
	}
	if got := perm(t, a); got != 0o644 {
		t.Errorf("the other member is %o, want 644: the refusal must come before any chmod", got)
	}
}

// Every member is checked before the first is restored: with the second member
// now a link, the first is not restored either.
// @spec handler-file-permissions
// @ac AC-09
func TestFindRollback_LinkedSecondMemberRefusesBeforeTheFirstIsRestored(t *testing.T) {
	t.Run("handler-file-permissions/AC-09", func(t *testing.T) {})
	owner, group := me(t)
	first := filepath.Join(t.TempDir(), "first")
	if err := os.WriteFile(first, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(first, 0o600); err != nil {
		t.Fatal(err)
	}
	link, real := linked(t)
	pre := &api.PreState{Mechanism: "file_permissions", Capturable: true, Data: map[string]interface{}{
		"find_based": true, "find_paths": []interface{}{"/"},
		"files": []interface{}{
			map[string]interface{}{"path": first, "mode": "0644", "owner": owner, "uid": "", "group": group, "gid": ""},
			map[string]interface{}{"path": link, "mode": "0777", "owner": owner, "uid": "", "group": group, "gid": ""},
		},
	}}
	res, err := filepermissions.New().Rollback(context.Background(), sh(), pre)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if res.Success {
		t.Errorf("Rollback must refuse; detail: %s", res.Detail)
	}
	if got := perm(t, first); got != 0o600 {
		t.Errorf("the first member was restored to %o before the refusal; want 600 unchanged", got)
	}
	if got := perm(t, real); got != 0o600 {
		t.Errorf("the link's target is %o, want 600 unchanged", got)
	}
}
