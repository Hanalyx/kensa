package filepermissions_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/filepermissions"
	"github.com/Hanalyx/kensa/internal/store"
)

// afterRollback runs the production rollback, then changes the tree as
// another process might before the engine reads it back.
type afterRollback struct {
	*filepermissions.Handler
	change func()
}

func (h *afterRollback) Rollback(ctx context.Context, tr api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	rr, err := h.Handler.Rollback(ctx, tr, pre)
	h.change()
	return rr, err
}

// A find-based step's read-back is compared over the files it captured: a
// new file the find now matches is not a divergence, but a captured file
// left changed is, whether or not the change takes it out of the find's
// filter. Real shell, real find, real stat.
//
// @spec engine-transaction
// @ac AC-76
func TestAFindBasedReadBackIsComparedOverItsMembers(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name     string
		change   func(dir string)
		restored bool
	}{
		{"nothing else changes", func(string) {}, true},
		{"a new matching file appears", func(dir string) { writeFile(t, filepath.Join(dir, "c"), 0o666) }, true},
		{"a captured file is left changed out of the find's filter", func(dir string) {
			if err := os.Chmod(filepath.Join(dir, "a"), 0o664); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"a captured file is left changed within the find's filter", func(dir string) {
			if err := os.Chmod(filepath.Join(dir, "a"), 0o667); err != nil {
				t.Fatal(err)
			}
		}, false},
	}
	for _, c := range cases {
		t.Run("engine-transaction/AC-76/"+c.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "a"), 0o666)
			writeFile(t, filepath.Join(dir, "b"), 0o666)
			st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "kensa.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })
			reg := handler.NewRegistry()
			reg.Register(&afterRollback{Handler: filepermissions.New(), change: func() { c.change(dir) }})
			e := engine.New(engine.WithStore(st), engine.WithRegistry(reg), engine.WithForceValidateFail())
			txn := &api.Transaction{ID: uuid.New(), RuleID: "r", HostID: "h", Transactional: true,
				Steps: []api.Step{{Index: 0, Mechanism: "file_permissions", Params: api.Params{
					"find_paths": []interface{}{dir}, "find_type": "f", "find_args": "-perm /o+w", "mode": "o-w"}}}}
			r, err := e.Run(ctx, local.New(), txn, false)
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Steps) != 1 || !r.Steps[0].Success {
				t.Fatalf("the step did not apply: %+v err=%v", r.Steps, r.Error)
			}
			if c.restored && (r.Status != api.StatusRolledBack || !r.HostUnchanged) {
				t.Fatalf("status=%s unchanged=%v err=%v results=%+v, want rolled_back and true", r.Status, r.HostUnchanged, r.Error, r.RollbackResults)
			}
			if !c.restored && (r.Status != api.StatusRollbackFailed || r.HostUnchanged || len(r.RollbackResults) != 1 || r.RollbackResults[0].Success) {
				t.Fatalf("status=%s unchanged=%v results=%+v, want rollback_failed, false and a failed step", r.Status, r.HostUnchanged, r.RollbackResults)
			}
		})
	}
}

// beforeRollback changes the tree just before the production rollback runs,
// as another process might between the change and its rollback.
type beforeRollback struct {
	*filepermissions.Handler
	change func()
	// detail, when set, rewrites the rollback's Detail, as a damaged or
	// forged report would read.
	detail func(string) string
}

func (h *beforeRollback) Rollback(ctx context.Context, tr api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	h.change()
	rr, err := h.Handler.Rollback(ctx, tr, pre)
	if rr != nil && h.detail != nil {
		rr.Detail = h.detail(rr.Detail)
	}
	return rr, err
}

// runBeforeRollback runs a find-based o-w step over files a and b (both 0666)
// in dir with a forced validation failure, h changing the tree before the
// production rollback.
func runBeforeRollback(t *testing.T, dir string, h *beforeRollback) *api.TransactionResult {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "kensa.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	h.Handler = filepermissions.New()
	reg := handler.NewRegistry()
	reg.Register(h)
	e := engine.New(engine.WithStore(st), engine.WithRegistry(reg), engine.WithForceValidateFail())
	txn := &api.Transaction{ID: uuid.New(), RuleID: "r", HostID: "h", Transactional: true,
		Steps: []api.Step{{Index: 0, Mechanism: "file_permissions", Params: api.Params{
			"find_paths": []interface{}{dir}, "find_type": "f", "find_args": "-perm /o+w", "mode": "o-w"}}}}
	r, err := e.Run(ctx, local.New(), txn, false)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A member is not removed when its path now holds a symbolic link, and a
// removal is not accepted from a malformed report: both end rollback_failed.
// Real shell, real find, real stat.
//
// @spec engine-transaction
// @ac AC-76
func TestOnlyAReportedENOENTRemovalIsExcused(t *testing.T) {
	cases := []struct {
		name   string
		change func(dir string)
		detail func(string) string
	}{
		{"a member replaced by a symbolic link", func(dir string) {
			b := filepath.Join(dir, "b")
			if err := os.Remove(b); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(dir, "a"), b); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"a member replaced by a dangling symbolic link", func(dir string) {
			b := filepath.Join(dir, "b")
			if err := os.Remove(b); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(dir, "nowhere"), b); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"a removal reported in a malformed Detail", func(dir string) {
			if err := os.Remove(filepath.Join(dir, "b")); err != nil {
				t.Fatal(err)
			}
		}, func(d string) string { return strings.TrimSuffix(d, "]") }},
		{"a removal reported with a wrong count", func(dir string) {
			if err := os.Remove(filepath.Join(dir, "b")); err != nil {
				t.Fatal(err)
			}
		}, func(d string) string { return strings.Replace(d, "; 1 captured file(s)", "; 2 captured file(s)", 1) }},
	}
	for _, c := range cases {
		t.Run("engine-transaction/AC-76/"+c.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "a"), 0o666)
			writeFile(t, filepath.Join(dir, "b"), 0o666)
			r := runBeforeRollback(t, dir, &beforeRollback{change: func() { c.change(dir) }, detail: c.detail})
			if r.Status != api.StatusRollbackFailed || r.HostUnchanged || len(r.RollbackResults) != 1 || r.RollbackResults[0].Success {
				t.Fatalf("status=%s unchanged=%v results=%+v, want rollback_failed, false and a failed step", r.Status, r.HostUnchanged, r.RollbackResults)
			}
		})
	}
}

// A stat error other than ENOENT fails the restore: here the member's parent
// directory has been replaced by a regular file (ENOTDIR).
//
// @spec engine-transaction
// @ac AC-76
func TestAStatErrorOtherThanENOENTFailsTheRollback(t *testing.T) {
	t.Run("engine-transaction/AC-76/a parent replaced by a file (ENOTDIR) fails", func(t *testing.T) {
		dir := t.TempDir()
		sub := filepath.Join(dir, "sub")
		if err := os.Mkdir(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		member := filepath.Join(sub, "m")
		writeFile(t, member, 0o644)
		pre := &api.PreState{Mechanism: "file_permissions", Capturable: true, Data: map[string]interface{}{
			"find_based": true, "find_paths": []interface{}{dir},
			"files": []interface{}{map[string]interface{}{"path": member, "mode": "644"}},
		}}
		if err := os.RemoveAll(sub); err != nil {
			t.Fatal(err)
		}
		writeFile(t, sub, 0o644)
		rr, err := filepermissions.New().Rollback(context.Background(), local.New(), pre)
		if err != nil {
			t.Fatal(err)
		}
		if rr.Success || strings.Contains(rr.Detail, "removed since capture") || !strings.Contains(rr.Detail, "Not a directory") {
			t.Fatalf("Success=%v Detail=%q; want a failure naming the stat error, not a removal", rr.Success, rr.Detail)
		}
	})
}

// A captured member that no longer exists when the rollback runs is skipped
// without error and reported in the rollback's Detail as removed since
// capture, and the read-back accepts its absence because that rollback
// reported it: the step ends rolled_back. Real shell, real find, real stat.
//
// @spec engine-transaction
// @ac AC-76
func TestARemovedMemberIsSkippedAndReported(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a"), 0o666)
	writeFile(t, filepath.Join(dir, "b"), 0o666)
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "kensa.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	reg := handler.NewRegistry()
	reg.Register(&beforeRollback{Handler: filepermissions.New(), change: func() {
		if err := os.Remove(filepath.Join(dir, "b")); err != nil {
			t.Fatal(err)
		}
	}})
	e := engine.New(engine.WithStore(st), engine.WithRegistry(reg), engine.WithForceValidateFail())
	txn := &api.Transaction{ID: uuid.New(), RuleID: "r", HostID: "h", Transactional: true,
		Steps: []api.Step{{Index: 0, Mechanism: "file_permissions", Params: api.Params{
			"find_paths": []interface{}{dir}, "find_type": "f", "find_args": "-perm /o+w", "mode": "o-w"}}}}
	r, err := e.Run(ctx, local.New(), txn, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("engine-transaction/AC-76/the removed member is reported and the step is rolled back", func(t *testing.T) {
		if r.Status != api.StatusRolledBack || !r.HostUnchanged || len(r.RollbackResults) != 1 || !r.RollbackResults[0].Success {
			t.Fatalf("status=%s unchanged=%v results=%+v err=%v", r.Status, r.HostUnchanged, r.RollbackResults, r.Error)
		}
		d := r.RollbackResults[0].Detail
		removed := filepermissions.RemovedMembers(d)
		if len(removed) != 1 || !removed[filepath.Join(dir, "b")] || !strings.Contains(d, "1 captured file(s) no longer exist") {
			t.Fatalf("Detail %q does not report exactly b removed since capture", d)
		}
		if fi, err := os.Stat(filepath.Join(dir, "a")); err != nil || fi.Mode().Perm() != 0o666 {
			t.Fatalf("a was not restored: %v %v", fi, err)
		}
	})
}

// A restore that fails for any reason other than the member being gone
// still fails the rollback. Here the member exists but belongs to root, so
// an unprivileged chmod is refused (EPERM).
//
// @spec engine-transaction
// @ac AC-76
func TestARestoreErrorOtherThanRemovalStillFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may chmod a root-owned file; the EPERM case needs an unprivileged user")
	}
	t.Run("engine-transaction/AC-76/a non-ENOENT restore error fails the rollback", func(t *testing.T) {
		const p = "/etc/hostname"
		fi, err := os.Stat(p)
		if err != nil || fi.Sys() == nil {
			t.Skipf("no %s: %v", p, err)
		}
		mode := fmt.Sprintf("%o", fi.Mode().Perm())
		pre := &api.PreState{Mechanism: "file_permissions", Capturable: true, Data: map[string]interface{}{
			"find_based": true, "find_paths": []interface{}{"/etc"},
			"files": []interface{}{map[string]interface{}{"path": p, "mode": mode, "owner": "root", "uid": "0", "group": "root", "gid": "0"}},
		}}
		rr, err := filepermissions.New().Rollback(context.Background(), local.New(), pre)
		if err != nil {
			t.Fatal(err)
		}
		if rr.Success || strings.Contains(rr.Detail, "removed since capture") {
			t.Fatalf("Success=%v Detail=%q; want a failure that does not call the member removed", rr.Success, rr.Detail)
		}
	})
}

// The equivalence leaves out a captured member missing from the read-back
// only when the rollback's own Detail reports it removed since capture.
//
// @spec engine-transaction
// @ac AC-76
func TestTheRemovedMemberListIsTheOnlyExcuse(t *testing.T) {
	rec := func(path, mode string) map[string]interface{} {
		return map[string]interface{}{"path": path, "mode": mode, "owner": "root", "uid": "0", "group": "root", "gid": "0"}
	}
	pre := map[string]interface{}{"find_based": true, "find_paths": []interface{}{"/d"}, "files": []interface{}{rec("/d/a", "666"), rec("/d/b", "666")}}
	onlyA := map[string]interface{}{"find_based": true, "find_paths": []interface{}{"/d"}, "files": []interface{}{rec("/d/a", "666")}}
	bChanged := map[string]interface{}{"find_based": true, "find_paths": []interface{}{"/d"}, "files": []interface{}{rec("/d/a", "666"), rec("/d/b", "667")}}
	listed := func(paths ...string) string {
		b, _ := json.Marshal(paths)
		return "file_permissions: restored 1 file(s) to captured pre-state; 1 captured file(s) no longer exist and had nothing to restore, removed since capture: " + string(b)
	}
	same := func(p, q map[string]interface{}, detail string) bool {
		a, b := filepermissions.Equivalent(p, q, detail)
		ja, _ := json.Marshal(a)
		jb, _ := json.Marshal(b)
		return string(ja) == string(jb)
	}
	cases := []struct {
		name   string
		post   map[string]interface{}
		detail string
		want   bool
	}{
		{"b missing, reported removed", onlyA, listed("/d/b"), true},
		{"b missing, no Detail", onlyA, "", false},
		{"b missing, another path reported", onlyA, listed("/d/c"), false},
		{"b missing, an undecodable list", onlyA, "removed since capture: [\"/d/b\"", false},
		{"b reported removed but read back changed", bChanged, listed("/d/b"), false},
		{"b reported, followed by an engine annotation", onlyA, listed("/d/b") + " [post-state: matches pre-state]", true},
		{"b reported, followed by other text", onlyA, listed("/d/b") + "x", false},
		{"b reported twice", onlyA, listed("/d/b") + "; " + listed("/d/b"), false},
		{"b reported under another sentence", onlyA, "file_permissions: removed since capture: [\"/d/b\"]", false},
		{"b reported with a duplicate", onlyA, strings.Replace(listed("/d/b", "/d/b"), "; 1 captured", "; 2 captured", 1), false},
		{"b and a path that was never captured", onlyA, strings.Replace(listed("/d/b", "/etc/x"), "; 1 captured", "; 2 captured", 1), false},
	}
	for _, c := range cases {
		t.Run("engine-transaction/AC-76/"+c.name, func(t *testing.T) {
			if got := same(pre, c.post, c.detail); got != c.want {
				t.Fatalf("equivalent=%v, want %v", got, c.want)
			}
		})
	}
}
