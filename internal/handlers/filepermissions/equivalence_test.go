package filepermissions_test

import (
	"context"
	"os"
	"path/filepath"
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
// left changed or gone is. Real shell, real find, real stat.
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
		{"a captured file is left changed", func(dir string) {
			if err := os.Chmod(filepath.Join(dir, "a"), 0o664); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"a captured file is gone", func(dir string) {
			if err := os.Remove(filepath.Join(dir, "b")); err != nil {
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
