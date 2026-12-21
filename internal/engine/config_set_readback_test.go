package engine_test

import (
	"context"
	"os"
	"slices"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/configset"
)

// Simulate a rollback which restores the first occurrence but loses the
// second branch's value. The handler still reports success.
type wrongSecondLine struct {
	*configset.Handler
	path string
}

func (h *wrongSecondLine) Rollback(ctx context.Context, tr api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	r, err := h.Handler.Rollback(ctx, tr, pre)
	if err == nil && r != nil && r.Success {
		err = os.WriteFile(h.path, []byte("    umask 002\n# other branch\n    umask 002\n"), 0600)
	}
	return r, err
}

// @spec engine-transaction
// @ac AC-67
func TestConfigSetReadsBackEveryOccurrence(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrong bool
	}{
		{"restored", false},
		{"second value differs", true},
	} {
		t.Run("engine-transaction/AC-67/"+tc.name, func(t *testing.T) {
			f := newCancellationFixture(t)
			path := f.files[0]
			const before = "    umask 002\n# other branch\n    umask 022\n"
			if err := os.WriteFile(path, []byte(before), 0600); err != nil {
				t.Fatal(err)
			}
			reg := handler.NewRegistry()
			if tc.wrong {
				reg.Register(&wrongSecondLine{configset.New(), path})
			} else {
				reg.Register(configset.New())
			}
			f.engine = engine.New(engine.WithRegistry(reg), engine.WithStore(f.store), engine.WithForceValidateFail())
			f.txn.Steps = []api.Step{{Index: 0, Mechanism: "config_set", Params: api.Params{"path": path, "key": "umask", "value": "077"}}}
			r := f.run(t.Context(), t, local.New())
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			m := loadMarker(t, f)
			if tc.wrong {
				if string(got) != "    umask 002\n# other branch\n    umask 002\n" ||
					r.Status != api.StatusRollbackFailed || r.HostUnchanged || m.Resolved ||
					len(m.Pending) != 1 || m.Pending[0] != 0 ||
					len(r.RollbackResults) != 1 || r.RollbackResults[0].Success {
					t.Fatalf("changed second occurrence: bytes=%q status=%s marker=%+v results=%+v", got, r.Status, m, r.RollbackResults)
				}
			} else if string(got) != before || r.Status != api.StatusRolledBack || !r.HostUnchanged || !m.Resolved {
				t.Fatalf("restored: bytes=%q status=%s marker=%+v error=%v", got, r.Status, m, r.Error)
			}
		})
	}
}

func TestConfigSetWrittenScopeExcludesCapturedLines(t *testing.T) {
	paths, _ := engine.WrittenScopeOf("config_set", map[string]any{
		"file": "/etc/example.conf", "key": "/mount", "prior_line": "/mount first", "prior_lines": []any{"/mount first", "/mount second"},
	})
	slices.Sort(paths)
	if !slices.Equal(paths, []string{"/etc/example.conf", "/mount"}) {
		t.Fatalf("written paths: %q", paths)
	}
}
