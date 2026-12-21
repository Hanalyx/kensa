package engine_test

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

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

type lostAbsentRollbackCompletion struct {
	*configset.Handler
	lost bool
}

func (h *lostAbsentRollbackCompletion) Rollback(ctx context.Context, tr api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	r, err := h.Handler.Rollback(ctx, tr, pre)
	if err == nil && r != nil && r.Success && !h.lost {
		h.lost = true
		r.Success = false
		r.Detail = "fixture lost the first inverse completion"
	}
	return r, err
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

// @spec recovery-replay
// @ac AC-21
func TestConfigSetAbsentInverseCompletesOnRecoveryReplay(t *testing.T) {
	f := newCancellationFixture(t)
	path := f.files[0]
	const before = "# no setting\n"
	if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	f.txn.Steps = []api.Step{{Index: 0, Mechanism: "config_set", Params: api.Params{"path": path, "key": "umask", "value": "077", "separator": " "}}}
	configHandler := configset.New()
	pre, err := configHandler.Capture(t.Context(), f.transport, f.txn.Steps[0].Params)
	if err != nil {
		t.Fatal(err)
	}
	pre.StepIndex = 0
	entry := api.JournalEntry{
		TargetIdentity: engine.FakeObservedIdentity(engine.FakeTargetIdentity),
		TxnID:          f.txn.ID, HostID: f.txn.HostID, RuleID: f.txn.RuleID,
		Transactional: true, Phase: "applying", Cursor: 0,
		Intent: f.txn.Steps, CreatedAt: time.Now().UTC(),
	}
	if err := f.store.PrepareTransaction(t.Context(), entry, []api.PreState{*pre}); err != nil {
		t.Fatal(err)
	}
	if applied, err := configHandler.Apply(t.Context(), f.transport, f.txn.Steps[0].Params, pre); err != nil || !applied.Success {
		t.Fatalf("apply: %+v %v", applied, err)
	}

	firstRegistry := handler.NewRegistry()
	firstRegistry.Register(&lostAbsentRollbackCompletion{Handler: configHandler})
	f.engine = engine.New(engine.WithRegistry(firstRegistry), engine.WithStore(f.store))
	firstReport, err := f.engine.RecoverReport(t.Context(), f.transport, f.txn.HostID)
	if err != nil || len(firstReport.Results) != 1 {
		t.Fatalf("lost completion recovery: %+v %v", firstReport, err)
	}
	first := firstReport.Results[0]
	if first.Status != api.StatusRollbackFailed || string(mustRead(t, path)) != before {
		t.Fatalf("lost completion fixture: status=%s bytes=%q results=%+v", first.Status, mustRead(t, path), first.RollbackResults)
	}
	marker := loadMarker(t, f)
	if marker.Resolved || len(marker.Pending) != 1 || marker.Pending[0] != 0 {
		t.Fatalf("lost completion marker: %+v", marker)
	}

	replayRegistry := handler.NewRegistry()
	replayRegistry.Register(configset.New())
	f.engine = engine.New(engine.WithRegistry(replayRegistry), engine.WithStore(f.store))
	report, err := f.engine.RecoverReport(t.Context(), f.transport, f.txn.HostID)
	if err != nil || len(report.Results) != 1 {
		t.Fatalf("recovery replay: %+v %v", report, err)
	}
	recovered := report.Results[0]
	if recovered.Status != api.StatusRolledBack || !recovered.HostUnchanged || recovered.Error != nil || string(mustRead(t, path)) != before {
		t.Fatalf("recovery result: status=%s unchanged=%v error=%v bytes=%q rollbacks=%+v", recovered.Status, recovered.HostUnchanged, recovered.Error, mustRead(t, path), recovered.RollbackResults)
	}
	if marker = loadMarker(t, f); !marker.Resolved || len(marker.Pending) != 0 {
		t.Fatalf("recovered marker: %+v", marker)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
