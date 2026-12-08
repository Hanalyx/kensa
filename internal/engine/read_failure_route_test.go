package engine_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/store"
)

// resolutionReadFails is the store with LoadResolution failing, as a busy
// or broken read would.
type resolutionReadFails struct{ *store.SQLite }

func (resolutionReadFails) LoadResolution(context.Context, uuid.UUID) (*store.Resolution, error) {
	return nil, errors.New("injected: resolution read failed")
}

// withoutPanic runs fn and fails the test, instead of the binary, if it
// panics.
func withoutPanic(t *testing.T, what string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("%s panicked: %v", what, r)
		}
	}()
	fn()
}

// execSQL runs one statement against the fixture's store file.
func execSQL(t *testing.T, f *cancellationFixture, query string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", f.db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

// pendingOutcome records a run's own rollback_failed outcome on file 0
// with step 0 pending; recorded says whether the run recorded the step.
func pendingOutcome(t *testing.T, f *cancellationFixture, recorded bool) uuid.UUID {
	t.Helper()
	id := entryOn(t, f, 0, "by run\n", nil, false)
	var applied []api.StepResult
	if recorded {
		applied = []api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: false, Detail: "write failed"}}
	}
	runOutcome(t, f, id, api.StatusRollbackFailed, store.Resolution{Pending: []int{0}, Unrestorable: true, Residual: api.StatusRollbackFailed}, applied)
	return id
}

// New work and a plan beside a run's own pending outcome whose safety
// record cannot be read are refused without a decision: never a crash,
// and never the plain recover that skips a run's own outcome. A read that
// failed is named as retryable; a stored value that cannot be decoded is
// named as permanent, with the by-hand route.
//
// @spec recovery-replay
// @ac AC-32
func TestARouteThatCannotReadTheRecordRefusesWithoutDeciding(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-32")
	ctx := context.Background()
	for _, arm := range []struct {
		name    string
		breakIt func(*testing.T, *cancellationFixture, uuid.UUID) *engine.Engine
		want    []string
	}{
		{"an injected read error", func(t *testing.T, f *cancellationFixture, id uuid.UUID) *engine.Engine {
			registry := handler.NewRegistry()
			registry.Register(filecontent.New())
			return engine.New(engine.WithStore(resolutionReadFails{f.store}), engine.WithRegistry(registry))
		}, []string{"could not be read", "injected: resolution read failed", "nothing was decided"}},
		{"a malformed pending_json row", func(t *testing.T, f *cancellationFixture, id uuid.UUID) *engine.Engine {
			execSQL(t, f, `UPDATE transaction_resolution SET pending_json='[0,'`)
			return f.engine
		}, []string{"cannot be decoded", "by hand"}},
		{"a malformed deadman_legs_json row", func(t *testing.T, f *cancellationFixture, id uuid.UUID) *engine.Engine {
			execSQL(t, f, `UPDATE transaction_resolution SET deadman_legs_json='{bad'`)
			return f.engine
		}, []string{"cannot be decoded", "by hand"}},
		{"a malformed pre-state row", func(t *testing.T, f *cancellationFixture, id uuid.UUID) *engine.Engine {
			execSQL(t, f, `UPDATE pre_states SET state_json='{bad' WHERE transaction_id=?`, id.String())
			return f.engine
		}, []string{"cannot be decoded", "by hand"}},
	} {
		t.Run(arm.name, func(t *testing.T) {
			f := newCancellationFixture(t)
			id := pendingOutcome(t, f, true)
			e := arm.breakIt(t, f, id)
			check := func(what string, r *api.TransactionResult) {
				t.Helper()
				if r.Status != api.StatusErrored || !r.HostUnchanged || r.Error == nil {
					t.Fatalf("%s was not refused before any change: %+v %v", what, r, r.Error)
				}
				msg := r.Error.Error()
				for _, w := range arm.want {
					if !strings.Contains(msg, w) {
						t.Fatalf("%s's refusal does not name %q: %s", what, w, msg)
					}
				}
				if strings.Contains(msg, "plain kensa recover") {
					t.Fatalf("%s's refusal advises a plain recover, which skips a run's own outcome: %s", what, msg)
				}
				fileIs(t, f, 2, f.before[2])
			}
			withoutPanic(t, "Run", func() { check("new work", workOn(t, e, f)) })
			withoutPanic(t, "ExecutePlan", func() {
				rule := multiStepRule([]api.RemediationStep{{Mechanism: "file_content", Params: api.Params{"path": f.files[2], "content": "planned\n", "mode": "0600"}}})
				p, err := f.engine.PlanTransaction(ctx, f.transport, rule)
				if err != nil {
					t.Fatal(err)
				}
				p.HostID = f.txn.HostID
				r, err := e.ExecutePlan(ctx, f.transport, p)
				if err != nil {
					t.Fatalf("plan: %v", err)
				}
				check("the plan", r)
			})
		})
	}
}

// setIntent rewrites the journal entry's intent for id.
func setIntent(t *testing.T, f *cancellationFixture, id uuid.UUID, edit func([]api.Step) string) {
	t.Helper()
	entry, err := f.store.LoadJournalEntry(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, f, `UPDATE recover_journal SET intent_json=? WHERE txn_id=?`, edit(entry.Intent), id.String())
}

// A manual rollback of a run's own pending steps also needs the journal's
// intent to agree with the steps the run recorded, as recovery's check does,
// and a journal entry that cannot be decoded is permanent: both refuse
// before any change with the by-hand route, never "run it again".
//
// @spec recovery-replay
// @ac AC-29
func TestAManualRollbackRefusesAJournalItCannotAgreeWith(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-29")
	ctx := context.Background()
	registry := handler.NewRegistry()
	registry.Register(filecontent.New())
	registry.Register(&qualifiedFixture{filecontent.New()})
	for _, arm := range []struct {
		name     string
		recorded bool
		edit     func([]api.Step) string
		want     []string
	}{
		{"a journal step whose mechanism differs from the recorded step's", true, func(steps []api.Step) string {
			steps[0].Mechanism = "qualified_fixture"
			b, _ := json.Marshal(steps)
			return string(b)
		}, []string{"journal", "qualified_fixture", "by hand"}},
		{"a journal entry that cannot be decoded", false, func([]api.Step) string { return "{bad" }, []string{"cannot be decoded", "by hand"}},
	} {
		t.Run(arm.name, func(t *testing.T) {
			f := newCancellationFixture(t, engine.WithRegistry(registry))
			id := pendingOutcome(t, f, arm.recorded)
			setIntent(t, f, id, arm.edit)
			record, err := f.store.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			before, err := f.store.LoadResolution(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			sent := len(f.transport.runs)
			rb, err := f.engine.RollbackTransaction(ctx, f.transport, record)
			if err == nil || !strings.Contains(err.Error(), "refused before any change") || strings.Contains(err.Error(), "run it again") {
				t.Fatalf("the rollback was not refused as permanent: %+v %v", rb, err)
			}
			for _, w := range arm.want {
				if !strings.Contains(err.Error(), w) {
					t.Fatalf("the refusal does not name %q: %v", w, err)
				}
			}
			if got := f.transport.runs[sent:]; len(got) != 0 {
				t.Fatalf("the refused rollback sent commands to the host: %q", got)
			}
			fileIs(t, f, 0, "by run\n")
			if after, err := f.store.LoadResolution(ctx, id); err != nil || after.Resolved != before.Resolved || len(after.Pending) != len(before.Pending) {
				t.Fatalf("the refused rollback changed the safety record: %+v -> %+v %v", before, after, err)
			}
		})
	}
}

// A manual rollback whose own safety record cannot be decoded is refused
// before any change, as permanent, with the by-hand route.
//
// @spec recovery-replay
// @ac AC-29
func TestAManualRollbackRefusesARecordItCannotDecode(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-29")
	ctx := context.Background()
	f := newCancellationFixture(t)
	id := pendingOutcome(t, f, true)
	record, err := f.store.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, f, `UPDATE transaction_resolution SET pending_json='[0,' WHERE txn_id=?`, id.String())
	sent := len(f.transport.runs)
	var rb *api.RollbackResult
	withoutPanic(t, "RollbackTransaction", func() { rb, err = f.engine.RollbackTransaction(ctx, f.transport, record) })
	if err == nil || !strings.Contains(err.Error(), "refused before any change") ||
		!strings.Contains(err.Error(), "cannot be decoded") || !strings.Contains(err.Error(), "by hand") {
		t.Fatalf("the rollback was not refused as permanent: %+v %v", rb, err)
	}
	if got := f.transport.runs[sent:]; len(got) != 0 {
		t.Fatalf("the refused rollback sent commands to the host: %q", got)
	}
	fileIs(t, f, 0, "by run\n")
}
