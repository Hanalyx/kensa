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
		{"a journal entry whose cursor cannot be converted", func(t *testing.T, f *cancellationFixture, id uuid.UUID) *engine.Engine {
			execSQL(t, f, `UPDATE recover_journal SET cursor='x' WHERE txn_id=?`, id.String())
			return f.engine
		}, []string{"cannot be decoded", "restore them by hand", "may still be armed"}},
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
		update   string
		want     []string
	}{
		{"a journal step whose mechanism differs from the recorded step's", true, func(steps []api.Step) string {
			steps[0].Mechanism = "qualified_fixture"
			b, _ := json.Marshal(steps)
			return string(b)
		}, "", []string{"journal", "qualified_fixture", "by hand", "may still be armed"}},
		{"a journal entry that cannot be decoded", false, func([]api.Step) string { return "{bad" }, "", []string{"cannot be decoded", "by hand", "may still be armed"}},
		{"a journal entry whose cursor cannot be converted", true, nil, `UPDATE recover_journal SET cursor='x' WHERE txn_id=?`, []string{"cannot be decoded", "by hand", "may still be armed"}},
	} {
		t.Run(arm.name, func(t *testing.T) {
			f := newCancellationFixture(t, engine.WithRegistry(registry))
			id := pendingOutcome(t, f, arm.recorded)
			if arm.edit != nil {
				setIntent(t, f, id, arm.edit)
			} else {
				execSQL(t, f, arm.update, id.String())
			}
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

// The plain recover new work names for an interrupted entry whose stored
// record cannot be decoded reports the fault as undecodable (an error for an
// intent, a finding for a pre-state), which the CLI prints with the by-hand
// route (TestARouteForACorruptedRecordEndsAtRestoringByHand and
// TestARecoveryRefusalThatCannotBeDecodedPrintsTheByHandRoute), and sends
// nothing to the host.
//
// @spec recovery-replay
// @ac AC-32
func TestTheRecoveryARouteNamesForACorruptedEntryReportsItUndecodable(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-32")
	ctx := context.Background()
	for _, arm := range []struct {
		name, update string
	}{
		{"an open entry whose intent cannot be decoded", `UPDATE recover_journal SET intent_json='{bad' WHERE txn_id=?`},
		{"an open entry whose pre-state cannot be decoded", `UPDATE pre_states SET state_json='{bad' WHERE transaction_id=?`},
	} {
		t.Run(arm.name, func(t *testing.T) {
			f := newCancellationFixture(t)
			id := entryOn(t, f, 0, "by entry\n", nil, false)
			execSQL(t, f, arm.update, id.String())
			r := workOn(t, f.engine, f)
			if r.Status != api.StatusErrored || r.Error == nil || !strings.Contains(r.Error.Error(), "plain kensa recover") {
				t.Fatalf("new work did not name the recovery: %+v %v", r, r.Error)
			}
			sent := len(f.transport.runs)
			report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
			switch {
			case err != nil:
				if !errors.Is(err, store.ErrUndecodable) {
					t.Fatalf("the recovery failed, but not as undecodable: %v", err)
				}
			case len(report.Refusals) == 1 && len(report.Refusals[0].Findings) > 0 && strings.Contains(report.Refusals[0].Findings[0].Detail, "cannot be decoded"):
			default:
				t.Fatalf("the recovery did not report the record as undecodable: %+v %v", report, err)
			}
			if got := f.transport.runs[sent:]; len(got) != 0 {
				t.Fatalf("the recovery sent commands to the host: %q", got)
			}
			fileIs(t, f, 0, "by entry\n")
		})
	}
}

// The rollback of a finished transaction whose safety record cannot be
// decoded is refused with a route that does not claim the transaction holds
// its host, and new work on the host is admitted.
//
// @spec recovery-replay
// @ac AC-29
func TestTheRollbackOfAFinishedTransactionWithAnUndecodableRecordDoesNotClaimItHoldsTheHost(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-29")
	ctx := context.Background()
	f := newCancellationFixture(t)
	id := entryOn(t, f, 0, "by run\n", nil, false)
	runOutcome(t, f, id, api.StatusRollbackFailed, store.Resolution{Resolved: true, Residual: api.StatusRollbackFailed}, nil)
	record, err := f.store.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, f, `UPDATE transaction_resolution SET deadman_fires_at='abc' WHERE txn_id=?`, id.String())
	sent := len(f.transport.runs)
	_, err = f.engine.RollbackTransaction(ctx, f.transport, record)
	if err == nil || !strings.Contains(err.Error(), "refused before any change") || !strings.Contains(err.Error(), "if it is unfinished") ||
		strings.Contains(err.Error(), "so this store keeps refusing new work on the host") {
		t.Fatalf("the refusal does not give the finished-transaction route: %v", err)
	}
	if got := f.transport.runs[sent:]; len(got) != 0 {
		t.Fatalf("the refused rollback sent commands to the host: %q", got)
	}
	if r := workOn(t, f.engine, f); r.Status != api.StatusCommitted {
		t.Fatalf("new work beside a finished transaction was not admitted: %+v %v", r, r.Error)
	}
}
