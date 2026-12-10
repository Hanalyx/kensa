package engine

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// noResult is a rollback handler that returns no result and no error.
type noResult struct{ *FakeHandler }

func (noResult) Rollback(context.Context, api.Transport, *api.PreState) (*api.RollbackResult, error) {
	return nil, nil
}

// A rollback handler that returns no result and no error has not shown
// that it restored anything: the step is failed, not restored, in a manual
// rollback and in the rollback after a failed Apply.
//
// @spec engine-transaction
// @ac AC-58
func TestARollbackWithNoResultIsFailed(t *testing.T) {
	t.Run("engine-transaction/AC-58", func(t *testing.T) {})
	f := newGateFixture(t, "fake_fail")
	silent := noResult{&FakeHandler{HandlerName: "fake_silent", IsCapturable: true}}
	f.e.registry.Register(silent)
	f.handlers["fake_fail"].ApplyResult = &api.StepResult{Success: false, Detail: "apply failed"}

	t.Run("manual", func(t *testing.T) {
		rec := f.commit(t, "web1", "fake_silent")
		res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), rec)
		if err != nil {
			t.Fatal(err)
		}
		if res.Success {
			t.Errorf("a rollback with no result was reported restored: %+v", res)
		}
		if got := f.status(t, rec.ID); got == string(api.StatusRolledBack) {
			t.Errorf("a rollback with no result was recorded %s", got)
		}
	})
	t.Run("after a failed Apply", func(t *testing.T) {
		txn := &api.Transaction{ID: uuid.New(), HostID: "web2", RuleID: "rule-inline", Transactional: true, StartedAt: time.Now().UTC(),
			Steps: []api.Step{{Index: 0, Mechanism: "fake_silent"}, {Index: 1, Mechanism: "fake_fail"}}}
		res, err := f.e.Run(f.ctx, NewFakeTransport(), txn, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range res.RollbackResults {
			if r.Mechanism == "fake_silent" && r.Success {
				t.Errorf("the rollback with no result after a failed Apply was reported restored: %+v", r)
			}
		}
		if len(res.RollbackResults) == 0 {
			t.Fatalf("fixture: no rollback ran after the failed Apply: %+v", res)
		}
	})
}
