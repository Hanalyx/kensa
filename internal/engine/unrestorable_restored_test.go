package engine_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/store"
)

// A newer step recorded as failed that its safety record leaves pending
// holds an older rollback on the file it may have written (refused first as
// unfinished). A manual
// rollback of the newer transaction restores that pending step and records
// it restored in rollback_events, the store's production writer of that
// row; the older rollback then runs and restores the file.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestAFailedStepAManualRollbackRestoredNoLongerHoldsAnOlderOne(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	ctx := context.Background()
	f := newCancellationFixture(t)
	older := commitOn(t, f, 0, "older\n")
	newer := entryOn(t, f, 0, "by run\n", nil, false)
	failed := []api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: false, Detail: "write failed"}}
	runOutcome(t, f, newer, api.StatusRollbackFailed, store.Resolution{Pending: []int{0}, Unrestorable: true, Residual: api.StatusRollbackFailed}, failed)

	olderRecord, err := f.store.Get(ctx, older)
	if err != nil {
		t.Fatal(err)
	}
	// While the step is pending, the unfinished-transaction check refuses
	// first; once it is restored, only the failed-step check could hold the
	// older rollback, and the restored row is what lets it through.
	if _, err := f.engine.RollbackTransaction(ctx, f.transport, olderRecord); err == nil || !strings.Contains(err.Error(), "unfinished transaction") {
		t.Fatalf("the older rollback was not refused while the newer step was pending: %v", err)
	}
	fileIs(t, f, 0, "by run\n")

	newerRecord, err := f.store.Get(ctx, newer)
	if err != nil {
		t.Fatal(err)
	}
	res, err := f.engine.RollbackTransaction(ctx, f.transport, newerRecord)
	if err != nil || res == nil || !res.Success {
		t.Fatalf("the manual rollback did not restore the pending failed step: %+v %v", res, err)
	}
	fileIs(t, f, 0, "older\n")
	db, err := sql.Open("sqlite", f.db)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	err = db.QueryRow(`SELECT COUNT(*) FROM rollback_events WHERE transaction_id = ? AND step_index = 0 AND success = 1`, newer.String()).Scan(&n)
	_ = db.Close()
	if err != nil || n != 1 {
		t.Fatalf("the manual rollback did not record the step restored: %d rows, %v", n, err)
	}

	olderRecord, err = f.store.Get(ctx, older)
	if err != nil {
		t.Fatal(err)
	}
	res, err = f.engine.RollbackTransaction(ctx, f.transport, olderRecord)
	var ne *engine.NewerTransactionError
	if errors.As(err, &ne) || err != nil || res == nil || !res.Success {
		t.Fatalf("the older rollback was held after the newer failed step was restored: %+v %v", res, err)
	}
	fileIs(t, f, 0, f.before[0])
}
