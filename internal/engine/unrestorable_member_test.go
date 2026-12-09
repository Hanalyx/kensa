package engine

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// memberFixture is an engine over a store with a capturable file_content
// fake, a capturable sysctl_set fake and a non-capturable command_exec fake.
type memberFixture struct {
	ctx  context.Context
	path string
	s    *store.SQLite
	e    *Engine
	fc   *FakeHandler
	sc   *FakeHandler
}

func newMemberFixture(t *testing.T) *memberFixture {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "s.db")
	s, err := store.OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	reg := handler.NewRegistry()
	f := &memberFixture{ctx: ctx, path: path, s: s,
		fc: &FakeHandler{HandlerName: "file_content", IsCapturable: true},
		sc: &FakeHandler{HandlerName: "sysctl_set", IsCapturable: true}}
	reg.Register(f.fc)
	reg.Register(f.sc)
	reg.Register(&FakeHandler{HandlerName: "command_exec", IsCapturable: false})
	f.e = New(WithStore(s), WithRegistry(reg))
	return f
}

// run records a non-transactional transaction on host "h" with one step per
// mechanism and returns its record as the log holds it.
func (f *memberFixture) run(t *testing.T, want api.TransactionStatus, mechs ...string) *api.TransactionRecord {
	t.Helper()
	txn := &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "rule-" + strings.Join(mechs, "+"), StartedAt: time.Now().UTC()}
	for i, m := range mechs {
		txn.Steps = append(txn.Steps, api.Step{Index: i, Mechanism: m})
	}
	res, err := f.e.Run(f.ctx, NewFakeTransport(), txn, false)
	if err != nil || res.Status != want {
		t.Fatalf("the fixture %v ended %+v, %v; want %s", mechs, res, err, want)
	}
	rec, err := f.s.Get(f.ctx, txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// notRestoredRows is the step indices the log records as not restored by a
// manual rollback of id: rollback_events rows with success 0 from a manual
// rollback.
func (f *memberFixture) notRestoredRows(t *testing.T, id uuid.UUID) []int {
	t.Helper()
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT step_index FROM rollback_events WHERE transaction_id = ? AND success = 0 AND source LIKE 'manual%' ORDER BY step_index`, id.String())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var i int
		if err := rows.Scan(&i); err != nil {
			t.Fatal(err)
		}
		out = append(out, i)
	}
	return out
}

func (f *memberFixture) status(t *testing.T, id uuid.UUID) api.TransactionStatus {
	t.Helper()
	rec, err := f.s.Get(f.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return rec.Status
}

// A manual rollback of a transaction with a step no rollback restores
// (command_exec) is partial, never a success: its other steps are restored,
// its detail names the step, the transaction keeps the status its run gave
// it, and the log records the step as not restored. Run again, it restores
// nothing twice and is partial again.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestARollbackThatLeavesAnUnrestorableStepIsNotASuccess(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	for _, tc := range []struct {
		name       string
		mechs      []string
		unrestored string
		restored   int
	}{
		{"command_exec alone", []string{"command_exec"}, "step 0 (command_exec) was not restored", 0},
		{"a capturable step and command_exec", []string{"file_content", "command_exec"}, "step 1 (command_exec) was not restored", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMemberFixture(t)
			rec := f.run(t, api.StatusCommitted, tc.mechs...)
			for round := 1; round <= 2; round++ {
				res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), rec)
				if err != nil || res == nil || res.Success || !res.PartialRestore || !strings.Contains(res.Detail, tc.unrestored) || !strings.Contains(res.Detail, "no rollback restores it") {
					t.Fatalf("rollback %d is not a partial naming the step: %+v, %v", round, res, err)
				}
				if got := f.status(t, rec.ID); got != api.StatusCommitted {
					t.Fatalf("rollback %d: stored status %s, want the run's status kept (committed)", round, got)
				}
				if f.fc.RollbackCalls != tc.restored {
					t.Fatalf("rollback %d: the capturable step was restored %d times, want %d", round, f.fc.RollbackCalls, tc.restored)
				}
				rec, err = f.s.Get(f.ctx, rec.ID)
				if err != nil {
					t.Fatal(err)
				}
			}
			idx := len(tc.mechs) - 1
			if rows := f.notRestoredRows(t, rec.ID); len(rows) != 1 || rows[0] != idx {
				t.Fatalf("after two rollbacks the log does not record step %d left in place once: %v", idx, rows)
			}
			if tc.restored > 0 {
				restored, err := f.s.RestoredSteps(f.ctx, rec.ID)
				if err != nil || !restored[0] {
					t.Fatalf("the restored capturable step is not recorded restored: %v, %v", restored, err)
				}
			}
		})
	}
}

// After a partial rollback of a newer transaction with a command_exec step,
// that step still counts against an older transaction on the host: the
// not-restored row has success 0, and only a success row stops a step
// counting. The older rollback is refused before any change, naming it.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestAStepARollbackLeftStillHoldsOlderRollbacks(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	f := newMemberFixture(t)
	older := f.run(t, api.StatusCommitted, "file_content")
	newer := f.run(t, api.StatusCommitted, "sysctl_set", "command_exec")
	if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), newer); err != nil || res == nil || res.Success || !res.PartialRestore {
		t.Fatalf("the newer rollback is not partial: %+v, %v", res, err)
	}
	found, err := f.s.NewerUnrestorableOn(f.ctx, []string{"h"}, older.ID)
	if err != nil || len(found) != 1 || found[0].TransactionID != newer.ID || len(found[0].Mechanisms) != 1 || found[0].Mechanisms[0] != "command_exec" {
		t.Fatalf("the holder query does not still count the newer command_exec step: %+v, %v", found, err)
	}
	calls := f.fc.RollbackCalls
	_, err = f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older)
	var nt *NewerTransactionError
	if !errors.As(err, &nt) || !strings.Contains(err.Error(), newer.ID.String()) || f.fc.RollbackCalls != calls {
		t.Fatalf("the older rollback was not refused before any change naming the newer one: %v (restores %d -> %d)", err, calls, f.fc.RollbackCalls)
	}
}

// A not-restored row has success 0: a capturable step recorded as failed
// with such a row goes on counting against an older transaction on the
// host, since only a row with success 1 stops a failed step counting.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestANotRestoredRowLeavesAFailedStepCounted(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	f := newMemberFixture(t)
	older := f.run(t, api.StatusCommitted, "file_content")
	f.sc.ApplyErr = errors.New("apply failed")
	newer := f.run(t, api.StatusRollbackFailed, "file_content", "sysctl_set")
	f.sc.ApplyErr = nil
	before, err := f.s.NewerUnrestorableOn(f.ctx, []string{"h"}, older.ID)
	if err != nil || len(before) != 1 || len(before[0].Written) != 1 || before[0].Written[0].StepIndex != 1 {
		t.Fatalf("fixture: the failed step is not counted: %+v, %v", before, err)
	}
	// The run's safety record is unresolved, so no rollback of it records
	// this outcome; the row is written as one would be.
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO rollback_events (transaction_id, step_index, source, executed_at, success, detail) VALUES (?, 1, ?, ?, 0, 'left in place')`,
		newer.ID.String(), store.SourceNotRestorable, time.Now().UTC().Format(time.RFC3339Nano))
	_ = db.Close()
	if err != nil {
		t.Fatal(err)
	}
	if rows := f.notRestoredRows(t, newer.ID); len(rows) != 1 || rows[0] != 1 {
		t.Fatalf("the not-restored row is not recorded: %v", rows)
	}
	after, err := f.s.NewerUnrestorableOn(f.ctx, []string{"h"}, older.ID)
	if err != nil || len(after) != 1 || len(after[0].Written) != 1 || after[0].Written[0].StepIndex != 1 {
		t.Fatalf("the holder query no longer counts the failed step after its not-restored row: %+v, %v", after, err)
	}
}
