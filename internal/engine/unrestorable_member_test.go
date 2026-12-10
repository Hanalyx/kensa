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
// nothing twice and is partial again, its detail saying the other steps
// were restored earlier, never that nothing is restored.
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
		// lead is the start of each round's detail.
		lead [2]string
	}{
		{"command_exec alone", []string{"command_exec"}, "step 0 (command_exec) was not restored", 0,
			[2]string{"nothing this transaction changed is restored;", "nothing this transaction changed is restored;"}},
		{"a capturable step and command_exec", []string{"file_content", "command_exec"}, "step 1 (command_exec) was not restored", 1,
			[2]string{"this transaction's other steps are restored;", "this transaction's other steps were restored earlier and are not restored again;"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMemberFixture(t)
			rec := f.run(t, api.StatusCommitted, tc.mechs...)
			for round := 1; round <= 2; round++ {
				res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), rec)
				if err != nil || res == nil || res.Success || !res.PartialRestore || !strings.Contains(res.Detail, tc.unrestored) || !strings.Contains(res.Detail, "no rollback restores it") {
					t.Fatalf("rollback %d is not a partial naming the step: %+v, %v", round, res, err)
				}
				if !strings.HasPrefix(res.Detail, tc.lead[round-1]) {
					t.Fatalf("rollback %d says %q, want it to start %q", round, res.Detail, tc.lead[round-1])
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
	found, err := f.s.NewerUnrestorableOn(f.ctx, store.HostNames("h"), older.ID)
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
	before, err := f.s.NewerUnrestorableOn(f.ctx, store.HostNames("h"), older.ID)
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
	after, err := f.s.NewerUnrestorableOn(f.ctx, store.HostNames("h"), older.ID)
	if err != nil || len(after) != 1 || len(after[0].Written) != 1 || after[0].Written[0].StepIndex != 1 {
		t.Fatalf("the holder query no longer counts the failed step after its not-restored row: %+v, %v", after, err)
	}
}

// When the outcome of such a rollback cannot be recorded, the rollback is
// still partial and says so, nothing of it is recorded (the restored steps
// and the steps left in place are one write), the transaction keeps its
// status, and the rollback can be run again: it restores the other steps
// again from their saved state and records the outcome.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestANotRestoredOutcomeThatCannotBeRecordedSaysSo(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	f := newMemberFixture(t)
	rec := f.run(t, api.StatusCommitted, "file_content", "command_exec")
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER fail_not_restored BEFORE INSERT ON rollback_events WHEN NEW.source = '` + store.SourceNotRestorable + `' BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), rec)
	if err != nil || res == nil || res.Success || !res.PartialRestore || !strings.Contains(res.Detail, "step 1 (command_exec) was not restored") || !strings.Contains(res.Detail, "WARNING: recording this outcome failed") {
		t.Fatalf("a rollback whose outcome could not be recorded is not a partial that says so: %+v, %v", res, err)
	}
	var rows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM rollback_events WHERE transaction_id = ?`, rec.ID.String()).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("the failed write left %d rollback_events rows (%v), want none", rows, err)
	}
	if got := f.status(t, rec.ID); got != api.StatusCommitted {
		t.Fatalf("stored status %s, want committed", got)
	}
	if _, err := db.Exec(`DROP TRIGGER fail_not_restored`); err != nil {
		t.Fatal(err)
	}
	rec, err = f.s.Get(f.ctx, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	res, err = f.e.RollbackTransaction(f.ctx, NewFakeTransport(), rec)
	if err != nil || res == nil || res.Success || !res.PartialRestore || !strings.HasPrefix(res.Detail, "this transaction's other steps are restored;") || strings.Contains(res.Detail, "WARNING") {
		t.Fatalf("the rerun is not a recorded partial: %+v, %v", res, err)
	}
	if f.fc.RollbackCalls != 2 {
		t.Fatalf("the capturable step was restored %d times, want 2 (again on the rerun)", f.fc.RollbackCalls)
	}
	if got := f.notRestoredRows(t, rec.ID); len(got) != 1 || got[0] != 1 {
		t.Fatalf("the rerun did not record step 1 left in place: %v", got)
	}
}

// A rollback that finds its not-restored outcome already recorded restores
// nothing, so an acceptance given to it is one given when none is needed:
// it is refused with nothing changed, as on every other path, and the same
// rollback without it is partial again.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestARollbackFoundAlreadyPartialStillRefusesAStaleAcceptance(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	f := newMemberFixture(t)
	rec := f.run(t, api.StatusCommitted, "file_content", "command_exec")
	if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), rec); err != nil || res == nil || !res.PartialRestore {
		t.Fatalf("first rollback: %+v, %v", res, err)
	}
	rec, err := f.s.Get(f.ctx, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	stale := api.WithAcceptedUnrestorable(f.ctx, uuid.New())
	res, err := f.e.RollbackTransaction(stale, NewFakeTransport(), rec)
	if err == nil || res != nil || !strings.Contains(err.Error(), "--accept-unrestorable names transactions that do not hold a change") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("a stale acceptance on a rollback found already partial was not refused: %+v, %v", res, err)
	}
	if f.fc.RollbackCalls != 1 {
		t.Fatalf("the capturable step was restored %d times, want 1", f.fc.RollbackCalls)
	}
	if rows := f.notRestoredRows(t, rec.ID); len(rows) != 1 {
		t.Fatalf("the refused rollback wrote not-restored rows: %v", rows)
	}
	if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), rec); err != nil || res == nil || !res.PartialRestore || !strings.Contains(res.Detail, "restored earlier") {
		t.Fatalf("without the acceptance the rollback is not partial again: %+v, %v", res, err)
	}
}

// newerReadFails is the fixture's store with its read of newer changes no
// rollback restores failing.
type newerReadFails struct{ *store.SQLite }

func (newerReadFails) NewerUnrestorableOn(context.Context, store.HostKeys, uuid.UUID) ([]store.NewerUnrestorable, error) {
	return nil, errors.New("injected: the read failed")
}

// A rollback that finds its not-restored outcome already recorded restores
// nothing and reads no newer change when no acceptance is given: a failing
// read of them does not refuse it. Given an acceptance, it is still checked,
// and the failed read refuses it with nothing changed.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestARollbackFoundAlreadyPartialReadsNewerChangesOnlyForAnAcceptance(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	f := newMemberFixture(t)
	rec := f.run(t, api.StatusCommitted, "file_content", "command_exec")
	if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), rec); err != nil || res == nil || !res.PartialRestore {
		t.Fatalf("first rollback: %+v, %v", res, err)
	}
	rec, err := f.s.Get(f.ctx, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	reg := handler.NewRegistry()
	reg.Register(f.fc)
	reg.Register(f.sc)
	reg.Register(&FakeHandler{HandlerName: "command_exec", IsCapturable: false})
	e := New(WithStore(newerReadFails{f.s}), WithRegistry(reg))
	if res, err := e.RollbackTransaction(f.ctx, NewFakeTransport(), rec); err != nil || res == nil || !res.PartialRestore || !strings.Contains(res.Detail, "restored earlier") {
		t.Fatalf("a failing read of newer changes refused a rerun given no acceptance: %+v, %v", res, err)
	}
	res, err := e.RollbackTransaction(api.WithAcceptedUnrestorable(f.ctx, uuid.New()), NewFakeTransport(), rec)
	if err == nil || res != nil || !strings.Contains(err.Error(), "could not check for newer changes no rollback restores") {
		t.Fatalf("an acceptance was not checked when the read failed: %+v, %v", res, err)
	}
	if f.fc.RollbackCalls != 1 {
		t.Fatalf("the capturable step was restored %d times, want 1", f.fc.RollbackCalls)
	}
}

// A runtime-residue partial in a transaction that also has a step no
// rollback restores is never recorded as runtime residue: that record says
// the transaction's files are restored and names nothing left in place, so
// rollback --start would count the transaction as restored. Whatever the
// outcome (see the open defect on this shape), the rollback is not a
// success, no runtime-residue record is written, and the transaction's
// status does not become a restored one.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestAResiduePartialBesideAStepNoRollbackRestoresIsNotRecordedAsResidue(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	f := newMemberFixture(t)
	rec := f.run(t, api.StatusCommitted, "sysctl_set", "command_exec")
	f.sc.RollbackResult = &api.RollbackResult{Success: false, PartialRestore: true, Detail: "runtime not reconciled"}
	res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), rec)
	if err == nil && (res == nil || res.Success) {
		t.Fatalf("the rollback reported success: %+v", res)
	}
	if standing, serr := f.s.RuntimeResidueStanding(f.ctx, rec.ID); serr != nil || standing {
		t.Fatalf("runtime residue was recorded over a step no rollback restores: %v, %v", standing, serr)
	}
	after, gerr := f.s.Get(f.ctx, rec.ID)
	if gerr != nil {
		t.Fatal(gerr)
	}
	if after.Status == api.StatusRolledBack || after.Status == api.StatusRecovered {
		t.Fatalf("the transaction's status became %s", after.Status)
	}
}
