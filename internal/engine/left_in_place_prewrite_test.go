package engine

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// eventCount is the number of rollback_events rows the log holds for id.
func (f *memberFixture) eventCount(t *testing.T, id uuid.UUID) int {
	t.Helper()
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM rollback_events WHERE transaction_id = ?`, id.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The pre-write check before an instance marker write, on a transaction
// whose earlier rollback restored its other steps and recorded a step no
// rollback restores as left in place: it refuses a stale acceptance with the
// rollback's own refusal, and without one it refuses nothing, since the
// rollback is partial again and not refused. Either way it runs no handler
// and writes nothing.
//
// @spec target-identity
// @ac AC-30
func TestThePreWriteCheckOnARollbackFoundAlreadyPartial(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-30")
	f := newMemberFixture(t)
	rec := f.run(t, api.StatusCommitted, "file_content", "command_exec")
	if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), rec); err != nil || res == nil || !res.PartialRestore {
		t.Fatalf("first rollback: %+v, %v", res, err)
	}
	rec, err := f.s.Get(f.ctx, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	observed := FakeObservedIdentity(FakeTargetIdentity)
	events, calls := f.eventCount(t, rec.ID), f.fc.RollbackCalls

	stale := api.WithAcceptedUnrestorable(f.ctx, uuid.New())
	pre := f.e.RollbackPreWriteRefusal(stale, NewFakeTransport(), rec, observed)
	_, rb := f.e.RollbackTransaction(stale, NewFakeTransport(), rec)
	if pre == nil || rb == nil || pre.Error() != rb.Error() || !strings.Contains(pre.Error(), "--accept-unrestorable names transactions that do not hold a change") {
		t.Fatalf("the pre-write check did not refuse a stale acceptance as the rollback does:\n pre-write: %v\n rollback:  %v", pre, rb)
	}

	if pre := f.e.RollbackPreWriteRefusal(f.ctx, NewFakeTransport(), rec, observed); pre != nil {
		t.Fatalf("the pre-write check refused a rollback that is partial again: %v", pre)
	}
	if n := f.eventCount(t, rec.ID); n != events || f.fc.RollbackCalls != calls {
		t.Fatalf("the pre-write checks or the refused rollback wrote or restored: rollback_events %d -> %d, handler rollbacks %d -> %d", events, n, calls, f.fc.RollbackCalls)
	}
	if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), rec); err != nil || res == nil || !res.PartialRestore || !strings.Contains(res.Detail, "restored earlier") {
		t.Fatalf("the rollback the pre-write check let through is not partial again: %+v, %v", res, err)
	}
}
