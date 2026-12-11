package engine

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

// refuse runs one transaction on host whose only step refuses before any
// change, and returns its record as the log holds it.
func (f *gateFixture) refuse(t *testing.T, host, mechanism string) *api.TransactionRecord {
	t.Helper()
	h := f.handlers[mechanism]
	h.ApplyErr = fmt.Errorf("%s: refusing: fixture: %w", mechanism, api.ErrRefused)
	defer func() { h.ApplyErr = nil }()
	txn := &api.Transaction{ID: uuid.New(), HostID: host, RuleID: "rule-" + mechanism, Transactional: h.IsCapturable, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: mechanism}}}
	res, err := f.e.Run(f.ctx, NewFakeTransport(), txn, false)
	if err != nil || res.Status != api.StatusRefused {
		t.Fatalf("fixture transaction was not refused: %+v, %v", res, err)
	}
	rec, err := f.s.Get(f.ctx, txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// A refused transaction is never rolled back: a manual rollback is refused
// before any change, as the pre-write check refuses it, with no command, no
// handler rollback and no rollback record. A newer refused transaction of
// the same mechanism does not hold an older one's rollback: its failed step
// changed nothing, so it is no newer change the rollback could write over.
//
// @spec engine-transaction
// @ac AC-64
func TestRefused_ManualRollbackIsRefusedBeforeAnyChange(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-64")
	f := newGateFixture(t, "fake_refuse")
	older := f.commit(t, "web1", "fake_refuse")
	refused := f.refuse(t, "web1", "fake_refuse")

	tr := NewFakeTransport()
	pre := f.e.RollbackPreWriteRefusal(f.ctx, NewFakeTransport(), refused, FakeObservedIdentity(FakeTargetIdentity))
	_, rb := f.e.RollbackTransaction(f.ctx, tr, refused)
	var na *NothingAppliedError
	if !errors.As(rb, &na) || pre == nil || pre.Error() != rb.Error() {
		t.Fatalf("rollback of a refused transaction:\n pre-write: %v\n rollback:  %v", pre, rb)
	}
	want := fmt.Sprintf("manual rollback refused before any change: transaction %s was refused before it changed the host, so there is nothing to roll back; nothing was changed", refused.ID)
	if rb.Error() != want {
		t.Errorf("message %q, want %q", rb.Error(), want)
	}
	if len(tr.Runs) != 0 || f.handlers["fake_refuse"].RollbackCalls != 0 {
		t.Errorf("the refused rollback ran %v and %d handler rollback(s)", tr.Runs, f.handlers["fake_refuse"].RollbackCalls)
	}
	if got := f.status(t, refused.ID); got != string(api.StatusRefused) {
		t.Errorf("status after the refused rollback: %s", got)
	}
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var events int
	if err := db.QueryRow(`SELECT COUNT(*) FROM rollback_events WHERE transaction_id = ?`, refused.ID.String()).Scan(&events); err != nil || events != 0 {
		t.Errorf("%d rollback_events row(s) for the refused transaction (err %v), want none", events, err)
	}

	// The newer refused transaction is no newer holder of any kind.
	if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older); err != nil || !res.Success || res.PartialRestore {
		t.Errorf("older committed rollback under a newer refused transaction: %+v, %v", res, err)
	}
}

// A refused step of a mechanism Kensa cannot capture (the grub mechanisms)
// is not counted as a change no rollback restores: the record rests on the
// handler refusing before any change, as the transaction's HostUnchanged
// does. An older rollback on the same host is not held by it.
//
// @spec engine-transaction
// @ac AC-64
func TestRefused_UncapturableRefusalHoldsNoOlderRollback(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-64")
	f := newUnrestorableFixture(t, map[string]map[string]interface{}{
		"file_permissions": {"files": []interface{}{map[string]interface{}{"path": "/boot/grub2/grub.cfg", "mode": "0600"}}},
	}, "grub_parameter_set")
	older := f.commit(t, "web1", "file_permissions")
	refused := f.refuse(t, "web1", "grub_parameter_set")
	if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older); err != nil || !res.Success || res.PartialRestore {
		t.Errorf("older rollback under a newer refused grub transaction %s: %+v, %v", refused.ID, res, err)
	}
}

// Sessions: a session whose only member is refused is not offered for
// rollback, and a session rollback lists only the committed member.
//
// @spec engine-transaction
// @ac AC-64
func TestRefused_SessionsOfferNothingToRollBack(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-64")
	f := newGateFixture(t, "fake_cap", "fake_refuse")
	session := func(members ...*api.TransactionRecord) uuid.UUID {
		id := uuid.New()
		if err := f.s.CreateSession(f.ctx, &store.Session{ID: id, StartedAt: time.Now().UTC(), Hostname: "web1", Subcommand: "remediate"}); err != nil {
			t.Fatal(err)
		}
		for _, m := range members {
			if err := f.s.AttachTransaction(f.ctx, m.ID, id); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.s.FinishSession(f.ctx, id, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		return id
	}
	onlyRefused := session(f.refuse(t, "web1", "fake_refuse"))
	committed := f.commit(t, "web2", "fake_cap")
	mixed := session(committed, f.refuse(t, "web2", "fake_refuse"))

	listed, err := f.s.RollbackableSessions(f.ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[uuid.UUID]bool{}
	for _, s := range listed {
		seen[s.ID] = true
	}
	if seen[onlyRefused] || !seen[mixed] {
		t.Errorf("rollbackable sessions: only-refused listed=%v, mixed listed=%v", seen[onlyRefused], seen[mixed])
	}
	refs, err := f.s.CommittedTxnIDs(f.ctx, mixed)
	if err != nil || len(refs) != 1 || refs[0].TxnID != committed.ID {
		t.Errorf("session rollback members %+v, %v; want only the committed one", refs, err)
	}
}
