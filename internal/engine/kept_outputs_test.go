package engine

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// eventCount counts the rollback_events rows of id, by source.
func (f *gateFixture) eventCount(t *testing.T, id uuid.UUID, source string) int {
	t.Helper()
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM rollback_events WHERE transaction_id = ? AND (? = '' OR source = ?)`, id.String(), source, source).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// keptPartial makes the audit_rule_set fake end its rollback in a partial
// that kept the audit outputs, with the marks given.
func (f *gateFixture) keptPartial(outputsKept, diskNotRestored, runningOnly bool) {
	h := f.handlers["audit_rule_set"]
	h.RollbackResult = &api.RollbackResult{Success: false, PartialRestore: true, Detail: "drop-in restored; but audit.rules.prev was left as the reload wrote it; kept as they are now: /etc/audit/audit.rules sha256 aa; /etc/audit/audit.rules.prev sha256 bb"}
	h.RollbackOutputsKept = outputsKept
	h.RollbackDiskNotRestored = diskNotRestored
	h.RollbackRunningStateOnly = runningOnly
}

// A partial that kept the audit outputs is recorded so the operator can
// accept it, and names the command; until then an older rollback is
// refused. Accepted, it is final: the older rollback runs and the accepted
// transaction is not rolled back again. A step that marked other state on
// disk unrestored as well, a partial of another mechanism that marked kept
// outputs, and a partial next to one that is not runtime residue are not
// accepted, and nothing records an acceptance.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestAKeptOutputsPartialIsAcceptedOnlyWhenItIsAllThatIsLeft(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	t.Run("accepted", func(t *testing.T) {
		f := newGateFixture(t, "fake_cap", "audit_rule_set")
		older := f.commit(t, "web1", "fake_cap")
		newer := f.commit(t, "web1", "audit_rule_set")
		f.keptPartial(true, false, false)
		res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), newer)
		if err != nil || res.Success || !res.PartialRestore {
			t.Fatalf("rollback: %+v, %v", res, err)
		}
		want := "KENSA_NO_AGENT=1 kensa rollback --txn " + newer.ID.String() + " --host web1 --accept-kept-outputs=" + newer.ID.String()
		if !strings.Contains(res.Detail, want) || !strings.Contains(res.Detail, "audit.rules.prev sha256 bb") {
			t.Errorf("the partial does not name the command and the files kept: %q", res.Detail)
		}
		if n := f.eventCount(t, newer.ID, "kept_outputs"); n != 1 {
			t.Errorf("kept_outputs rows = %d, want 1", n)
		}
		var ne *NewerTransactionError
		if _, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older); !errors.As(err, &ne) {
			t.Fatalf("the older rollback was not refused before the acceptance: %v", err)
		}

		calls := f.handlers["audit_rule_set"].RollbackCalls
		actx := WithKeptOutputsAccepted(f.ctx, newer.ID)
		if kept, perr := KeptOutputsAcceptanceOutcome(actx); kept || perr != nil {
			t.Fatalf("an acceptance reports an outcome before its rollback: %v, %v", kept, perr)
		}
		res, err = f.e.RollbackTransaction(actx, NewFakeTransport(), newer)
		if err != nil || !res.PartialRestore || !strings.Contains(res.Detail, "accepted with --accept-kept-outputs") {
			t.Fatalf("acceptance: %+v, %v", res, err)
		}
		if kept, perr := KeptOutputsAcceptanceOutcome(actx); !kept || perr != nil {
			t.Errorf("the acceptance does not report that it ended kept-only and was recorded: %v, %v", kept, perr)
		}
		if got := f.handlers["audit_rule_set"].RollbackCalls; got != calls+1 {
			t.Errorf("the acceptance ran the rollback %d times, want once", got-calls)
		}
		if n := f.eventCount(t, newer.ID, "accepted_partial"); n != 1 {
			t.Errorf("accepted_partial rows = %d, want 1", n)
		}
		if f.status(t, newer.ID) != string(api.StatusCommitted) {
			t.Errorf("the accepted transaction's status changed: %s", f.status(t, newer.ID))
		}
		if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older); err != nil || !res.Success {
			t.Fatalf("the older rollback did not go on after the acceptance: %+v, %v", res, err)
		}

		calls = f.handlers["audit_rule_set"].RollbackCalls
		rows := f.eventCount(t, newer.ID, "")
		var ae *KeptOutputsAcceptedError
		for _, ctx := range []context.Context{f.ctx, WithKeptOutputsAccepted(f.ctx, newer.ID)} {
			if _, err := f.e.RollbackTransaction(ctx, NewFakeTransport(), newer); !errors.As(err, &ae) {
				t.Errorf("a rollback after the acceptance was not refused as final: %v", err)
			}
		}
		if f.handlers["audit_rule_set"].RollbackCalls != calls || f.eventCount(t, newer.ID, "") != rows {
			t.Error("a refused rollback after the acceptance ran the handler or wrote a row")
		}
	})

	for _, tc := range []struct {
		name  string
		setup func(f *gateFixture) *api.TransactionRecord
	}{
		{"kept outputs and another disk mark", func(f *gateFixture) *api.TransactionRecord {
			txn := f.commit(t, "web1", "audit_rule_set")
			f.keptPartial(true, false, false)
			if _, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), txn); err != nil {
				t.Fatal(err)
			}
			f.keptPartial(true, true, false)
			return txn
		}},
		{"another mechanism marking kept outputs", func(f *gateFixture) *api.TransactionRecord {
			txn := f.commit(t, "web1", "audit_rule_set", "sysctl_set")
			f.keptPartial(true, false, false)
			f.handlers["sysctl_set"].RollbackResult = &api.RollbackResult{Success: true}
			if _, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), txn); err != nil {
				t.Fatal(err)
			}
			f.keptPartial(false, false, false)
			f.handlers["audit_rule_set"].RollbackResult = &api.RollbackResult{Success: true}
			f.handlers["sysctl_set"].RollbackResult = &api.RollbackResult{Success: false, PartialRestore: true, Detail: "kept"}
			f.handlers["sysctl_set"].RollbackOutputsKept = true
			return txn
		}},
		{"next to a partial that is not runtime residue", func(f *gateFixture) *api.TransactionRecord {
			txn := f.commit(t, "web1", "audit_rule_set", "sysctl_set")
			f.keptPartial(true, false, false)
			f.handlers["sysctl_set"].RollbackResult = &api.RollbackResult{Success: true}
			if _, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), txn); err != nil {
				t.Fatal(err)
			}
			f.handlers["sysctl_set"].RollbackResult = &api.RollbackResult{Success: false, PartialRestore: true, Detail: "file kept"}
			return txn
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGateFixture(t, "fake_cap", "audit_rule_set", "sysctl_set")
			older := f.commit(t, "web1", "fake_cap")
			txn := tc.setup(f)
			if n := f.eventCount(t, txn.ID, "kept_outputs"); n != len(txn.Steps) {
				t.Fatalf("fixture: kept_outputs rows = %d, want one per step (%d)", n, len(txn.Steps))
			}
			actx := WithKeptOutputsAccepted(f.ctx, txn.ID)
			res, err := f.e.RollbackTransaction(actx, NewFakeTransport(), txn)
			if err != nil || res.Success || !res.PartialRestore {
				t.Fatalf("rollback under the flag: %+v, %v", res, err)
			}
			if strings.Contains(res.Detail, "accepted") {
				t.Errorf("the result says it was accepted: %q", res.Detail)
			}
			if kept, perr := KeptOutputsAcceptanceOutcome(actx); kept || perr != nil {
				t.Errorf("the acceptance reports a kept-only ending: %v, %v", kept, perr)
			}
			if n := f.eventCount(t, txn.ID, "accepted_partial"); n != 0 {
				t.Errorf("an acceptance was recorded: %d rows", n)
			}
			var ne *NewerTransactionError
			if _, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older); !errors.As(err, &ne) {
				t.Errorf("the older rollback was not refused: %v", err)
			}
		})
	}
}

// A rerun that ends with only the audit outputs kept but fails to record
// the acceptance reports that, records no acceptance, and leaves the older
// rollback refused.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestAnAcceptanceThatCannotBeRecordedSaysSo(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	f := newGateFixture(t, "fake_cap", "audit_rule_set")
	older := f.commit(t, "web1", "fake_cap")
	newer := f.commit(t, "web1", "audit_rule_set")
	f.keptPartial(true, false, false)
	if _, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), newer); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER refuse_acceptance BEFORE INSERT ON rollback_events WHEN NEW.source = 'accepted_partial' BEGIN SELECT RAISE(ABORT, 'injected store failure'); END`); err != nil {
		t.Fatal(err)
	}
	actx := WithKeptOutputsAccepted(f.ctx, newer.ID)
	res, err := f.e.RollbackTransaction(actx, NewFakeTransport(), newer)
	if err != nil || !res.PartialRestore || !strings.Contains(res.Detail, "recording the acceptance failed") {
		t.Fatalf("acceptance: %+v, %v", res, err)
	}
	if kept, perr := KeptOutputsAcceptanceOutcome(actx); !kept || perr == nil || !strings.Contains(perr.Error(), "injected store failure") {
		t.Errorf("the acceptance does not report the failed record: %v, %v", kept, perr)
	}
	if n := f.eventCount(t, newer.ID, "accepted_partial"); n != 0 {
		t.Errorf("accepted_partial rows = %d, want 0", n)
	}
	var ne *NewerTransactionError
	if _, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older); !errors.As(err, &ne) {
		t.Errorf("the older rollback was not refused: %v", err)
	}
}

// An acceptance is refused before any handler call and any row when it
// names another transaction, and when no rollback of the transaction
// recorded a kept-outputs partial: never rolled back, or rolled back to
// another partial.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestAnAcceptanceIsRefusedBeforeAnyChange(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	for _, tc := range []struct {
		name   string
		prior  func(f *gateFixture, txn *api.TransactionRecord)
		accept func(txn *api.TransactionRecord) uuid.UUID
	}{
		{"never rolled back", nil, func(txn *api.TransactionRecord) uuid.UUID { return txn.ID }},
		{"rolled back to another partial", func(f *gateFixture, txn *api.TransactionRecord) {
			f.keptPartial(false, true, false)
			if _, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), txn); err != nil {
				t.Fatal(err)
			}
		}, func(txn *api.TransactionRecord) uuid.UUID { return txn.ID }},
		{"another transaction named", func(f *gateFixture, txn *api.TransactionRecord) {
			f.keptPartial(true, false, false)
			if _, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), txn); err != nil {
				t.Fatal(err)
			}
		}, func(*api.TransactionRecord) uuid.UUID { return uuid.New() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGateFixture(t, "audit_rule_set")
			txn := f.commit(t, "web1", "audit_rule_set")
			if tc.prior != nil {
				tc.prior(f, txn)
			}
			f.keptPartial(true, false, false)
			calls := f.handlers["audit_rule_set"].RollbackCalls
			rows := f.eventCount(t, txn.ID, "")
			res, err := f.e.RollbackTransaction(WithKeptOutputsAccepted(f.ctx, tc.accept(txn)), NewFakeTransport(), txn)
			if err == nil || !strings.Contains(err.Error(), "refused before any change") {
				t.Fatalf("the acceptance was not refused before any change: %+v, %v", res, err)
			}
			if f.handlers["audit_rule_set"].RollbackCalls != calls {
				t.Error("a refused acceptance ran the handler")
			}
			if n := f.eventCount(t, txn.ID, ""); n != rows {
				t.Errorf("a refused acceptance wrote %d rows", n-rows)
			}
		})
	}
}
