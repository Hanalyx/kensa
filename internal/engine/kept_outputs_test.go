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
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
	"github.com/Hanalyx/kensa/internal/store"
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

type acceptanceReloadFails struct {
	*store.SQLite
	written bool
}

func (s *acceptanceReloadFails) PersistRollback(ctx context.Context, id uuid.UUID, results []api.RollbackResult, at time.Time) error {
	err := s.SQLite.PersistRollback(ctx, id, results, at)
	if err == nil {
		s.written = true
	}
	return err
}

func (s *acceptanceReloadFails) PersistWholeRollback(ctx context.Context, id uuid.UUID, results []api.RollbackResult, at time.Time) error {
	err := s.SQLite.PersistWholeRollback(ctx, id, results, at)
	if err == nil {
		s.written = true
	}
	return err
}

func (s *acceptanceReloadFails) LoadResolution(ctx context.Context, id uuid.UUID) (*store.Resolution, error) {
	if s.written {
		return nil, errors.New("injected acceptance resolution read failure")
	}
	return s.SQLite.LoadResolution(ctx, id)
}

// A valid --accept-kept-outputs rerun can restore everything, then fail
// to read its safety marker. Its report must carry the uncertainty to CLI.
// @spec cli-rollback-session-aware
// @ac AC-25
func TestAcceptedKeptOutputsReportsResolutionReadFailure(t *testing.T) {
	f := newGateFixture(t, "audit_rule_set")
	record := f.commit(t, "web1", "audit_rule_set")
	f.keptPartial(true, false, false)
	first, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), record)
	if err != nil || first == nil || !first.PartialRestore {
		t.Fatalf("kept-outputs fixture: %+v %v", first, err)
	}
	f.handlers["audit_rule_set"].RollbackResult = &api.RollbackResult{Success: true}
	f.handlers["audit_rule_set"].RollbackOutputsKept = false
	st := &acceptanceReloadFails{SQLite: f.s}
	reg := handler.NewRegistry()
	reg.Register(f.handlers["audit_rule_set"])
	e := New(WithStore(st), WithRegistry(reg))
	ctx, outcome := rollbackoutcome.Begin(WithKeptOutputsAccepted(f.ctx, record.ID))
	result, err := e.RollbackTransaction(ctx, NewFakeTransport(), record)
	report := KeptOutputsAcceptanceOutcome(ctx)
	if err != nil || result == nil || result.Success || !st.written || outcome.ResolutionError() == nil ||
		!strings.Contains(outcome.ResolutionError().Error(), "injected acceptance resolution read failure") || report.KeptOnly || report.Residue {
		t.Fatalf("unconfirmed accepted rerun: result=%+v err=%v report=%+v", result, err, report)
	}
	if got := f.status(t, record.ID); got != string(api.StatusRolledBack) {
		t.Fatalf("stored status = %s, want rolled_back", got)
	}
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
// @ac AC-25
func TestAKeptOutputsPartialIsAcceptedOnlyWhenItIsAllThatIsLeft(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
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
		if r := KeptOutputsAcceptanceOutcome(actx); r != (KeptOutputsAcceptanceReport{}) {
			t.Fatalf("an acceptance reports an outcome before its rollback: %+v", r)
		}
		res, err = f.e.RollbackTransaction(actx, NewFakeTransport(), newer)
		if err != nil || !res.PartialRestore || !strings.Contains(res.Detail, "accepted with --accept-kept-outputs") {
			t.Fatalf("acceptance: %+v, %v", res, err)
		}
		if r := KeptOutputsAcceptanceOutcome(actx); !r.KeptOnly || r.PersistErr != nil || r.Residue {
			t.Errorf("the acceptance does not report that it ended kept-only and was recorded: %+v", r)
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
			if r := KeptOutputsAcceptanceOutcome(actx); r.KeptOnly || r.PersistErr != nil {
				t.Errorf("the acceptance reports a kept-only ending: %+v", r)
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
// @ac AC-25
func TestAnAcceptanceThatCannotBeRecordedSaysSo(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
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
	if r := KeptOutputsAcceptanceOutcome(actx); !r.KeptOnly || r.PersistErr == nil || !strings.Contains(r.PersistErr.Error(), "injected store failure") {
		t.Errorf("the acceptance does not report the failed record: %+v", r)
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
// @ac AC-25
func TestAnAcceptanceIsRefusedBeforeAnyChange(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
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

// rollbackCountingAgent is an agent whose rollback, like the agent's over
// audit netlink, reports success without checking the audit outputs. It
// counts the rollbacks it is sent.
type rollbackCountingAgent struct {
	bootAgentClient
	rollbacks int
}

func (c *rollbackCountingAgent) Rollback(ctx context.Context, pre api.PreState) (*api.RollbackResult, error) {
	c.rollbacks++
	return c.bootAgentClient.Rollback(ctx, pre)
}

// In agent mode, a manual rollback of a transaction whose rollback over
// direct SSH kept the audit outputs, not accepted, is refused before any
// change, with or without an acceptance on ctx, and by the pre-write check
// too: the agent's rollback does not check those files and would record
// the transaction rolled back, releasing older rollbacks. Nothing is sent
// to the agent or a handler, no row is written, the status is unchanged,
// the older rollback stays refused, and the refusal names the direct SSH
// command. Over direct SSH the same rollback still runs.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestAnAgentModeRollbackOverAKeptPartialIsRefused(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	f := newGateFixture(t, "fake_cap", "audit_rule_set")
	older := f.commit(t, "web1", "fake_cap")
	newer := f.commit(t, "web1", "audit_rule_set")
	f.keptPartial(true, false, false)
	if _, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), newer); err != nil {
		t.Fatal(err)
	}
	if n := f.eventCount(t, newer.ID, "kept_outputs"); n != 1 {
		t.Fatalf("fixture: kept_outputs rows = %d, want 1", n)
	}
	shell := f.e
	agent := &rollbackCountingAgent{}
	f.e = New(WithStore(f.s), WithRegistry(shell.registry), WithAgentClient(agent))

	want := "KENSA_NO_AGENT=1 kensa rollback --txn " + newer.ID.String() + " --host web1"
	calls, rows := f.handlers["audit_rule_set"].RollbackCalls, f.eventCount(t, newer.ID, "")
	for name, ctx := range map[string]context.Context{"plain": f.ctx, "with an acceptance": WithKeptOutputsAccepted(f.ctx, newer.ID)} {
		t.Run(name, func(t *testing.T) {
			res, err := f.e.RollbackTransaction(ctx, NewFakeTransport(), newer)
			var ae *KeptOutputsAgentModeError
			if !errors.As(err, &ae) || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "nothing was changed") {
				t.Fatalf("not refused naming %q: %+v, %v", want, res, err)
			}
		})
	}
	t.Run("pre-write check", func(t *testing.T) {
		err := f.e.RollbackPreWriteRefusal(f.ctx, NewFakeTransport(), newer, FakeObservedIdentity(FakeTargetIdentity))
		var ae *KeptOutputsAgentModeError
		if !errors.As(err, &ae) {
			t.Fatalf("the pre-write check does not refuse: %v", err)
		}
	})
	// The CLI's pre-write check builds its engine with no agent client,
	// only WithAgentRequired.
	t.Run("pre-write check, agent required only", func(t *testing.T) {
		e := New(WithStore(f.s), WithAgentRequired())
		err := e.RollbackPreWriteRefusal(f.ctx, NewFakeTransport(), newer, FakeObservedIdentity(FakeTargetIdentity))
		var ae *KeptOutputsAgentModeError
		if !errors.As(err, &ae) {
			t.Fatalf("the pre-write check does not refuse: %v", err)
		}
	})
	if agent.rollbacks != 0 || f.handlers["audit_rule_set"].RollbackCalls != calls || f.eventCount(t, newer.ID, "") != rows {
		t.Errorf("a refused rollback reached the agent (%d) or a handler, or wrote a row", agent.rollbacks)
	}
	if f.status(t, newer.ID) != string(api.StatusCommitted) {
		t.Errorf("the refused transaction's status changed: %s", f.status(t, newer.ID))
	}
	var ne *NewerTransactionError
	if _, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older); !errors.As(err, &ne) {
		t.Errorf("the older rollback was not refused: %v", err)
	}
	if _, err := shell.RollbackTransaction(f.ctx, NewFakeTransport(), newer); err != nil {
		t.Errorf("over direct SSH the rollback was refused: %v", err)
	}
}

// A rerun under an acceptance that ends as runtime residue reports that it
// tried to record the residue, and the error of that record, and records
// no acceptance.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestAnAcceptanceRerunThatEndsAsResidueSaysSo(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "recorded", true: "recording fails"}[fail], func(t *testing.T) {
			f := newGateFixture(t, "audit_rule_set")
			txn := f.commit(t, "web1", "audit_rule_set")
			f.keptPartial(true, false, false)
			if _, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), txn); err != nil {
				t.Fatal(err)
			}
			if fail {
				db, err := sql.Open("sqlite", f.path)
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				if _, err := db.Exec(`CREATE TRIGGER refuse_residue BEFORE INSERT ON rollback_events WHEN NEW.source = 'manual-runtime-residue' BEGIN SELECT RAISE(ABORT, 'injected store failure'); END`); err != nil {
					t.Fatal(err)
				}
			}
			f.keptPartial(false, false, true)
			actx := WithKeptOutputsAccepted(f.ctx, txn.ID)
			if _, err := f.e.RollbackTransaction(actx, NewFakeTransport(), txn); err != nil {
				t.Fatal(err)
			}
			r := KeptOutputsAcceptanceOutcome(actx)
			if !r.Residue || r.KeptOnly || (r.ResidueErr != nil) != fail {
				t.Errorf("the report does not match the residue ending: %+v", r)
			}
			if n := f.eventCount(t, txn.ID, "accepted_partial"); n != 0 {
				t.Errorf("accepted_partial rows = %d, want 0", n)
			}
		})
	}
}

// A transaction that also holds a step no rollback restores is not offered
// the acceptance: its audit partial that kept the outputs is returned as
// it is, with no kept_outputs row and no accept command, the transaction
// keeps its status, and --accept-kept-outputs is refused before any change.
// Accepting it as final would release older rollbacks over the step left
// in place.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestAKeptPartialBesideAStepNoRollbackRestoresIsNotOffered(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "s.db")
	s, err := store.OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	audit := &FakeHandler{HandlerName: "audit_rule_set", IsCapturable: true, CapturePreState: partialFixture("audit_rule_set", "original")}
	reg := handler.NewRegistry()
	reg.Register(audit)
	reg.Register(&FakeHandler{HandlerName: "command_exec", IsCapturable: false})
	e := New(WithStore(s), WithRegistry(reg))
	f := &gateFixture{ctx: ctx, path: path, s: s, e: e, handlers: map[string]*FakeHandler{"audit_rule_set": audit}}
	txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: "rule-audit+cmd", StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: "audit_rule_set"}, {Index: 1, Mechanism: "command_exec"}}}
	if res, err := e.Run(ctx, NewFakeTransport(), txn, false); err != nil || res.Status != api.StatusCommitted {
		t.Fatalf("fixture transaction did not commit: %+v, %v", res, err)
	}
	rec, err := s.Get(ctx, txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.keptPartial(true, false, false)
	res, err := e.RollbackTransaction(ctx, NewFakeTransport(), rec)
	if err != nil || res == nil || res.Success || !res.PartialRestore {
		t.Fatalf("not a partial: %+v, %v", res, err)
	}
	if strings.Contains(res.Detail, "--accept-kept-outputs") {
		t.Errorf("the partial offers the acceptance: %s", res.Detail)
	}
	if n := f.eventCount(t, rec.ID, store.SourceKeptOutputs); n != 0 {
		t.Errorf("%d kept_outputs row(s) recorded", n)
	}
	if f.status(t, rec.ID) != string(api.StatusCommitted) {
		t.Errorf("status changed: %s", f.status(t, rec.ID))
	}
	calls, rows := audit.RollbackCalls, f.eventCount(t, rec.ID, "")
	if _, err := e.RollbackTransaction(WithKeptOutputsAccepted(ctx, rec.ID), NewFakeTransport(), rec); !errors.Is(err, ErrNoKeptOutputs) {
		t.Errorf("the acceptance was not refused: %v", err)
	}
	if audit.RollbackCalls != calls || f.eventCount(t, rec.ID, "") != rows || f.eventCount(t, rec.ID, store.SourceAcceptedPartial) != 0 {
		t.Error("the refused acceptance reached the handler or wrote a row")
	}
}

// The outcome of a rerun that ended with only the audit outputs kept is
// recorded as accepted only when the acceptance on ctx names the
// transaction being recorded. The pre-write checks refuse an acceptance
// that names another transaction before any change; this holds the
// outcome's own record to the same rule.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestAKeptOutputsOutcomeIsAcceptedOnlyForTheTransactionNamed(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	kept := []api.RollbackResult{{StepIndex: 0, Success: false, PartialRestore: true, Detail: "audit.rules.prev kept as they are now"}}
	for _, tc := range []struct {
		name     string
		accept   func(a, b *api.TransactionRecord) uuid.UUID
		accepted bool
	}{
		{"another transaction named", func(a, _ *api.TransactionRecord) uuid.UUID { return a.ID }, false},
		{"this transaction named", func(_, b *api.TransactionRecord) uuid.UUID { return b.ID }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGateFixture(t, "audit_rule_set")
			a := f.commit(t, "web1", "audit_rule_set")
			b := f.commit(t, "web1", "audit_rule_set")
			// An earlier rollback of b ended with only the outputs kept, as
			// an acceptance requires.
			if err := f.s.PersistKeptOutputs(f.ctx, b.ID, kept, time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
			keptRows := f.eventCount(t, b.ID, store.SourceKeptOutputs)
			actx := WithKeptOutputsAccepted(f.ctx, tc.accept(a, b))
			res := f.e.keptOutputsOutcome(actx, b, kept, kept)
			if res == nil || res.Success || !res.PartialRestore {
				t.Fatalf("outcome: %+v", res)
			}
			if got := strings.Contains(res.Detail, "accepted with --accept-kept-outputs"); got != tc.accepted {
				t.Errorf("the result says accepted = %v, want %v: %q", got, tc.accepted, res.Detail)
			}
			if r := KeptOutputsAcceptanceOutcome(actx); r.KeptOnly != tc.accepted {
				t.Errorf("the acceptance reports kept only = %v, want %v", r.KeptOnly, tc.accepted)
			}
			want := 0
			if tc.accepted {
				want = len(kept)
			}
			if n := f.eventCount(t, b.ID, store.SourceAcceptedPartial); n != want {
				t.Errorf("accepted_partial rows = %d, want %d", n, want)
			}
			if !tc.accepted && f.eventCount(t, b.ID, store.SourceKeptOutputs) != keptRows+len(kept) {
				t.Errorf("the partial was not recorded for the operator to accept")
			}
			if n := f.eventCount(t, a.ID, ""); n != 0 {
				t.Errorf("the transaction named wrote %d rows", n)
			}
		})
	}
}
