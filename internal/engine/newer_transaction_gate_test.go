package engine

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/restoration"
	"github.com/Hanalyx/kensa/internal/store"
)

// gateFixture is a real store and an engine whose handlers are fakes named
// after the mechanisms under test.
type gateFixture struct {
	ctx      context.Context
	path     string
	s        *store.SQLite
	e        *Engine
	handlers map[string]*FakeHandler
}

func partialFixture(mechanism, value string) *api.PreState {
	var data map[string]any
	switch mechanism {
	case "sysctl_set":
		data = map[string]any{"key": "vm.swappiness", "persist_file": "/etc/sysctl.d/test.conf", "persist_file_existed": true, "persist_file_content": value}
	case "mount_option_set":
		data = map[string]any{"mount_point": "/mnt", "option": "noexec", "prior_line": value}
	case "kernel_module_disable":
		data = map[string]any{"module": "test", "path": "/etc/modprobe.d/kensa-disable-test.conf", "file_existed": true, "prior_content": value}
	case "audit_rule_set":
		data = map[string]any{"path": "/etc/audit/rules.d/test.rules", "file_existed": true, "prior_content": value}
	default:
		return nil
	}
	return &api.PreState{Mechanism: mechanism, Capturable: true, Data: data}
}

func newGateFixture(t *testing.T, mechanisms ...string) *gateFixture {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "s.db")
	s, err := store.OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	f := &gateFixture{ctx: ctx, path: path, s: s, handlers: map[string]*FakeHandler{}}
	reg := handler.NewRegistry()
	for _, m := range mechanisms {
		h := &FakeHandler{HandlerName: m, IsCapturable: true, CapturePreState: partialFixture(m, "original")}
		f.handlers[m] = h
		reg.Register(h)
	}
	f.e = New(WithStore(s), WithRegistry(reg))
	return f
}

// commit runs one committed transaction on host with a step per mechanism
// and returns its record as the log holds it.
func (f *gateFixture) commit(t *testing.T, host string, mechanisms ...string) *api.TransactionRecord {
	t.Helper()
	txn := &api.Transaction{ID: uuid.New(), HostID: host, RuleID: "rule-" + strings.Join(mechanisms, "+"), Transactional: true, StartedAt: time.Now().UTC()}
	for i, m := range mechanisms {
		txn.Steps = append(txn.Steps, api.Step{Index: i, Mechanism: m, Params: api.Params{"name": m}})
	}
	res, err := f.e.Run(f.ctx, NewFakeTransport(), txn, false)
	if err != nil || res.Status != api.StatusCommitted {
		t.Fatalf("fixture transaction did not commit: %+v, %v", res, err)
	}
	rec, err := f.s.Get(f.ctx, txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func (f *gateFixture) status(t *testing.T, id uuid.UUID) string {
	t.Helper()
	rec, err := f.s.Get(f.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return string(rec.Status)
}

// A rollback of a transaction waits for every newer transaction on its host
// that may still hold a change: it is refused before any change, names the
// newer one, and goes ahead once that one is rolled back. A newer
// transaction on another host, or one with no capturable step, does not
// hold it back.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestManualRollbackWaitsForANewerTransactionOnTheHost(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	f := newGateFixture(t, "fake_cap")
	h := f.handlers["fake_cap"]
	older := f.commit(t, "web1", "fake_cap")
	newer := f.commit(t, "web1", "fake_cap")
	f.commit(t, "web2", "fake_cap")

	calls := h.RollbackCalls
	_, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older)
	var ne *NewerTransactionError
	if !errors.As(err, &ne) || !strings.Contains(err.Error(), newer.ID.String()) || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("the older rollback was not refused naming the newer one: %v", err)
	}
	if h.RollbackCalls != calls || f.status(t, older.ID) != "committed" {
		t.Fatalf("the refused rollback reached the host or the log: calls %d, status %s", h.RollbackCalls-calls, f.status(t, older.ID))
	}
	if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), newer); err != nil || !res.Success {
		t.Fatalf("newer rollback: %+v, %v", res, err)
	}
	if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older); err != nil || !res.Success {
		t.Fatalf("the older rollback was refused after the newer one was undone: %+v, %v", res, err)
	}
}

// A rollback that restored the host but could not record its outcome
// leaves the transaction committed, so a rollback of an older one on the
// host is refused rather than restoring underneath it.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestAnUnrecordedRollbackKeepsOlderOnesWaiting(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	f := newGateFixture(t, "fake_cap")
	older := f.commit(t, "web1", "fake_cap")
	newer := f.commit(t, "web1", "fake_cap")
	reg := handler.NewRegistry()
	reg.Register(f.handlers["fake_cap"])
	failing := New(WithStore(persistFailingStore{f.s}), WithRegistry(reg))
	res, err := failing.RollbackTransaction(f.ctx, NewFakeTransport(), newer)
	if err != nil || !res.Success || !strings.Contains(res.Detail, "WARNING") {
		t.Fatalf("fixture: the newer rollback did not succeed with a recording warning: %+v, %v", res, err)
	}
	calls := f.handlers["fake_cap"].RollbackCalls
	_, err = failing.RollbackTransaction(f.ctx, NewFakeTransport(), older)
	var ne *NewerTransactionError
	if !errors.As(err, &ne) || f.handlers["fake_cap"].RollbackCalls != calls {
		t.Fatalf("an older rollback ran under a newer one whose outcome was not recorded: %v", err)
	}
}

// persistFailingStore is a store whose rollback outcome cannot be written.
type persistFailingStore struct{ *store.SQLite }

func (persistFailingStore) PersistRollback(context.Context, uuid.UUID, []api.RollbackResult, time.Time) error {
	return errors.New("database is locked")
}

// A partial rollback is classed by what it leaves on disk. When the
// handler of one of the four mechanisms that can say so says the step's
// state on disk is restored, the outcome is recorded as runtime residue:
// the transaction keeps its status, and a rollback of an older transaction
// on the host goes ahead. For dconf_set, and any mechanism not listed,
// nothing is recorded and the older rollback is refused, whatever the
// handler says.
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestAPartialRollbackIsClassedByWhatItLeavesOnDisk(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	for _, tc := range []struct {
		mechanism string
		residue   bool
	}{
		{"audit_rule_set", true},
		{"sysctl_set", true},
		{"mount_option_set", true},
		{"kernel_module_disable", true},
		{"dconf_set", false},
		{"some_other_mechanism", false},
	} {
		t.Run(tc.mechanism, func(t *testing.T) {
			f := newGateFixture(t, "fake_cap", tc.mechanism)
			older := f.commit(t, "web1", "fake_cap")
			newer := f.commit(t, "web1", tc.mechanism)
			f.handlers[tc.mechanism].RollbackResult = &api.RollbackResult{Success: false, PartialRestore: true, Detail: "runtime not reconciled"}
			f.handlers[tc.mechanism].RollbackRunningStateOnly = true
			res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), newer)
			if err != nil || res.Success || !res.PartialRestore {
				t.Fatalf("newer rollback: %+v, %v", res, err)
			}
			if got := f.status(t, newer.ID); got != "committed" {
				t.Fatalf("a partial rollback changed the status to %s", got)
			}
			standing, err := f.s.RuntimeResidueStanding(f.ctx, newer.ID)
			if err != nil || standing != tc.residue {
				t.Fatalf("runtime residue recorded = %v (%v), want %v", standing, err, tc.residue)
			}
			calls := f.handlers["fake_cap"].RollbackCalls
			_, err = f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older)
			ran := f.handlers["fake_cap"].RollbackCalls != calls
			if tc.residue && (err != nil || !ran) {
				t.Fatalf("the older rollback did not run under a runtime-residue partial: %v", err)
			}
			var ne *NewerTransactionError
			if !tc.residue && (!errors.As(err, &ne) || ran) {
				t.Fatalf("the older rollback ran under a partial that may have left disk state: %v", err)
			}
		})
	}
}

// A failed step outranks a partial one in the same transaction: the
// rollback is reported failed and no runtime-residue outcome is recorded.
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestAFailedStepOutranksAPartialOne(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	f := newGateFixture(t, "fake_cap", "sysctl_set")
	txn := f.commit(t, "web1", "fake_cap", "sysctl_set")
	f.handlers["fake_cap"].RollbackErr = errors.New("restore failed")
	f.handlers["sysctl_set"].RollbackResult = &api.RollbackResult{Success: false, PartialRestore: true, Detail: "runtime not reconciled"}
	f.handlers["sysctl_set"].RollbackRunningStateOnly = true
	res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), txn)
	if err != nil || res.Success || res.PartialRestore {
		t.Fatalf("a failed step behind a partial one was not reported failed: %+v, %v", res, err)
	}
	if standing, err := f.s.RuntimeResidueStanding(f.ctx, txn.ID); err != nil || standing {
		t.Fatalf("a failed rollback recorded runtime residue: %v, %v", standing, err)
	}
}

// sharedValue is one host object two rules write in turn: a persist file
// both name, or an fstab line both edit. Its handler captures the whole
// object and restores it whole, then reports the running state not
// reconciled, as sysctl_set and mount_option_set do.
type sharedValue struct {
	mechanism string
	value     string
	next      string
	rollbacks int
}

func (h *sharedValue) Name() string     { return h.mechanism }
func (h *sharedValue) Capturable() bool { return true }

func (h *sharedValue) Capture(context.Context, api.Transport, api.Params) (*api.PreState, error) {
	return partialFixture(h.mechanism, h.value), nil
}

func (h *sharedValue) Apply(context.Context, api.Transport, api.Params, *api.PreState) (*api.StepResult, error) {
	h.value = h.next
	return &api.StepResult{Success: true}, nil
}

func (h *sharedValue) Rollback(ctx context.Context, _ api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	h.rollbacks++
	restoration.RunningStateOnly(ctx)
	key := "persist_file_content"
	if h.mechanism == "mount_option_set" {
		key = "prior_line"
	}
	h.value, _ = pre.Data[key].(string)
	return &api.RollbackResult{Success: false, PartialRestore: true, Detail: "file restored; running state not reconciled"}, nil
}

// Two rules write one shared object; both rollbacks restore it and leave
// running state, so both are runtime residue and the older one runs under
// the newer. The newer transaction's pre-state then holds the older rule's
// value, so a later rollback of it must not restore it again: it is refused
// before any change, and the object stays at its original value.
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestAFilesRestoredTransactionIsNotRestoredAgain(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	for _, mechanism := range []string{"sysctl_set", "mount_option_set"} {
		t.Run(mechanism, func(t *testing.T) {
			f := newGateFixture(t)
			h := &sharedValue{mechanism: mechanism, value: "original"}
			reg := handler.NewRegistry()
			reg.Register(h)
			f.e = New(WithStore(f.s), WithRegistry(reg))
			h.next = "older"
			older := f.commit(t, "web1", mechanism)
			h.next = "newer"
			newer := f.commit(t, "web1", mechanism)
			for _, rec := range []*api.TransactionRecord{newer, older} {
				if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), rec); err != nil || !res.PartialRestore {
					t.Fatalf("rollback of %s: %+v, %v", rec.ID, res, err)
				}
			}
			if h.value != "original" {
				t.Fatalf("fixture: value %q after both rollbacks", h.value)
			}
			calls := h.rollbacks
			_, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), newer)
			var re *ResidueRecordedError
			if !errors.As(err, &re) || h.rollbacks != calls {
				t.Fatalf("a rollback of the files-restored transaction ran again: %v", err)
			}
			if h.value != "original" {
				t.Fatalf("the shared object ended at %q, not its original value", h.value)
			}
		})
	}
}

// A partial rollback is runtime residue only when the transaction's safety
// record is otherwise clear. On a record with an unrestorable residual it is
// returned as a partial and recorded as nothing, so a rollback of an older
// transaction still waits for it.
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestAPartialOnAnUnresolvedRecordIsNotRuntimeResidue(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	for name, record := range map[string]string{
		"unrestorable residual":    `INSERT OR REPLACE INTO transaction_resolution (txn_id, resolved, unrestorable, residual_status) VALUES (?, 1, 1, 'partially_applied')`,
		"resolved, a step pending": `INSERT OR REPLACE INTO transaction_resolution (txn_id, resolved, pending_json) VALUES (?, 1, '[0]')`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newGateFixture(t, "fake_cap", "sysctl_set")
			older := f.commit(t, "web1", "fake_cap")
			newer := f.commit(t, "web1", "sysctl_set")
			db, err := sql.Open("sqlite", f.path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(record, newer.ID.String()); err != nil {
				t.Fatal(err)
			}
			_ = db.Close()
			f.handlers["sysctl_set"].RollbackResult = &api.RollbackResult{Success: false, PartialRestore: true, Detail: "runtime not reconciled"}
			f.handlers["sysctl_set"].RollbackRunningStateOnly = true
			res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), newer)
			if err != nil || !res.PartialRestore {
				t.Fatalf("rollback: %+v, %v", res, err)
			}
			if standing, err := f.s.RuntimeResidueStanding(f.ctx, newer.ID); err != nil || standing {
				t.Fatalf("a partial on a record that is not clear was recorded as runtime residue: %v, %v", standing, err)
			}
			calls := f.handlers["fake_cap"].RollbackCalls
			_, err = f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older)
			var ne *NewerTransactionError
			if !errors.As(err, &ne) || f.handlers["fake_cap"].RollbackCalls != calls {
				t.Fatalf("the older rollback ran under a newer transaction whose record is not clear: %v", err)
			}
		})
	}
}

// gateSignFails fails every signature, so a run is recorded errored after
// its steps applied.
type gateSignFails struct{}

func (gateSignFails) Sign(*api.EvidenceEnvelope) ([]byte, string, error) {
	return nil, "", errors.New("fixture: signing fails")
}

func (gateSignFails) Verify(*api.EvidenceEnvelope) (*api.VerifyResult, error) {
	return nil, errors.New("fixture: verify not implemented")
}

// failingValidator fails every transaction's validation.
type failingValidator struct{}

func (failingValidator) Name() string { return "always-fails" }

func (failingValidator) Validate(context.Context, api.Transport, *api.Transaction) api.ValidatorResult {
	return api.ValidatorResult{Name: "always-fails", Passed: false, Detail: "fixture"}
}

// run runs one transaction with a step per mechanism on e.
func (f *gateFixture) run(t *testing.T, e *Engine, host string, transactional bool, mechanisms ...string) *api.TransactionResult {
	t.Helper()
	txn := &api.Transaction{ID: uuid.New(), HostID: host, RuleID: "run", Transactional: transactional, StartedAt: time.Now().UTC()}
	for i, m := range mechanisms {
		txn.Steps = append(txn.Steps, api.Step{Index: i, Mechanism: m, Params: api.Params{"name": m}})
	}
	res, err := e.Run(f.ctx, NewFakeTransport(), txn, false)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// A newer transaction whose run ended rollback_failed, or was recorded
// errored after its steps applied, may still hold a change, so an older rollback on the host is refused before any change:
// by the unfinished-transaction gate while its run left steps to restore,
// and by the newer-transaction gate when it did not. A partially_applied
// one whose run restored every capturable step holds no change Kensa can
// restore, and does not hold an older rollback back. Its step Kensa cannot
// restore is a grub_parameter_set, whose scope does not reach the older
// transaction's saved state, so the unrestorable-newer check does not count
// it either (see TestOnlyANewerUnrestorableChangeThatCanReachTheRestoredStateCounts).
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestTheGateCountsEveryNewerTransactionThatMayHoldAChange(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	setup := func(t *testing.T) (*gateFixture, *handler.Registry, *api.TransactionRecord) {
		f := newGateFixture(t, "fake_cap", "inner_cap")
		reg := handler.NewRegistry()
		for _, h := range f.handlers {
			reg.Register(h)
		}
		reg.Register(&FakeHandler{HandlerName: "grub_parameter_set"})
		reg.Register(&FakeHandler{HandlerName: "fails", IsCapturable: true, ApplyErr: errors.New("apply failed")})
		f.e = New(WithStore(f.s), WithRegistry(reg))
		return f, reg, f.commit(t, "web1", "fake_cap")
	}
	refusedUntouched := func(t *testing.T, f *gateFixture, older *api.TransactionRecord) error {
		t.Helper()
		calls := f.handlers["fake_cap"].RollbackCalls
		_, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older)
		if err == nil || f.handlers["fake_cap"].RollbackCalls != calls {
			t.Fatalf("the older rollback ran: %v", err)
		}
		return err
	}
	olderRuns := func(t *testing.T, f *gateFixture, older *api.TransactionRecord) {
		t.Helper()
		calls := f.handlers["fake_cap"].RollbackCalls
		if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older); err != nil || !res.Success || f.handlers["fake_cap"].RollbackCalls == calls {
			t.Fatalf("the older rollback did not run: %+v, %v", res, err)
		}
	}
	t.Run("rollback_failed, its run left steps to restore; the advised rollback unblocks", func(t *testing.T) {
		f, _, older := setup(t)
		f.handlers["inner_cap"].RollbackErr = errors.New("restore failed")
		res := f.run(t, f.e, "web1", true, "inner_cap", "fails")
		if res.Status != api.StatusRollbackFailed {
			t.Fatalf("fixture status %s", res.Status)
		}
		err := refusedUntouched(t, f, older)
		if !strings.Contains(err.Error(), "--txn "+res.TransactionID.String()) {
			t.Fatalf("the refusal does not advise rolling back the newer transaction: %v", err)
		}
		f.handlers["inner_cap"].RollbackErr = nil
		newer, gerr := f.s.Get(f.ctx, res.TransactionID)
		if gerr != nil {
			t.Fatal(gerr)
		}
		// The advised rollback restores the step the run left. It can still
		// report the run's own residual as incomplete; what matters here is
		// that it ran rather than being refused, and that the older rollback
		// is unblocked by it.
		calls := f.handlers["inner_cap"].RollbackCalls
		if out, rerr := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), newer); rerr != nil || f.handlers["inner_cap"].RollbackCalls == calls {
			t.Fatalf("the advised rollback did not run: %+v, %v", out, rerr)
		}
		olderRuns(t, f, older)
	})
	t.Run("rollback_failed, its only open step failed to apply: holds nothing", func(t *testing.T) {
		f, _, older := setup(t)
		if res := f.run(t, f.e, "web1", true, "inner_cap", "fails"); res.Status != api.StatusRollbackFailed {
			t.Fatalf("fixture status %s", res.Status)
		}
		olderRuns(t, f, older)
	})
	t.Run("errored after its steps applied", func(t *testing.T) {
		f, reg, older := setup(t)
		unsigned := New(WithStore(f.s), WithRegistry(reg), WithSigner(gateSignFails{}))
		if res := f.run(t, unsigned, "web1", true, "inner_cap"); res.Status != api.StatusErrored {
			t.Fatalf("fixture status %s", res.Status)
		}
		var ne *NewerTransactionError
		if err := refusedUntouched(t, f, older); !errors.As(err, &ne) {
			t.Fatalf("not refused by the newer-transaction gate: %v", err)
		}
	})
	t.Run("partially_applied, restored whole by its run", func(t *testing.T) {
		f, reg, older := setup(t)
		validating := New(WithStore(f.s), WithRegistry(reg), WithValidators(failingValidator{}))
		if res := f.run(t, validating, "web1", false, "grub_parameter_set", "inner_cap"); res.Status != api.StatusPartiallyApplied {
			t.Fatalf("fixture status %s", res.Status)
		}
		calls := f.handlers["fake_cap"].RollbackCalls
		if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older); err != nil || !res.Success || f.handlers["fake_cap"].RollbackCalls == calls {
			t.Fatalf("the older rollback waited for a partially_applied transaction restored whole: %+v, %v", res, err)
		}
	})
}

// A manual rollback of a transaction that is already rolled_back or
// recovered, with a clear safety record, is refused before any change: its
// pre-state was written back, and rollbacks of older transactions may have
// run since. Every status that may still need a rollback goes on: committed,
// staged, rollback_failed, partially_applied, errored, and a rolled_back or
// recovered record that still lists a pending step.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestARestoredTransactionIsNotRolledBackAgain(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	t.Run("a second rollback of a rolled_back transaction", func(t *testing.T) {
		f := newGateFixture(t, "fake_cap")
		txn := f.commit(t, "web1", "fake_cap")
		if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), txn); err != nil || !res.Success {
			t.Fatalf("first rollback: %+v, %v", res, err)
		}
		again, err := f.s.Get(f.ctx, txn.ID)
		if err != nil || again.Status != api.StatusRolledBack {
			t.Fatalf("fixture: %+v, %v", again, err)
		}
		calls := f.handlers["fake_cap"].RollbackCalls
		_, err = f.e.RollbackTransaction(f.ctx, NewFakeTransport(), again)
		var ar *AlreadyRestoredError
		if !errors.As(err, &ar) || f.handlers["fake_cap"].RollbackCalls != calls {
			t.Fatalf("a rolled_back transaction was rolled back again: %v", err)
		}
		if !strings.Contains(err.Error(), "nothing was changed") || !strings.Contains(err.Error(), "rolled_back") {
			t.Fatalf("the refusal does not name the status and that nothing changed: %v", err)
		}
	})
	for _, tc := range []struct {
		status   string
		pending  bool
		refused  bool
		restored bool
	}{
		{"committed", false, false, false},
		{"staged", false, false, false},
		{"rollback_failed", false, false, false},
		{"partially_applied", false, false, false},
		{"errored", false, false, false},
		{"rolled_back", false, true, false},
		{"recovered", false, true, false},
		{"rolled_back", true, false, false},
		{"recovered", true, false, false},
		{"rollback_failed", true, false, true},
	} {
		name := tc.status
		if tc.pending {
			name += ", a step still pending"
		}
		if tc.restored {
			name += " and recorded restored"
		}
		t.Run(name, func(t *testing.T) {
			f := newGateFixture(t, "fake_cap")
			txn := f.commit(t, "web1", "fake_cap")
			db, err := sql.Open("sqlite", f.path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`UPDATE transactions SET status = ? WHERE id = ?`, tc.status, txn.ID.String()); err != nil {
				t.Fatal(err)
			}
			if tc.pending {
				if _, err := db.Exec(`INSERT OR REPLACE INTO transaction_resolution (txn_id, resolved, pending_json) VALUES (?, 0, '[0]')`, txn.ID.String()); err != nil {
					t.Fatal(err)
				}
			}
			// A step the safety record lists as pending is run even where a
			// rollback event records it restored: the record wins.
			if tc.restored {
				if _, err := db.Exec(`INSERT INTO rollback_events (transaction_id, step_index, source, executed_at, success, detail) VALUES (?, 0, 'manual', ?, 1, '')`, txn.ID.String(), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
					t.Fatal(err)
				}
			}
			_ = db.Close()
			rec, err := f.s.Get(f.ctx, txn.ID)
			if err != nil {
				t.Fatal(err)
			}
			calls := f.handlers["fake_cap"].RollbackCalls
			_, err = f.e.RollbackTransaction(f.ctx, NewFakeTransport(), rec)
			var ar *AlreadyRestoredError
			if got := errors.As(err, &ar); got != tc.refused {
				t.Fatalf("refused as already restored = %v, want %v (%v)", got, tc.refused, err)
			}
			if tc.refused && f.handlers["fake_cap"].RollbackCalls != calls {
				t.Fatal("a refused rollback called the handler")
			}
			if !tc.refused && f.handlers["fake_cap"].RollbackCalls != calls+1 {
				t.Fatalf("the rollback of a %s transaction did not run its step once: %v", name, err)
			}
		})
	}
}

// valueHandler writes one shared value: Capture records it, Apply sets it to
// next, Rollback restores the recorded value.
type valueHandler struct {
	name      string
	shared    *string
	next      string
	rollbacks int
}

func (h *valueHandler) Name() string     { return h.name }
func (h *valueHandler) Capturable() bool { return true }

func (h *valueHandler) Capture(context.Context, api.Transport, api.Params) (*api.PreState, error) {
	return &api.PreState{Data: map[string]interface{}{"prior": *h.shared}}, nil
}

func (h *valueHandler) Apply(context.Context, api.Transport, api.Params, *api.PreState) (*api.StepResult, error) {
	*h.shared = h.next
	return &api.StepResult{Success: true}, nil
}

func (h *valueHandler) Rollback(_ context.Context, _ api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	h.rollbacks++
	*h.shared, _ = pre.Data["prior"].(string)
	return &api.RollbackResult{Success: true}, nil
}

// valueFixture: an older rule writes A over the original, a newer one writes
// B over A; engines for a transactional run, a validator that fails, and a
// signer that fails.
type valueFixture struct {
	*gateFixture
	shared             string
	older, newer       *valueHandler
	validating, unsign *Engine
}

func newValueFixture(t *testing.T) *valueFixture {
	f := &valueFixture{gateFixture: newGateFixture(t), shared: "original"}
	f.older = &valueHandler{name: "val_o", shared: &f.shared, next: "A"}
	f.newer = &valueHandler{name: "val_n", shared: &f.shared, next: "B"}
	reg := handler.NewRegistry()
	reg.Register(f.older)
	reg.Register(f.newer)
	reg.Register(&FakeHandler{HandlerName: "grub_parameter_set"})
	reg.Register(&FakeHandler{HandlerName: "fails", IsCapturable: true, ApplyErr: errors.New("apply failed")})
	f.e = New(WithStore(f.s), WithRegistry(reg))
	f.validating = New(WithStore(f.s), WithRegistry(reg), WithValidators(failingValidator{}))
	f.unsign = New(WithStore(f.s), WithRegistry(reg), WithSigner(gateSignFails{}))
	return f
}

// A transaction whose run already restored its steps (rollback_failed,
// partially_applied, or errored after its run's rollback) holds nothing, so
// an older rollback runs under it. A later rollback of it must not run those
// steps again: their pre-state now holds the older rule's change. It is
// refused before any handler call, and the value stays at the original.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestARunRestoredTransactionIsNotRestoredAgain(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	for _, tc := range []struct {
		status        api.TransactionStatus
		run           func(f *valueFixture) *api.TransactionResult
		transactional bool
	}{
		{api.StatusRollbackFailed, func(f *valueFixture) *api.TransactionResult { return f.run(t, f.e, "web1", true, "val_n", "fails") }, true},
		{api.StatusPartiallyApplied, func(f *valueFixture) *api.TransactionResult {
			return f.run(t, f.validating, "web1", false, "grub_parameter_set", "val_n")
		}, false},
		{api.StatusErrored, func(f *valueFixture) *api.TransactionResult {
			return f.run(t, f.unsign, "web1", true, "val_n", "fails")
		}, true},
	} {
		t.Run(string(tc.status), func(t *testing.T) {
			f := newValueFixture(t)
			older := f.commit(t, "web1", "val_o")
			res := tc.run(f)
			if res.Status != tc.status || f.shared != "A" || f.newer.rollbacks != 1 {
				t.Fatalf("fixture: status %s, value %q, newer rollbacks %d", res.Status, f.shared, f.newer.rollbacks)
			}
			if out, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older); err != nil || !out.Success {
				t.Fatalf("the older rollback did not run under a newer transaction that holds nothing: %+v, %v", out, err)
			}
			if f.shared != "original" {
				t.Fatalf("fixture: value %q after the older rollback", f.shared)
			}
			newer, err := f.s.Get(f.ctx, res.TransactionID)
			if err != nil {
				t.Fatal(err)
			}
			_, err = f.e.RollbackTransaction(f.ctx, NewFakeTransport(), newer)
			var ar *AlreadyRestoredError
			if !errors.As(err, &ar) || !ar.ByStep {
				t.Fatalf("a rollback of a run-restored %s transaction was not refused as already restored: %v", tc.status, err)
			}
			if f.newer.rollbacks != 1 || f.shared != "original" {
				t.Fatalf("a restored step ran again: rollbacks %d, value %q", f.newer.rollbacks, f.shared)
			}
		})
	}
}

// A transaction already restored is told so, not sent to undo a newer
// change: the already-restored and residue refusals come before the
// newer-transaction check.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestARestoredTargetIsToldSoBeforeTheNewerCheck(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	t.Run("rolled_back, a newer change committed after", func(t *testing.T) {
		f := newGateFixture(t, "fake_cap", "inner_cap")
		target := f.commit(t, "web1", "fake_cap")
		if _, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), target); err != nil {
			t.Fatal(err)
		}
		f.commit(t, "web1", "inner_cap")
		again, err := f.s.Get(f.ctx, target.ID)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.e.RollbackTransaction(f.ctx, NewFakeTransport(), again)
		var ar *AlreadyRestoredError
		if !errors.As(err, &ar) {
			t.Fatalf("refused with %v, not as already restored", err)
		}
	})
	t.Run("a runtime-residue outcome, a newer change committed after", func(t *testing.T) {
		f := newGateFixture(t, "sysctl_set", "inner_cap")
		target := f.commit(t, "web1", "sysctl_set")
		f.handlers["sysctl_set"].RollbackResult = &api.RollbackResult{Success: false, PartialRestore: true, Detail: "runtime"}
		f.handlers["sysctl_set"].RollbackRunningStateOnly = true
		if _, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), target); err != nil {
			t.Fatal(err)
		}
		f.commit(t, "web1", "inner_cap")
		_, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), target)
		var re *ResidueRecordedError
		if !errors.As(err, &re) {
			t.Fatalf("refused with %v, not as a recorded runtime-residue outcome", err)
		}
	})
}

// The newer-transaction refusal never advises a command the check would
// refuse in turn. A session holds T1 committed, T2 errored after its steps
// applied, then T3 committed: the refusal of T1 names --txn T3 then --txn T2,
// each admitted in that order, and T1 then rolls back.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestTheNewerRefusalAdvisesOnlyCommandsItAdmits(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	f := newValueFixture(t)
	t1 := f.commit(t, "web1", "val_o")
	f.newer.next = "B"
	t2 := f.run(t, f.unsign, "web1", true, "val_n")
	if t2.Status != api.StatusErrored {
		t.Fatalf("fixture: T2 status %s", t2.Status)
	}
	f.older.next = "C"
	t3 := f.commit(t, "web1", "val_o")
	_, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), t1)
	var ne *NewerTransactionError
	if !errors.As(err, &ne) {
		t.Fatalf("T1 was not refused under newer changes: %v", err)
	}
	re := regexp.MustCompile(`kensa rollback --txn ([0-9a-f-]{36})`)
	var advised []string
	for _, m := range re.FindAllStringSubmatch(err.Error(), -1) {
		advised = append(advised, m[1])
	}
	if want := []string{t3.ID.String(), t2.TransactionID.String()}; strings.Join(advised, " ") != strings.Join(want, " ") {
		t.Fatalf("advised %v, want %v (newest first): %v", advised, want, err)
	}
	if strings.Contains(err.Error(), "--start") {
		t.Fatalf("the refusal advises --start: %v", err)
	}
	for _, id := range advised {
		rec, gerr := f.s.Get(f.ctx, uuid.MustParse(id))
		if gerr != nil {
			t.Fatal(gerr)
		}
		if _, rerr := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), rec); rerr != nil {
			t.Fatalf("the advised rollback of %s was refused: %v", id, rerr)
		}
	}
	if out, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), t1); err != nil || !out.Success || f.shared != "original" {
		t.Fatalf("T1 after the advised rollbacks: %+v, %v, value %q", out, err, f.shared)
	}
}

// The by-step refusal speaks of restorable steps only, and says so when a
// step Kensa cannot restore left its effect on the host.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestTheByStepRefusalNamesRestorableSteps(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	id := uuid.New()
	plain := (&AlreadyRestoredError{TransactionID: id, Status: api.StatusRollbackFailed, ByStep: true}).Error()
	if !strings.Contains(plain, "every restorable step it applied") || strings.Contains(plain, "cannot restore") {
		t.Fatalf("by-step refusal without a residual: %q", plain)
	}
	residual := (&AlreadyRestoredError{TransactionID: id, Status: api.StatusRollbackFailed, ByStep: true, Unrestorable: true}).Error()
	if !strings.Contains(residual, "the effect of a step Kensa cannot restore remains on the host") {
		t.Fatalf("by-step refusal with an unrestorable residual does not say its effect remains: %q", residual)
	}
}

// A newer transaction whose run's own rollback was partial on its step is
// not restored: an older rollback on the host is refused before any change.
// The unfinished-transaction gate refuses it first, since the run left that
// step to restore, before restoredSteps or the newer-transaction check is
// consulted.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestARunPartialRestoreStillHoldsAnOlderRollback(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	f := newGateFixture(t, "fake_cap", "partial_cap", "fails")
	f.handlers["fails"].ApplyErr = errors.New("apply failed")
	f.handlers["partial_cap"].RollbackResult = &api.RollbackResult{Success: false, PartialRestore: true, Detail: "running state not restored"}
	older := f.commit(t, "web1", "fake_cap")
	res := f.run(t, f.e, "web1", true, "partial_cap", "fails")
	if res.Status != api.StatusRollbackFailed || len(res.RollbackResults) == 0 || !res.RollbackResults[0].PartialRestore {
		t.Fatalf("fixture: status %s, run rollback %+v", res.Status, res.RollbackResults)
	}
	calls := f.handlers["fake_cap"].RollbackCalls
	_, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older)
	var ue *UnfinishedTransactionError
	if !errors.As(err, &ue) || !strings.Contains(err.Error(), res.TransactionID.String()) || !strings.Contains(err.Error(), "left steps to restore") {
		t.Fatalf("the older rollback was not refused under a newer run that restored its step only in part: %v", err)
	}
	if f.handlers["fake_cap"].RollbackCalls != calls {
		t.Fatal("the refused rollback reached the host")
	}
}

// The by-step refusal of a transaction whose safety record lists a step
// Kensa cannot restore says that step's effect remains on the host.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestTheByStepRefusalSaysAnUnrestorableEffectRemains(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	f := newValueFixture(t)
	res := f.run(t, f.validating, "web1", false, "grub_parameter_set", "val_n")
	if res.Status != api.StatusPartiallyApplied || f.newer.rollbacks != 1 {
		t.Fatalf("fixture: status %s, newer rollbacks %d", res.Status, f.newer.rollbacks)
	}
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT OR REPLACE INTO transaction_resolution (txn_id, resolved, unrestorable, residual_status) VALUES (?, 1, 1, 'partially_applied')`, res.TransactionID.String()); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	rec, err := f.s.Get(f.ctx, res.TransactionID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.e.RollbackTransaction(f.ctx, NewFakeTransport(), rec)
	var ar *AlreadyRestoredError
	if !errors.As(err, &ar) || !ar.ByStep || !ar.Unrestorable || !strings.Contains(err.Error(), "the effect of a step Kensa cannot restore remains on the host") {
		t.Fatalf("the by-step refusal does not say the unrestorable effect remains: %v", err)
	}
	if f.newer.rollbacks != 1 {
		t.Fatalf("a restored step ran again: %d", f.newer.rollbacks)
	}
}

// A newer transaction whose order against the target cannot be established
// is named as such and gets no --txn command; a known newer one beside it is
// still advised.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestAnUnknownOrderHolderIsNotAdvisedAsKnown(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	f := newGateFixture(t, "fake_cap")
	older := f.commit(t, "web1", "fake_cap")
	known := f.commit(t, "web1", "fake_cap")
	unknown := f.commit(t, "web1", "fake_cap")
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE transactions SET start_seq = NULL WHERE id = ?`, unknown.ID.String()); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	_, err = f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older)
	var ne *NewerTransactionError
	if !errors.As(err, &ne) {
		t.Fatalf("not refused: %v", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "kensa rollback --txn "+known.ID.String()) {
		t.Errorf("the known newer transaction is not advised: %v", msg)
	}
	if strings.Contains(msg, "kensa rollback --txn "+unknown.ID.String()) {
		t.Errorf("the transaction of unknown order is advised as if known: %v", msg)
	}
	if !strings.Contains(msg, "cannot be established") || !strings.Contains(msg, unknown.ID.String()) {
		t.Errorf("the transaction of unknown order is not named as such: %v", msg)
	}
}
