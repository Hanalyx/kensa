package engine

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// runFailing runs one transaction on host whose only step, of mechanism m,
// reports failure after its handler ran, and returns its record.
func (f *gateFixture) runFailing(t *testing.T, host, m string, transactional bool) *api.TransactionRecord {
	t.Helper()
	h := f.handlers[m]
	h.ApplyResult = &api.StepResult{Success: false, Detail: "wrote, then failed"}
	defer func() { h.ApplyResult = nil }()
	txn := &api.Transaction{ID: uuid.New(), HostID: host, RuleID: "rule-failed-" + m, Transactional: transactional, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: m}}}
	res, err := f.e.Run(f.ctx, NewFakeTransport(), txn, false)
	if err != nil {
		t.Fatalf("the failing fixture transaction errored: %v", err)
	}
	rec, err := f.s.Get(f.ctx, txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Steps) != 1 || rec.Steps[0].Success || !rec.Steps[0].Capturable {
		t.Fatalf("the fixture did not record a failed capturable step: %s %+v", res.Status, rec.Steps)
	}
	return rec
}

// A newer capturable step recorded as failed may have written before it
// failed, and no rollback restores a failed step: an older rollback whose
// saved state it may have changed is refused before any change, as for a
// step Kensa cannot restore, whether the newer run was transactional (and
// rolled its other steps back) or not. It may have changed the saved state
// when both are of one mechanism, or when the paths they name or write
// overlap; a failed step that a rollback did restore, and one on an
// unrelated resource, do not count. Accepted by name, the older rollback
// runs and is partial.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestANewerFailedCapturableStepCountsAgainstWhatItMayHaveWritten(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	data := map[string]map[string]interface{}{
		"file_content":     {"path": "/etc/issue", "content": "before\n"},
		"config_set":       {"file": "/etc/issue", "key": "x"},
		"sysctl_set":       {"key": "net.ipv4.ip_forward", "persist_file": "/etc/sysctl.d/99-kensa.conf"},
		"mount_option_set": {"mount_point": "/tmp", "option": "nodev"},
		"file_permissions": {"path": "/etc/fstab"},
	}
	for _, tc := range []struct {
		name, target, newer string
		transactional       bool
		restored            bool
		refused             bool
	}{
		{"same mechanism, non-transactional", "file_content", "file_content", false, false, true},
		{"same mechanism, transactional", "file_content", "file_content", true, false, true},
		{"another mechanism on the same path", "file_content", "config_set", true, false, true},
		{"a path the newer mechanism writes without naming it", "file_permissions", "mount_option_set", true, false, true},
		{"an unrelated resource", "file_content", "sysctl_set", true, false, false},
		{"a failed step a rollback restored", "file_content", "file_content", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUnrestorableFixture(t, data)
			older := f.commit(t, "web1", tc.target)
			newer := f.runFailing(t, "web1", tc.newer, tc.transactional)
			if tc.restored {
				db, err := sql.Open("sqlite", f.path)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := db.Exec(`INSERT INTO rollback_events (transaction_id, step_index, source, executed_at, success, detail) VALUES (?, 0, 'deadman', ?, 1, '')`, newer.ID.String(), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
					t.Fatal(err)
				}
				_ = db.Close()
			}
			h := f.handlers[tc.target]
			calls := h.RollbackCalls
			res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older)
			var ne *NewerTransactionError
			if got := errors.As(err, &ne); got != tc.refused {
				t.Fatalf("refused = %v, want %v: %+v, %v", got, tc.refused, res, err)
			}
			if !tc.refused {
				if err != nil || !res.Success {
					t.Fatalf("an older rollback with nothing newer over it was not a success: %+v, %v", res, err)
				}
				return
			}
			for _, want := range []string{"nothing was changed", newer.ID.String(), "failed " + tc.newer, "--accept-unrestorable=" + newer.ID.String()} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal does not say %q: %v", want, err)
				}
			}
			if h.RollbackCalls != calls {
				t.Fatal("the refused rollback reached the host")
			}
			res, err = f.e.RollbackTransaction(api.WithAcceptedUnrestorable(f.ctx, newer.ID), NewFakeTransport(), older)
			if err != nil || res.Success || !res.PartialRestore || !strings.Contains(res.Detail, newer.ID.String()) {
				t.Fatalf("the accepted rollback was not a partial naming the failed newer transaction: %+v, %v", res, err)
			}
		})
	}
}

// kensa check --store records each check as a transaction with one step of
// mechanism "check" that is not capturable and runs nothing on the host,
// and with no start order, so it cannot be ordered against the rollback's
// target. Such a transaction, stored before or after the target, does not
// make the rollback refuse. Neither does a step of any other mechanism that
// is not one of the mechanisms that run on the host.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestAStoredCheckDoesNotHoldARollback(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	persistCheck := func(t *testing.T, f *gateFixture, at time.Time) uuid.UUID {
		t.Helper()
		id := uuid.New()
		txn := &api.TransactionResult{TransactionID: id, Status: api.StatusCommitted, StartedAt: at, FinishedAt: at,
			Steps: []api.StepResult{{StepIndex: 0, Mechanism: "check", Capturable: false, Success: false, Detail: "check failed"}}}
		txn.Envelope = &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: id, RuleID: "some-rule", HostID: "web1", StartedAt: at, FinishedAt: at, Decision: txn.Status, ApplySteps: txn.Steps, Signature: []byte{}}
		if err := f.s.PersistResult(f.ctx, txn); err != nil {
			t.Fatal(err)
		}
		return id
	}
	f := newUnrestorableFixture(t, map[string]map[string]interface{}{"file_content": {"path": "/etc/issue"}}, "custom_noncap")
	persistCheck(t, f, time.Now().UTC().Add(-24*time.Hour))
	older := f.commit(t, "web1", "file_content")
	persistCheck(t, f, time.Now().UTC())
	f.commitUnrestorable(t, "web1", "custom_noncap")
	found, err := f.s.NewerUnrestorableOn(f.ctx, []string{"web1"}, older.ID)
	if err != nil || len(found) != 0 {
		t.Fatalf("stored checks or a step that runs nothing on the host were counted: %+v, %v", found, err)
	}
	if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older); err != nil || !res.Success {
		t.Fatalf("a rollback with stored checks around it was not a success: %+v, %v", res, err)
	}
}

// recoverCutStore ends the process when the run is about to record its
// outcome, after every step was handed to its handler: an interrupted
// client.
type recoverCutStore struct{ *store.SQLite }

func (s recoverCutStore) PersistOutcome(context.Context, *api.TransactionResult, store.Resolution) error {
	os.Exit(77)
	return nil
}

func recoverFixtureRegistry() *handler.Registry {
	reg := handler.NewRegistry()
	reg.Register(&FakeHandler{HandlerName: "file_content", IsCapturable: true, CapturePreState: &api.PreState{Mechanism: "file_content", Data: map[string]interface{}{"path": "/etc/issue"}}})
	reg.Register(&FakeHandler{HandlerName: "command_exec", IsCapturable: false})
	return reg
}

// A newer command_exec whose run was cut off after the step ran, and which
// kensa recover then finished, records no step: recovery writes the outcome
// without them. Its pre-state marker still records the step, so the older
// rollback on the host is refused before any change, naming it.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestANewerUnrestorableStepFinishedByRecoverCounts(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	if db := os.Getenv("KENSA_TEST_RECOVER_CUT_DB"); db != "" {
		s, err := store.OpenSQLite(context.Background(), db)
		if err != nil {
			t.Fatal(err)
		}
		e := New(WithStore(recoverCutStore{s}), WithRegistry(recoverFixtureRegistry()))
		txn := &api.Transaction{ID: uuid.MustParse(os.Getenv("KENSA_TEST_RECOVER_CUT_ID")), HostID: "web1", RuleID: "rule-command_exec", StartedAt: time.Now().UTC(),
			Steps: []api.Step{{Index: 0, Mechanism: "command_exec"}}}
		_, err = e.Run(context.Background(), NewFakeTransport(), txn, false)
		t.Fatalf("the run was not cut off: %v", err)
	}
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "s.db")
	s, err := store.OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	reg := recoverFixtureRegistry()
	e := New(WithStore(s), WithRegistry(reg))
	f := &gateFixture{ctx: ctx, path: path, s: s, e: e, handlers: map[string]*FakeHandler{}}
	older := f.commit(t, "web1", "file_content")

	newer := uuid.New()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, binary, "-test.run=^TestANewerUnrestorableStepFinishedByRecoverCounts$")
	cmd.Env = append(os.Environ(), "KENSA_TEST_RECOVER_CUT_DB="+path, "KENSA_TEST_RECOVER_CUT_ID="+newer.String())
	out, err := cmd.CombinedOutput()
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 77 {
		t.Fatalf("the newer run was not cut off at its outcome: %v\n%s", err, out)
	}

	report, err := e.RecoverReport(ctx, NewFakeTransport(), "web1")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Results) != 1 && len(report.Refusals) == 1 {
		report, err = e.RecoverAcknowledged(ctx, NewFakeTransport(), "web1", newer)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(report.Results) != 1 || report.Results[0].Status != api.StatusRecovered {
		t.Fatalf("recover did not finish the newer transaction: %+v", report)
	}
	rec, err := s.Get(ctx, newer)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Steps) != 0 {
		t.Fatalf("the recovered transaction records steps, so this test no longer covers a recovered one with none: %+v", rec.Steps)
	}

	got, _ := reg.Get("file_content")
	h := got.(*FakeHandler)
	calls := h.RollbackCalls
	_, err = e.RollbackTransaction(ctx, NewFakeTransport(), older)
	var ne *NewerTransactionError
	if !errors.As(err, &ne) || !strings.Contains(err.Error(), newer.String()) || !strings.Contains(err.Error(), "command_exec") {
		t.Fatalf("the older rollback under a recovered command_exec was not refused naming it: %v", err)
	}
	if h.RollbackCalls != calls {
		t.Fatal("the refused rollback reached the host")
	}
}
