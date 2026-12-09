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

// newUnrestorableFixture is a gateFixture whose capturable fakes capture
// the given pre-state data, and whose other fakes are not capturable.
func newUnrestorableFixture(t *testing.T, capturable map[string]map[string]interface{}, unrestorable ...string) *gateFixture {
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
	for m, data := range capturable {
		h := &FakeHandler{HandlerName: m, IsCapturable: true, CapturePreState: &api.PreState{Mechanism: m, Data: data}}
		f.handlers[m] = h
		reg.Register(h)
	}
	for _, m := range unrestorable {
		h := &FakeHandler{HandlerName: m, IsCapturable: false}
		f.handlers[m] = h
		reg.Register(h)
	}
	f.e = New(WithStore(s), WithRegistry(reg))
	return f
}

// commitUnrestorable runs one non-transactional transaction on host, as a
// rule with a step Kensa cannot restore is, and returns its record.
func (f *gateFixture) commitUnrestorable(t *testing.T, host string, mechanisms ...string) *api.TransactionRecord {
	t.Helper()
	txn := &api.Transaction{ID: uuid.New(), HostID: host, RuleID: "rule-" + strings.Join(mechanisms, "+"), Transactional: false, StartedAt: time.Now().UTC()}
	for i, m := range mechanisms {
		txn.Steps = append(txn.Steps, api.Step{Index: i, Mechanism: m})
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

// The stock pair: an older file_permissions change to the SSH host keys and
// a newer command_exec on the same keys, which Kensa cannot restore. The
// older rollback is refused before any change, naming the newer transaction
// and the exact command that accepts it. Accepted by name, it runs and is
// partial, naming the newer one, never a success, and the acceptance is
// recorded with the rollback.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestAnOlderRollbackUnderAnUnrestorableNewerChangeIsRefusedOrPartial(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	f := newUnrestorableFixture(t, map[string]map[string]interface{}{
		"file_permissions": {"files": []interface{}{map[string]interface{}{"path": "/etc/ssh/ssh_host_rsa_key", "mode": "0644"}}},
	}, "command_exec")
	h := f.handlers["file_permissions"]
	older := f.commit(t, "web1", "file_permissions")
	newer := f.commitUnrestorable(t, "web1", "command_exec")

	calls := h.RollbackCalls
	_, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older)
	var ne *NewerTransactionError
	if !errors.As(err, &ne) {
		t.Fatalf("the older rollback under an unrestorable newer change was not refused: %v", err)
	}
	for _, want := range []string{"nothing was changed", newer.ID.String(), newer.RuleID, "command_exec",
		"kensa rollback --txn " + older.ID.String() + " --accept-unrestorable=" + newer.ID.String()} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal lacks %q: %v", want, err)
		}
	}
	if h.RollbackCalls != calls || f.status(t, older.ID) != "committed" {
		t.Fatalf("the refused rollback reached the host or the log: calls %d, status %s", h.RollbackCalls-calls, f.status(t, older.ID))
	}

	ctx := api.WithAcceptedUnrestorable(f.ctx, newer.ID)
	res, err := f.e.RollbackTransaction(ctx, NewFakeTransport(), older)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(res.Detail, "this transaction's own steps were restored; ") || strings.Contains(res.Detail, "all rollback steps succeeded") {
		t.Errorf("the accepted detail does not say the target's own steps were restored: %q", res.Detail)
	}
	if res.Success || !res.PartialRestore || !strings.Contains(res.Detail, newer.ID.String()) || !strings.Contains(res.Detail, "may have written over") {
		t.Fatalf("an accepted rollback was not a partial naming the newer transaction: %+v", res)
	}
	if h.RollbackCalls != calls+1 {
		t.Fatalf("the accepted rollback did not restore the step: %d calls", h.RollbackCalls-calls)
	}
	notes, err := f.s.UnrestorableAccepted(f.ctx, older.ID)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], newer.ID.String()) {
		t.Fatalf("the acceptance was not recorded with the rollback: %q, %v", notes, err)
	}
}

// --accept-unrestorable must name exactly the transactions the refusal
// names: a set naming another transaction, or one more than it names, is
// refused before any change, and so is one given when nothing needs it.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestAStaleAcceptanceIsRefusedBeforeAnyChange(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	f := newUnrestorableFixture(t, map[string]map[string]interface{}{"file_content": {"path": "/etc/issue"}}, "command_exec")
	h := f.handlers["file_content"]
	older := f.commit(t, "web1", "file_content")
	newer := f.commitUnrestorable(t, "web1", "command_exec")
	plain := f.commit(t, "web2", "file_content")
	for name, tc := range map[string]struct {
		rec *api.TransactionRecord
		ids []uuid.UUID
	}{
		"another transaction":         {older, []uuid.UUID{uuid.New()}},
		"one more than named":         {older, []uuid.UUID{newer.ID, uuid.New()}},
		"given when nothing needs it": {plain, []uuid.UUID{newer.ID}},
	} {
		t.Run(name, func(t *testing.T) {
			calls := h.RollbackCalls
			_, err := f.e.RollbackTransaction(api.WithAcceptedUnrestorable(f.ctx, tc.ids...), NewFakeTransport(), tc.rec)
			var ne *NewerTransactionError
			if !errors.As(err, &ne) || !strings.Contains(err.Error(), "nothing was changed") {
				t.Fatalf("a stale acceptance was not refused: %v", err)
			}
			// The named ids may be a typo or another host's: the refusal
			// says only that they hold nothing this rollback could write
			// over, not that they once did.
			if name == "given when nothing needs it" && (!strings.Contains(err.Error(), "names transactions that do not hold a change this rollback could write over") || strings.Contains(err.Error(), "no longer")) {
				t.Errorf("the refusal of an acceptance nothing needs is worded as if the ids once held a change: %v", err)
			}
			if h.RollbackCalls != calls {
				t.Fatal("the refused rollback reached the host")
			}
		})
	}
}

// What counts depends on what the newer step can reach: a command_exec
// reaches anything; a kernel command line change reaches only a step whose
// saved state names /etc/default/grub or /boot; a crypto subpolicy reaches
// crypto_policy_set and a step under /etc/crypto-policies. manual, the
// check steps of kensa check --store, and any other mechanism that is not
// one that runs on the host reach nothing. A newer change on another host
// and an older one do not count; one recorded as failed does.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestOnlyANewerUnrestorableChangeThatCanReachTheRestoredStateCounts(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	for _, tc := range []struct {
		name    string
		target  string
		data    map[string]interface{}
		newer   string
		refused bool
	}{
		{"command_exec over any file", "file_content", map[string]interface{}{"path": "/etc/issue"}, "command_exec", true},
		{"manual records no host change", "file_content", map[string]interface{}{"path": "/etc/issue"}, "manual", false},
		{"a mechanism that runs nothing on the host", "file_content", map[string]interface{}{"path": "/etc/issue"}, "custom_noncap", false},
		{"a check step", "file_content", map[string]interface{}{"path": "/etc/issue"}, "check", false},
		{"grub over an ssh key", "file_permissions", map[string]interface{}{"path": "/etc/ssh/ssh_host_rsa_key"}, "grub_parameter_set", false},
		{"grub over /etc/default/grub", "config_set", map[string]interface{}{"path": "/etc/default/grub", "key": "GRUB_TIMEOUT"}, "grub_parameter_set", true},
		{"grub over /etc/kernel/cmdline", "file_content", map[string]interface{}{"path": "/etc/kernel/cmdline"}, "grub_parameter_set", true},
		{"grub over a path through ..", "file_content", map[string]interface{}{"path": "/etc/../boot//grub2/grub.cfg"}, "grub_parameter_set", true},
		{"grub over /boot itself", "file_permissions", map[string]interface{}{"path": "/boot/"}, "grub_parameter_set", true},
		{"grub over the /etc/grub2.cfg link", "file_content", map[string]interface{}{"path": "/etc/grub2.cfg"}, "grub_parameter_set", true},
		{"grub over a path that only looks like /boot", "file_content", map[string]interface{}{"path": "/bootstrap/x"}, "grub_parameter_set", false},
		{"grub removal over /boot", "file_permissions", map[string]interface{}{"files": []interface{}{"/boot/grub2/grub.cfg"}}, "grub_parameter_remove", true},
		{"grub over content that mentions /boot", "file_content", map[string]interface{}{"path": "/etc/fstab", "content": "UUID=1 /boot xfs defaults 0 0\n"}, "grub_parameter_set", false},
		{"subpolicy over the policy", "crypto_policy_set", map[string]interface{}{"policy": "DEFAULT"}, "crypto_policy_subpolicy", true},
		{"subpolicy over a policy module", "file_content", map[string]interface{}{"path": "/etc/crypto-policies/policies/modules/NO-SHA1.pmod"}, "crypto_policy_subpolicy", true},
		{"subpolicy over sshd_config", "config_set", map[string]interface{}{"path": "/etc/ssh/sshd_config"}, "crypto_policy_subpolicy", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUnrestorableFixture(t, map[string]map[string]interface{}{tc.target: tc.data}, tc.newer)
			older := f.commit(t, "web1", tc.target)
			f.commitUnrestorable(t, "web1", tc.newer)
			_, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older)
			var ne *NewerTransactionError
			if got := errors.As(err, &ne); got != tc.refused {
				t.Fatalf("refused = %v, want %v: %v", got, tc.refused, err)
			}
			if !tc.refused && err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("another host, an older change", func(t *testing.T) {
		f := newUnrestorableFixture(t, map[string]map[string]interface{}{"file_content": {"path": "/etc/issue"}}, "command_exec")
		f.commitUnrestorable(t, "web1", "command_exec")
		target := f.commit(t, "web1", "file_content")
		f.commitUnrestorable(t, "web2", "command_exec")
		if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), target); err != nil || !res.Success {
			t.Fatalf("a rollback with no newer unrestorable change on its host was not a success: %+v, %v", res, err)
		}
	})
	// A newer step Kensa cannot restore that ran and was recorded as failed
	// (a non-zero exit after a partial change, or a completion that was
	// lost) may still have changed the host, so it counts.
	t.Run("a newer one recorded as failed", func(t *testing.T) {
		f := newUnrestorableFixture(t, map[string]map[string]interface{}{"file_content": {"path": "/etc/issue"}}, "command_exec")
		target := f.commit(t, "web1", "file_content")
		f.handlers["command_exec"].ApplyErr = errors.New("exit 1 after a partial change")
		failed := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: "rule-failed", Transactional: false, Steps: []api.Step{{Index: 0, Mechanism: "command_exec"}}}
		if res, err := f.e.Run(f.ctx, NewFakeTransport(), failed, false); err == nil && res.Status == api.StatusCommitted {
			t.Fatalf("the failing fixture committed: %+v", res)
		}
		calls := f.handlers["file_content"].RollbackCalls
		_, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), target)
		var ne *NewerTransactionError
		if !errors.As(err, &ne) || !strings.Contains(err.Error(), failed.ID.String()) || !strings.Contains(err.Error(), "--accept-unrestorable="+failed.ID.String()) {
			t.Fatalf("a rollback under a newer failed command_exec was not refused naming it: %v", err)
		}
		if f.handlers["file_content"].RollbackCalls != calls {
			t.Fatal("the refused rollback reached the host")
		}
	})
}

// The acceptance is recorded in the same write as the rollback's outcome:
// when recording it fails, neither is recorded, so the transaction is not
// left rolled back with no trace of what the rollback ran past, and the
// accepted rollback can be run again.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestTheAcceptanceIsRecordedWithTheRollbackOrNotAtAll(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	f := newUnrestorableFixture(t, map[string]map[string]interface{}{"file_content": {"path": "/etc/issue"}}, "command_exec")
	older := f.commit(t, "web1", "file_content")
	newer := f.commitUnrestorable(t, "web1", "command_exec")
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TRIGGER fail_acceptance BEFORE INSERT ON rollback_events WHEN NEW.source = 'unrestorable_accepted' BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	res, err := f.e.RollbackTransaction(api.WithAcceptedUnrestorable(f.ctx, newer.ID), NewFakeTransport(), older)
	if err != nil {
		t.Fatal(err)
	}
	if res.Success || !res.PartialRestore || !strings.Contains(res.Detail, "WARNING") {
		t.Fatalf("a rollback whose outcome could not be recorded was not reported so: %+v", res)
	}
	notes, err := f.s.UnrestorableAccepted(f.ctx, older.ID)
	if err != nil {
		t.Fatal(err)
	}
	if status := f.status(t, older.ID); status == "rolled_back" && len(notes) == 0 {
		t.Fatal("the transaction is recorded rolled back with no record of the acceptance")
	}
	if _, err := db.Exec(`DROP TRIGGER fail_acceptance`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	res, err = f.e.RollbackTransaction(api.WithAcceptedUnrestorable(f.ctx, newer.ID), NewFakeTransport(), older)
	if err != nil || res.Success || !res.PartialRestore {
		t.Fatalf("the accepted rollback could not be run again: %+v, %v", res, err)
	}
	if notes, err := f.s.UnrestorableAccepted(f.ctx, older.ID); err != nil || len(notes) != 1 || f.status(t, older.ID) != "rolled_back" {
		t.Fatalf("the rerun did not record both: notes %q, status %s, %v", notes, f.status(t, older.ID), err)
	}
}

// The --start pre-check builds a member's targets as the member's own
// rollback does: a step still pending on its safety record is restored, so
// it is a target even when the run recorded it as failed.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestRestoreTargetsForRecordIncludesPendingSteps(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	rec := &api.TransactionRecord{
		ID:        uuid.New(),
		Status:    api.StatusErrored,
		Steps:     []api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: false}},
		PreStates: []api.PreState{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Data: map[string]interface{}{"path": "/boot/grub2/grub.cfg"}}},
	}
	if got := RestoreTargetsForRecord(rec, nil); len(got) != 0 {
		t.Fatalf("a failed step with no pending mark is a target: %+v", got)
	}
	got := RestoreTargetsForRecord(rec, &store.Resolution{Pending: []int{0}})
	if len(got) != 1 || !UnrestorableReaches([]string{"grub_parameter_set"}, got) {
		t.Fatalf("a pending step is not a target the pre-check checks: %+v", got)
	}
}
