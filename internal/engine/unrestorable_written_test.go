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
// saved state it may have written is refused before any change, as for a
// step Kensa cannot restore, whether the newer run was transactional (and
// rolled its other steps back) or not. It may have written the saved state
// when a path one names is, contains or lies under a path the other names
// (with /etc/fstab for mount_option_set), or when both name the same
// resource no path names (a sysctl key), or, for config_set and
// mount_option_set against their own kind, the same line. Any package
// step reaches any package rollback, any unit step any unit rollback, and
// any audit_rule_set step any audit_rule_set rollback (relations among
// them are not known, so this fails closed); a sysctl key matches written
// with "/" or ".", the forwarding keys of one IP family are one key, and
// the IPv4 accept_redirects keys are one with IPv4 forwarding; a
// kernel module matches with "-" or "_". A step on another file, key,
// module or mount does not count, and a mount point is not a path the step
// writes. A failed step a rollback_events row records as restored does
// not count (the row is inserted here; TestAFailedStepAManualRollbackRestoredNoLongerHoldsAnOlderOne
// writes it through a manual rollback). Accepted by name,
// the older rollback runs and is partial.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestANewerFailedCapturableStepCountsAgainstWhatItMayHaveWritten(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	type side struct {
		m string
		d map[string]interface{}
	}
	issue := side{"file_content", map[string]interface{}{"path": "/etc/issue", "content": "before\n"}}
	for _, tc := range []struct {
		name          string
		target, newer side
		transactional bool
		restored      bool
		refused       bool
	}{
		{"same path, non-transactional", issue, issue, false, false, true},
		{"same path, transactional", issue, issue, true, false, true},
		{"another file of the same mechanism", issue, side{"file_content", map[string]interface{}{"path": "/etc/motd", "content": "x\n"}}, true, false, false},
		{"another mechanism on the same path", issue, side{"config_set", map[string]interface{}{"file": "/etc/issue", "key": "x"}}, true, false, true},
		{"a failed step on a directory over an older file under it", side{"cron_job", map[string]interface{}{"path": "/etc/cron.d/kensa-aide", "prior_content": ""}}, side{"file_permissions", map[string]interface{}{"path": "/etc/cron.d", "mode": "0700"}}, true, false, true},
		{"a failed step on a file under an older directory target", side{"file_permissions", map[string]interface{}{"path": "/etc/cron.d", "mode": "0700"}}, side{"cron_job", map[string]interface{}{"path": "/etc/cron.d/kensa-aide", "prior_content": ""}}, true, false, true},
		{"a sibling whose name only begins with the path", issue, side{"file_content", map[string]interface{}{"path": "/etc/issue.net", "content": "x\n"}}, true, false, false},
		{"config_set on another file", side{"config_set", map[string]interface{}{"file": "/etc/ssh/sshd_config", "key": "PermitRootLogin"}}, side{"config_set", map[string]interface{}{"file": "/etc/login.defs", "key": "PASS_MAX_DAYS"}}, true, false, false},
		{"config_set on another key of the same file", side{"config_set", map[string]interface{}{"file": "/etc/ssh/sshd_config", "key": "PermitRootLogin"}}, side{"config_set", map[string]interface{}{"file": "/etc/ssh/sshd_config", "key": "MaxAuthTries"}}, true, false, false},
		{"config_set on the same key", side{"config_set", map[string]interface{}{"file": "/etc/ssh/sshd_config", "key": "PermitRootLogin"}}, side{"config_set", map[string]interface{}{"file": "/etc/ssh/sshd_config", "key": "PermitRootLogin"}}, true, false, true},
		{"a remount of /var under /var/log/audit", side{"file_permissions", map[string]interface{}{"path": "/var/log/audit/audit.log"}}, side{"mount_option_set", map[string]interface{}{"mount_point": "/var", "option": "nodev"}}, true, false, false},
		{"mount_option_set over /etc/fstab, which it writes", side{"file_content", map[string]interface{}{"path": "/etc/fstab", "content": "x\n"}}, side{"mount_option_set", map[string]interface{}{"mount_point": "/tmp", "option": "nodev"}}, true, false, true},
		{"mount_option_set on another mount", side{"mount_option_set", map[string]interface{}{"mount_point": "/tmp", "option": "nodev"}}, side{"mount_option_set", map[string]interface{}{"mount_point": "/var", "option": "nodev"}}, true, false, false},
		{"the same sysctl key", side{"sysctl_set", map[string]interface{}{"key": "net.ipv4.ip_forward", "persist_file": "/etc/sysctl.d/a.conf"}}, side{"sysctl_set", map[string]interface{}{"key": "net.ipv4.ip_forward", "persist_file": "/etc/sysctl.d/b.conf"}}, true, false, true},
		{"another sysctl key", side{"sysctl_set", map[string]interface{}{"key": "net.ipv4.ip_forward", "persist_file": "/etc/sysctl.d/a.conf"}}, side{"sysctl_set", map[string]interface{}{"key": "kernel.dmesg_restrict", "persist_file": "/etc/sysctl.d/b.conf"}}, true, false, false},
		{"an unrelated resource", issue, side{"sysctl_set", map[string]interface{}{"key": "net.ipv4.ip_forward", "persist_file": "/etc/sysctl.d/99-kensa.conf"}}, true, false, false},
		{"a failed step recorded as restored", issue, issue, false, true, false},
		{"a failed apt install against another package's removal", side{"apt_absent", map[string]interface{}{"name": "systemd-timesyncd"}}, side{"apt_present", map[string]interface{}{"name": "chrony"}}, true, false, true},
		{"a failed package removal against another package's removal", side{"package_absent", map[string]interface{}{"name": "nfs-utils"}}, side{"package_absent", map[string]interface{}{"name": "gssproxy"}}, true, false, true},
		{"a failed unit enable against another unit's mask", side{"service_masked", map[string]interface{}{"name": "nftables"}}, side{"service_enabled", map[string]interface{}{"name": "firewalld"}}, true, false, true},
		{"a unit named with and without .service", side{"service_disabled", map[string]interface{}{"name": "sshd"}}, side{"service_enabled", map[string]interface{}{"name": "sshd.service"}}, true, false, true},
		{"a kernel module named with - and _", side{"kernel_module_disable", map[string]interface{}{"module": "usb-storage", "path": "/etc/modprobe.d/usb-storage.conf"}}, side{"kernel_module_disable", map[string]interface{}{"module": "usb_storage", "path": "/etc/modprobe.d/usb_storage.conf"}}, true, false, true},
		{"another kernel module", side{"kernel_module_disable", map[string]interface{}{"module": "usb-storage", "path": "/etc/modprobe.d/usb-storage.conf"}}, side{"kernel_module_disable", map[string]interface{}{"module": "cramfs", "path": "/etc/modprobe.d/cramfs.conf"}}, true, false, false},
		{"a sysctl key named with / and .", side{"sysctl_set", map[string]interface{}{"key": "net.ipv4.ip_forward", "persist_file": "/etc/sysctl.d/a.conf"}}, side{"sysctl_set", map[string]interface{}{"key": "net/ipv4/ip_forward", "persist_file": "/etc/sysctl.d/b.conf"}}, true, false, true},
		{"ip_forward against conf.all.forwarding", side{"sysctl_set", map[string]interface{}{"key": "net.ipv4.conf.all.forwarding", "persist_file": "/etc/sysctl.d/a.conf"}}, side{"sysctl_set", map[string]interface{}{"key": "net.ipv4.ip_forward", "persist_file": "/etc/sysctl.d/b.conf"}}, true, false, true},
		{"ipv4 conf.default.forwarding against conf.all.forwarding", side{"sysctl_set", map[string]interface{}{"key": "net.ipv4.conf.default.forwarding", "persist_file": "/etc/sysctl.d/a.conf"}}, side{"sysctl_set", map[string]interface{}{"key": "net.ipv4.conf.all.forwarding", "persist_file": "/etc/sysctl.d/b.conf"}}, true, false, true},
		{"ipv6 conf.default.forwarding against conf.all.forwarding", side{"sysctl_set", map[string]interface{}{"key": "net.ipv6.conf.default.forwarding", "persist_file": "/etc/sysctl.d/a.conf"}}, side{"sysctl_set", map[string]interface{}{"key": "net.ipv6.conf.all.forwarding", "persist_file": "/etc/sysctl.d/b.conf"}}, true, false, true},
		{"a failed accept_redirects step against an older ip_forward", side{"sysctl_set", map[string]interface{}{"key": "net.ipv4.ip_forward", "persist_file": "/etc/sysctl.d/a.conf"}}, side{"sysctl_set", map[string]interface{}{"key": "net.ipv4.conf.all.accept_redirects", "persist_file": "/etc/sysctl.d/b.conf"}}, true, false, true},
		{"a dotted interface name, dotted spelling", side{"sysctl_set", map[string]interface{}{"key": "net.ipv4.ip_forward", "persist_file": "/etc/sysctl.d/a.conf"}}, side{"sysctl_set", map[string]interface{}{"key": "net.ipv4.conf.eth0/1.forwarding", "persist_file": "/etc/sysctl.d/b.conf"}}, true, false, true},
		{"a dotted interface name, slash spelling, with a trailing space", side{"sysctl_set", map[string]interface{}{"key": "net.ipv4.ip_forward", "persist_file": "/etc/sysctl.d/a.conf"}}, side{"sysctl_set", map[string]interface{}{"key": "net/ipv4/conf/eth0.1/forwarding ", "persist_file": "/etc/sysctl.d/b.conf"}}, true, false, true},
		{"ipv6 accept_redirects against ipv4 forwarding", side{"sysctl_set", map[string]interface{}{"key": "net.ipv4.ip_forward", "persist_file": "/etc/sysctl.d/a.conf"}}, side{"sysctl_set", map[string]interface{}{"key": "net.ipv6.conf.all.accept_redirects", "persist_file": "/etc/sysctl.d/b.conf"}}, true, false, false},
		{"ipv4 forwarding against ipv6 forwarding", side{"sysctl_set", map[string]interface{}{"key": "net.ipv6.conf.all.forwarding", "persist_file": "/etc/sysctl.d/a.conf"}}, side{"sysctl_set", map[string]interface{}{"key": "net.ipv4.ip_forward", "persist_file": "/etc/sysctl.d/b.conf"}}, true, false, false},
		{"two audit rule steps on different files", side{"audit_rule_set", map[string]interface{}{"path": "/etc/audit/rules.d/50-a.rules"}}, side{"audit_rule_set", map[string]interface{}{"path": "/etc/audit/rules.d/60-b.rules"}}, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caps := map[string]map[string]interface{}{tc.target.m: tc.target.d, tc.newer.m: tc.newer.d}
			f := newUnrestorableFixture(t, caps)
			f.handlers[tc.target.m].CapturePreState = &api.PreState{Mechanism: tc.target.m, Data: tc.target.d}
			older := f.commit(t, "web1", tc.target.m)
			f.handlers[tc.newer.m].CapturePreState = &api.PreState{Mechanism: tc.newer.m, Data: tc.newer.d}
			newer := f.runFailing(t, "web1", tc.newer.m, tc.transactional)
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
			h := f.handlers[tc.target.m]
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
			for _, want := range []string{"nothing was changed", newer.ID.String(), "failed " + tc.newer.m, "--accept-unrestorable=" + newer.ID.String()} {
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
	found, err := f.s.NewerUnrestorableOn(f.ctx, store.HostNames("web1"), older.ID)
	if err != nil || len(found) != 0 {
		t.Fatalf("stored checks or a step that runs nothing on the host were counted: %+v, %v", found, err)
	}
	if res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older); err != nil || !res.Success {
		t.Fatalf("a rollback with stored checks around it was not a success: %+v, %v", res, err)
	}
}

// TestRecoverCutChild is the process cutRun cuts off: it runs one
// transaction on web1 with a step of each mechanism named, in order,
// transactional unless one is command_exec (as preflight requires), and
// exits when the run is about to record its outcome. Run alone, it does
// nothing.
func TestRecoverCutChild(t *testing.T) {
	db := os.Getenv("KENSA_TEST_RECOVER_CUT_DB")
	if db == "" {
		t.Skip("run by cutAndRecover")
	}
	s, err := store.OpenSQLite(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	mechs := strings.Split(os.Getenv("KENSA_TEST_RECOVER_CUT_MECH"), ",")
	e := New(WithStore(recoverCutStore{s}), WithRegistry(recoverFixtureRegistry()))
	txn := &api.Transaction{ID: uuid.MustParse(os.Getenv("KENSA_TEST_RECOVER_CUT_ID")), HostID: "web1", RuleID: "rule-" + strings.Join(mechs, "-"), StartedAt: time.Now().UTC(),
		Transactional: !strings.Contains(os.Getenv("KENSA_TEST_RECOVER_CUT_MECH"), "command_exec")}
	for i, m := range mechs {
		txn.Steps = append(txn.Steps, api.Step{Index: i, Mechanism: m})
	}
	res, err := e.Run(context.Background(), NewFakeTransport(), txn, false)
	t.Fatalf("the run was not cut off: %+v %v", res, err)
}

// cutRun runs, in a child process on the store at path, a transaction id
// with a step of each of mechs (comma-separated), cut off after its steps
// ran and before its outcome was recorded.
func cutRun(t *testing.T, path string, id uuid.UUID, mechs string) {
	t.Helper()
	ctx := context.Background()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, binary, "-test.run=^TestRecoverCutChild$")
	cmd.Env = append(os.Environ(), "KENSA_TEST_RECOVER_CUT_DB="+path, "KENSA_TEST_RECOVER_CUT_ID="+id.String(), "KENSA_TEST_RECOVER_CUT_MECH="+mechs)
	out, err := cmd.CombinedOutput()
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 77 {
		t.Fatalf("the run was not cut off at its outcome: %v\n%s", err, out)
	}
}

// cutAndRecover cuts off a run of one step of mechanism mech (see cutRun),
// then finishes it with recover and returns the report.
func cutAndRecover(t *testing.T, e *Engine, path string, id uuid.UUID, mech string) *RecoveryReport {
	t.Helper()
	ctx := context.Background()
	cutRun(t, path, id, mech)
	report, err := e.RecoverReport(ctx, NewFakeTransport(), "web1")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Results) != 1 && len(report.Refusals) == 1 {
		report, err = e.RecoverAcknowledged(ctx, NewFakeTransport(), "web1", id)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(report.Results) != 1 || report.Results[0].Status != api.StatusRecovered {
		t.Fatalf("recover did not finish the transaction: %+v", report)
	}
	return report
}

// A transaction kensa recover finished reports the host unchanged only
// when no step it may have run is one Kensa cannot restore: recovery
// restores a capturable step, and a command_exec that may have run stays.
//
// @spec recovery-replay
// @ac AC-33
func TestARecoveredUnrestorableStepIsNotReportedHostUnchanged(t *testing.T) {
	t.Run("recovery-replay/AC-33", func(t *testing.T) {})
	for _, tc := range []struct {
		mech      string
		unchanged bool
	}{{"command_exec", false}, {"file_content", true}} {
		t.Run(tc.mech, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "s.db")
			s, err := store.OpenSQLite(context.Background(), path)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			e := New(WithStore(s), WithRegistry(recoverFixtureRegistry()))
			report := cutAndRecover(t, e, path, uuid.New(), tc.mech)
			if got := report.Results[0].HostUnchanged; got != tc.unchanged {
				t.Fatalf("HostUnchanged = %v, want %v, for a recovered %s: %+v", got, tc.unchanged, tc.mech, report.Results[0])
			}
		})
	}
}

// A cut run of a capturable step and a command_exec whose first recovery
// failed to restore the capturable step is resumed by a later recovery and
// recorded rolled back; that outcome is not reported as leaving the host
// unchanged, since the command_exec may have run and no rollback restores
// it. A resumed run of capturable steps only still is.
//
// @spec recovery-replay
// @ac AC-33
func TestAResumedRestorationUnderAnUnrestorableStepIsNotReportedHostUnchanged(t *testing.T) {
	t.Run("recovery-replay/AC-33", func(t *testing.T) {})
	for _, tc := range []struct {
		mechs     string
		unchanged bool
	}{{"file_content,command_exec", false}, {"file_content", true}} {
		t.Run(tc.mechs, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "s.db")
			s, err := store.OpenSQLite(ctx, path)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			file := &FakeHandler{HandlerName: "file_content", IsCapturable: true, CapturePreState: &api.PreState{Mechanism: "file_content", Data: map[string]interface{}{"path": "/etc/issue"}},
				RollbackErr: errors.New("injected: restore failed")}
			reg := handler.NewRegistry()
			reg.Register(file)
			reg.Register(&FakeHandler{HandlerName: "command_exec", IsCapturable: false})
			e := New(WithStore(s), WithRegistry(reg))
			id := uuid.New()
			cutRun(t, path, id, tc.mechs)

			first, err := e.RecoverReport(ctx, NewFakeTransport(), "web1")
			if err != nil || len(first.Results) != 1 || first.Results[0].Status != api.StatusRollbackFailed || first.Results[0].HostUnchanged {
				t.Fatalf("the first recovery did not fail its restore: %+v %v", first, err)
			}
			file.RollbackErr = nil
			second, err := e.RecoverReport(ctx, NewFakeTransport(), "web1")
			if err != nil || len(second.Results) != 1 || second.Results[0].Status != api.StatusRolledBack {
				t.Fatalf("the second recovery did not resume the restoration: %+v %v", second, err)
			}
			if got := second.Results[0].HostUnchanged; got != tc.unchanged {
				t.Fatalf("HostUnchanged = %v, want %v, for a resumed %s: %+v", got, tc.unchanged, tc.mechs, second.Results[0])
			}
		})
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
	report := cutAndRecover(t, e, path, newer, "command_exec")
	if report.Results[0].HostUnchanged {
		t.Errorf("recover reports the host unchanged after a command_exec that may have run: %+v", report.Results[0])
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
