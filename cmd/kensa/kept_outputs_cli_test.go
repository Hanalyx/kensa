package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

func eventRows(t *testing.T, dbPath string) int {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM rollback_events`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func fileSums(t *testing.T, paths []string) string {
	t.Helper()
	var b strings.Builder
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%x\n", sha256.Sum256(data))
	}
	return b.String()
}

// --accept-kept-outputs is refused as a usage error, before the store is
// written or the host reached, without --txn, with --start, naming another
// transaction, naming two, naming something that is not an id, or
// together with --accept-unrestorable, each for its own reason, over
// direct SSH. The host's files keep their bytes and no rollback row is
// written.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestRollbackTxn_AcceptKeptOutputsUsageIsRefused(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	t.Setenv("KENSA_NO_AGENT", "1")
	dbPath, paths, ids, sess := committedFixture(t, []*api.TargetIdentity{cliFixtureIdentity(), cliFixtureIdentity()}, true)
	txn := ids[1].String()
	for _, tc := range []struct {
		name, reason string
		args         []string
	}{
		{"without --txn", "applies to --txn only", []string{"--host=fixture.invalid", "--accept-kept-outputs=" + txn, "--list"}},
		{"with --start", "applies to --txn only", []string{"--start", sess.String(), "--host=fixture.invalid", "--accept-kept-outputs=" + txn}},
		{"another transaction", "does not name the transaction given to --txn", []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=" + ids[0].String()}},
		{"two ids", "names one transaction", []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=" + txn, "--accept-kept-outputs=" + txn}},
		{"two ids in one value", "it takes one transaction id", []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=" + txn + "," + ids[0].String()}},
		{"not an id", "it takes one transaction id", []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=yes"}},
		{"with --accept-unrestorable", "cannot be combined", []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=" + txn, "--accept-unrestorable=" + ids[0].String()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sums, rows := fileSums(t, paths), eventRows(t, dbPath)
			err := runRollback(context.Background(), dbPath, append(tc.args, "--quiet"))
			if err == nil || !IsUsageError(err) || !strings.Contains(err.Error(), "accept-kept-outputs") || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("not refused as a usage error naming the flag and %q: %v", tc.reason, err)
			}
			if fileSums(t, paths) != sums || eventRows(t, dbPath) != rows {
				t.Fatal("a refused acceptance changed a file or wrote a row")
			}
		})
	}
}

// A transaction whose kept-outputs partial was accepted is labeled in the
// text of --info, --list --detail and history, with the files kept and
// their sha256, and in the --start text by rule and transaction only; the
// JSON of --info and history is unchanged.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestAKeptOutputsAcceptanceIsLabeledInText(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	ctx := context.Background()
	dbPath, _, ids, sess := committedFixture(t, []*api.TargetIdentity{cliFixtureIdentity(), cliFixtureIdentity()}, true)
	kept := "kept as they are now: /etc/audit/audit.rules sha256 " + strings.Repeat("ab", 32) + "; /etc/audit/audit.rules.prev sha256 " + strings.Repeat("cd", 32)
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	results := []api.RollbackResult{{StepIndex: 0, Mechanism: "audit_rule_set", PartialRestore: true, Detail: "drop-in restored; but " + kept}}
	if err := s.PersistKeptOutputs(ctx, ids[1], results, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.PersistAcceptedPartial(ctx, ids[1], results, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	label := "rolled back except audit outputs kept, accepted with --accept-kept-outputs"
	for _, argv := range [][]string{
		{"--db", dbPath, "rollback", "--info", sess.String()},
		{"--db", dbPath, "rollback", "--list", "--detail"},
		{"--db", dbPath, "history"},
	} {
		code, out, errOut := runCLICapture(t, argv...)
		if code != 0 {
			t.Fatalf("%v exited %d: %s", argv, code, errOut)
		}
		if strings.Count(out, label) != 1 || !strings.Contains(out, kept) {
			t.Errorf("%v does not label the accepted transaction once with the files kept:\n%s", argv, out)
		}
	}
	for _, argv := range [][]string{
		{"--db", dbPath, "rollback", "--info", sess.String(), "--format", "json"},
		{"--db", dbPath, "history", "--format", "json"},
	} {
		code, out, _ := runCLICapture(t, argv...)
		if code != 0 || strings.Contains(out, "accept") || strings.Contains(out, "files_restored") {
			t.Errorf("%v JSON changed: %d\n%s", argv, code, out)
		}
	}
	var b bytes.Buffer
	writeRollbackStartText(&b, &rollbackStartResult{SessionID: sess.String(), KeptOutputsAccepted: []rollbackStartSkipped{{RuleID: "rule-b", TransactionID: ids[1].String()}}})
	if !strings.Contains(b.String(), label) || !strings.Contains(b.String(), "rule-b ("+ids[1].String()+")") {
		t.Errorf("--start text does not list the accepted transaction:\n%s", b.String())
	}
}

// In agent mode --accept-kept-outputs is refused as a usage error before
// the host is reached, so no agent is bootstrapped on it: a kept-outputs
// partial is recorded only over direct SSH, and the agent's rollback over
// audit netlink does not check the audit outputs, so an acceptance there would be dropped
// while the rollback records a full restore. The host's files keep their
// bytes and no rollback row is written. Over direct SSH the same command
// gets past the CLI and reaches the engine, which refuses it before any
// change because no kept-outputs partial of the transaction is recorded.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestTheKeptOutputsAcceptanceIsRefusedInAgentMode(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	dbPath, paths, ids, _ := committedFixture(t, []*api.TargetIdentity{cliFixtureIdentity(), cliFixtureIdentity()}, true)
	txn := ids[1].String()
	args := []string{"--txn", txn, "--host=fixture.invalid", "--accept-kept-outputs=" + txn, "--quiet"}
	for _, env := range []string{"", "0", "true"} {
		t.Run("KENSA_NO_AGENT="+env, func(t *testing.T) {
			t.Setenv("KENSA_NO_AGENT", env)
			sums, rows := fileSums(t, paths), eventRows(t, dbPath)
			err := runRollback(context.Background(), dbPath, args)
			if err == nil || !IsUsageError(err) || !strings.Contains(err.Error(), "KENSA_NO_AGENT=1") || !strings.Contains(err.Error(), "nothing was changed") {
				t.Fatalf("not refused in agent mode as a usage error naming KENSA_NO_AGENT=1: %v", err)
			}
			if fileSums(t, paths) != sums || eventRows(t, dbPath) != rows {
				t.Fatal("a refused acceptance changed a file or wrote a row")
			}
		})
	}
	t.Run("KENSA_NO_AGENT=1", func(t *testing.T) {
		t.Setenv("KENSA_NO_AGENT", "1")
		sums, rows := fileSums(t, paths), eventRows(t, dbPath)
		err := runRollback(context.Background(), dbPath, args)
		if err == nil || IsUsageError(err) || !strings.Contains(err.Error(), engine.ErrNoKeptOutputs.Error()) {
			t.Fatalf("over direct SSH the acceptance did not reach the engine's check: %v", err)
		}
		if fileSums(t, paths) != sums || eventRows(t, dbPath) != rows {
			t.Fatal("an acceptance the engine refused changed a file or wrote a row")
		}
	})
}

// The line a rollback given --accept-kept-outputs prints says what was
// recorded, and the command exits 0 only when this rollback recorded the
// acceptance or nothing was left to accept: a recorded acceptance; a
// kept-only ending whose record failed, even with an acceptance read back;
// a failed read-back; a kept-only ending missing from the store; an
// acceptance in the store this rollback did not record; a runtime-residue
// ending whose record failed; a final runtime-residue outcome, which needs
// no acceptance; a full rollback; and any other ending.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestTheAcceptanceLineSaysWhatWasRecorded(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	id := uuid.New()
	boom := errors.New("disk I/O error")
	read := func(r engine.KeptOutputsAcceptanceReport, accepted bool, readErr error) keptOutputsAcceptanceRead {
		return keptOutputsAcceptanceRead{KeptOutputsAcceptanceReport: r, accepted: accepted, readErr: readErr}
	}
	for _, tc := range []struct {
		name string
		read keptOutputsAcceptanceRead
		ok   bool
		says []string
	}{
		{"accepted", read(engine.KeptOutputsAcceptanceReport{KeptOnly: true}, true, nil), true, []string{"accepted with --accept-kept-outputs", "as this rollback left them", "can go on"}},
		{"recording failed", read(engine.KeptOutputsAcceptanceReport{KeptOnly: true, PersistErr: boom}, false, nil), false, []string{"ended with only the audit outputs kept", "recording the acceptance failed (disk I/O error)", "nothing was accepted", "still wait"}},
		{"recording failed, an older acceptance read back", read(engine.KeptOutputsAcceptanceReport{KeptOnly: true, PersistErr: boom}, true, nil), false, []string{"recording the acceptance failed (disk I/O error)", "still wait"}},
		{"read-back failed", read(engine.KeptOutputsAcceptanceReport{KeptOnly: true}, false, boom), false, []string{"reading back", "(disk I/O error)", "unknown", "kensa history --txn " + id.String()}},
		{"kept-only but not in the store", read(engine.KeptOutputsAcceptanceReport{KeptOnly: true}, false, nil), false, []string{"ended with only the audit outputs kept", "not in the store", "still wait"}},
		{"in the store but not recorded by this rollback", read(engine.KeptOutputsAcceptanceReport{}, true, nil), false, []string{"did not record", "kensa history --txn " + id.String()}},
		{"runtime residue, recording failed", read(engine.KeptOutputsAcceptanceReport{Residue: true, ResidueErr: boom}, false, nil), false, []string{"not needed and was not recorded", "left only running state", "recording that outcome failed (disk I/O error)", "still wait"}},
		{"runtime residue", read(engine.KeptOutputsAcceptanceReport{Residue: true}, false, nil), false, []string{"not needed and was not recorded", "left only running state", "recorded as final", "go on"}},
		{"restored", keptOutputsAcceptanceRead{restored: true}, true, []string{"not needed and was not recorded", "restored every step"}},
		{"another ending", keptOutputsAcceptanceRead{}, false, []string{"was not recorded", "did not end with only the audit outputs kept", "still wait"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line, ok := keptOutputsAcceptanceNote(id, tc.read)
			if ok != tc.ok {
				t.Errorf("exit 0 = %v, want %v", ok, tc.ok)
			}
			for _, want := range append(tc.says, "kensa rollback --txn "+id.String()+": ") {
				if !strings.Contains(line, want) {
					t.Errorf("the line does not say %q:\n%s", want, line)
				}
			}
		})
	}
}

// netlinkAgent stands for the agent's rollback over audit netlink, which
// reports success without checking the audit outputs. It counts the
// rollbacks it is sent.
type netlinkAgent struct{ rollbacks int }

func (a *netlinkAgent) Apply(_ context.Context, m string, _ api.Params, _ *api.PreState) (*api.StepResult, error) {
	return &api.StepResult{Mechanism: m, Success: true}, nil
}

func (a *netlinkAgent) Capture(_ context.Context, m string, _ api.Params) (*api.PreState, error) {
	return &api.PreState{Mechanism: m, Capturable: true, Data: map[string]any{"v": m}, CapturedAt: time.Now().UTC()}, nil
}

func (a *netlinkAgent) Rollback(_ context.Context, pre api.PreState) (*api.RollbackResult, error) {
	a.rollbacks++
	return &api.RollbackResult{Mechanism: pre.Mechanism, Success: true, Source: "agent"}, nil
}

func (a *netlinkAgent) ArmDeadman(context.Context, string, int64, []string) (int64, error) {
	return 0, nil
}

func (a *netlinkAgent) CancelDeadman(context.Context, string) (bool, error) { return false, nil }

func auditWithRestoredDropIn() *engine.FakeHandler {
	return &engine.FakeHandler{
		HandlerName: "audit_rule_set", IsCapturable: true,
		CapturePreState: &api.PreState{
			Mechanism: "audit_rule_set", Capturable: true,
			Data: map[string]any{
				"path":          "/etc/audit/rules.d/test.rules",
				"file_existed":  true,
				"prior_content": "original",
			}},
	}
}

// --start in agent mode stops at a newer transaction whose rollback over
// direct SSH kept the audit outputs: its rollback is refused before any
// change, it counts as failed, the older transaction is listed as not
// attempted, nothing is sent to the agent, no row is written, and both
// keep their status.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestRollbackStart_StopsAtAKeptPartialInAgentMode(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "s.db")
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	reg := handler.NewRegistry()
	audit := auditWithRestoredDropIn()
	reg.Register(&engine.FakeHandler{HandlerName: "fake_cap", IsCapturable: true})
	reg.Register(audit)
	shell := engine.New(engine.WithStore(s), engine.WithRegistry(reg))
	commit := func(rule, mechanism string) *api.TransactionRecord {
		txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: rule, Transactional: true, StartedAt: time.Now().UTC(), Steps: []api.Step{{Index: 0, Mechanism: mechanism}}}
		if res, err := shell.Run(ctx, engine.NewFakeTransport(), txn, false); err != nil || res.Status != api.StatusCommitted {
			t.Fatalf("fixture transaction did not commit: %+v, %v", res, err)
		}
		rec, err := s.Get(ctx, txn.ID)
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	older := commit("rule-older", "fake_cap")
	newer := commit("rule-newer", "audit_rule_set")
	audit.RollbackResult = &api.RollbackResult{Success: false, PartialRestore: true, Detail: "drop-in restored; but kept as they are now: /etc/audit/audit.rules sha256 aa; /etc/audit/audit.rules.prev sha256 bb"}
	audit.RollbackOutputsKept = true
	if _, err := shell.RollbackTransaction(ctx, engine.NewFakeTransport(), newer); err != nil {
		t.Fatal(err)
	}
	rows := eventRows(t, dbPath)

	agent := &netlinkAgent{}
	e := engine.New(engine.WithStore(s), engine.WithRegistry(reg), engine.WithAgentClient(agent))
	h := hostRollback{
		rollback: func(ctx context.Context, id uuid.UUID) (*api.RollbackResult, error) {
			rec, err := s.Get(ctx, id)
			if err != nil {
				return nil, err
			}
			return e.RollbackTransaction(ctx, engine.NewFakeTransport(), rec)
		},
		residueStanding: s.RuntimeResidueStanding,
	}
	var result rollbackStartResult
	refs := []store.TxnRef{{TxnID: newer.ID, RuleID: newer.RuleID}, {TxnID: older.ID, RuleID: older.RuleID}}
	rollbackNewestFirst(ctx, refs, h, &result)
	if result.Attempted != 1 || result.Failed != 1 || result.Succeeded != 0 {
		t.Errorf("--start did not stop at the kept partial: %+v", result)
	}
	if len(result.NotAttempted) != 1 || result.NotAttempted[0].TransactionID != older.ID.String() {
		t.Errorf("the older transaction is not listed as not attempted: %+v", result.NotAttempted)
	}
	if len(result.PerTxn) != 1 || !strings.Contains(result.PerTxn[0].Error, "KENSA_NO_AGENT=1 kensa rollback --txn "+newer.ID.String()) {
		t.Errorf("the refusal does not name the direct SSH command: %+v", result.PerTxn)
	}
	if agent.rollbacks != 0 || eventRows(t, dbPath) != rows {
		t.Errorf("a refused rollback reached the agent (%d) or wrote a row", agent.rollbacks)
	}
	for _, id := range []uuid.UUID{newer.ID, older.ID} {
		if rec, err := s.Get(ctx, id); err != nil || rec.Status != api.StatusCommitted {
			t.Errorf("%s status changed: %+v, %v", id, rec, err)
		}
	}
}

// kensa rollback --txn ID --accept-kept-outputs=ID, over direct SSH with a
// stand-in audit handler whose rollback keeps the audit outputs, prints
// the line for what was recorded and exits accordingly: with the
// acceptance's insert failing, it says that recording the acceptance
// failed and exits non-zero with no acceptance written; run again with the
// store working, it says the acceptance was recorded and exits 0.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestTheAcceptanceLineIsWiredToTheRollback(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	dbPath, txn := keptOutputsCLIFixture(t, cliProbeCase(), false)
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	accepted := func() int {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM rollback_events WHERE transaction_id = ? AND source = 'accepted_partial'`, txn.ID.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	id := txn.ID.String()
	argv := []string{"--db", dbPath, "rollback", "--txn", id, "--host=fixture.invalid", "--accept-kept-outputs=" + id}

	if _, err := db.Exec(`CREATE TRIGGER refuse_acceptance BEFORE INSERT ON rollback_events WHEN NEW.source = 'accepted_partial' BEGIN SELECT RAISE(ABORT, 'injected store failure'); END`); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLICapture(t, argv...)
	if code == 0 || !strings.Contains(errOut, "kensa rollback --txn "+id+": this rollback ended with only the audit outputs kept, but recording the acceptance failed (") || !strings.Contains(errOut, "injected store failure") {
		t.Fatalf("a failed acceptance record exited %d without saying so:\n%s", code, errOut)
	}
	if n := accepted(); n != 0 {
		t.Fatalf("accepted_partial rows = %d after a failed record", n)
	}

	if _, err := db.Exec(`DROP TRIGGER refuse_acceptance`); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLICapture(t, argv...)
	if code != 0 || !strings.Contains(errOut, "kensa rollback --txn "+id+": rolled back except audit outputs kept, accepted with --accept-kept-outputs") {
		t.Fatalf("a recorded acceptance exited %d without saying so:\n%s", code, errOut)
	}
	if n := accepted(); n != 1 {
		t.Fatalf("accepted_partial rows = %d, want 1", n)
	}
}

type cliPostWriteResolutionFailure struct {
	*store.SQLite
	id      uuid.UUID
	written bool
}

func (s *cliPostWriteResolutionFailure) PersistRollback(ctx context.Context, id uuid.UUID, results []api.RollbackResult, at time.Time) error {
	err := s.SQLite.PersistRollback(ctx, id, results, at)
	if err == nil && id == s.id {
		s.written = true
	}
	return err
}

func (s *cliPostWriteResolutionFailure) PersistWholeRollback(ctx context.Context, id uuid.UUID, results []api.RollbackResult, at time.Time) error {
	err := s.SQLite.PersistWholeRollback(ctx, id, results, at)
	if err == nil && id == s.id {
		s.written = true
	}
	return err
}

func (s *cliPostWriteResolutionFailure) LoadResolution(ctx context.Context, id uuid.UUID) (*store.Resolution, error) {
	if s.written && id == s.id {
		return nil, errors.New("injected CLI post-write resolution read failure")
	}
	return s.SQLite.LoadResolution(ctx, id)
}

// The actual --txn CLI, with its normal Service wiring, must not print a
// successful acceptance after the inverse was recorded but its safety record
// could not be read back.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestKeptOutputsCLIReportsPostWriteReadUncertainty(t *testing.T) {
	dbPath, txn := keptOutputsCLIFixture(t, cliProbeCase(), false)
	t.Setenv("KENSA_NO_AGENT", "1")
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	fault := &cliPostWriteResolutionFailure{SQLite: st, id: txn.ID}
	reg := handler.NewRegistry()
	reg.Register(&engine.FakeHandler{HandlerName: "audit_rule_set", IsCapturable: true, RollbackResult: &api.RollbackResult{Success: true}})
	rollbackTxnEngineOptions = func() []engine.Option { return []engine.Option{engine.WithStore(fault), engine.WithRegistry(reg)} }
	id := txn.ID.String()
	code, out, errOut := runCLICapture(t, "--db", dbPath, "rollback", "--txn", id, "--host=fixture.invalid", "--accept-kept-outputs="+id)
	if code == 0 || !fault.written || !strings.Contains(errOut, "safety record could not be read back") ||
		!strings.Contains(errOut, "rollback outcome unconfirmed:") || strings.Contains(errOut, "rollback incomplete:") ||
		!strings.Contains(errOut, "injected CLI post-write resolution read failure") ||
		!strings.Contains(errOut, store.KensaCommand(dbPath, "history")+" --txn "+id) ||
		strings.Contains(errOut, "still wait") || strings.Contains(errOut, "restored every step") ||
		strings.Contains(errOut, "rollbacks of older transactions on this host can go on") ||
		strings.Contains(out, "accepted with --accept-kept-outputs") {
		t.Fatalf("post-write CLI outcome: code=%d written=%v stdout=%q stderr=%q", code, fault.written, out, errOut)
	}
	var reply api.RollbackResult
	if err := json.Unmarshal([]byte(out), &reply); err != nil || reply.Success || reply.PartialRestore {
		t.Fatalf("CLI printed a settled success or an unreadable result: %+v %v", reply, err)
	}
	// Read independently through the real SQLite store rather than the
	// fault-injecting engine wrapper.
	check, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	record, err := check.Get(ctx, txn.ID)
	if err != nil || record == nil || record.Status != api.StatusRolledBack {
		t.Fatalf("durable status: %+v %v", record, err)
	}
	marker, err := check.LoadResolution(ctx, txn.ID)
	if err != nil || marker == nil || !marker.Resolved || len(marker.Pending) != 0 {
		t.Fatalf("durable marker: %+v %v", marker, err)
	}
}

// @spec cli-rollback-session-aware
// @ac AC-15
func TestPlainRollbackTxnReportsPostWriteReadUncertainty(t *testing.T) {
	dbPath, paths, ids, _ := committedFixture(t, []*api.TargetIdentity{cliFixtureIdentity()}, false)
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fault := &cliPostWriteResolutionFailure{SQLite: st, id: ids[0]}
	prev := rollbackTxnEngineOptions
	t.Cleanup(func() { rollbackTxnEngineOptions = prev })
	rollbackTxnEngineOptions = func() []engine.Option { return []engine.Option{engine.WithStore(fault)} }
	id := ids[0].String()
	code, out, errOut := runCLICapture(t, "--db", dbPath, "rollback", "--txn", id, "--host=fixture.invalid")
	if b, err := os.ReadFile(paths[0]); err != nil || string(b) != "before-0\n" {
		t.Fatalf("restored file: %q %v", b, err)
	}
	record, err := st.Get(ctx, ids[0])
	if !fault.written || err != nil || record == nil || record.Status != api.StatusRolledBack {
		t.Fatalf("written=%v durable status: %+v %v", fault.written, record, err)
	}
	marker, err := st.LoadResolution(ctx, ids[0])
	if err != nil || marker == nil || !marker.Resolved || len(marker.Pending) != 0 {
		t.Fatalf("durable marker: %+v %v", marker, err)
	}
	var reply api.RollbackResult
	if err := json.Unmarshal([]byte(out), &reply); err != nil || reply.Success || reply.PartialRestore ||
		!strings.Contains(reply.Detail, "injected CLI post-write resolution read failure") {
		t.Fatalf("unexpected rollback reply: %+v %v", reply, err)
	}
	if code == 0 || !strings.Contains(errOut, "rollback outcome unconfirmed:") ||
		!strings.Contains(errOut, store.KensaCommand(dbPath, "history")+" --txn "+id) ||
		!strings.Contains(errOut, "step 0 file_content: restored") || strings.Contains(errOut, "rollback incomplete:") {
		t.Fatalf("post-write rollback was misreported: code=%d stderr=%q", code, errOut)
	}
}

// An actual --start command must stop at the newest member when its inverse
// was recorded but its safety record could not be read back. The older
// member's host bytes and durable row stay as they were.
//
// @spec cli-rollback-session-aware
// @ac AC-15
func TestRollbackStartStopsAfterPostWriteReadFailure(t *testing.T) {
	dbPath, paths, ids, sid := committedFixture(t, []*api.TargetIdentity{cliFixtureIdentity(), cliFixtureIdentity()}, true)
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	fault := &cliPostWriteResolutionFailure{SQLite: st, id: ids[1]}
	prev := rollbackTxnEngineOptions
	t.Cleanup(func() { rollbackTxnEngineOptions = prev })
	rollbackTxnEngineOptions = func() []engine.Option { return []engine.Option{engine.WithStore(fault)} }
	code, out, errOut := runCLICapture(t, "--db", dbPath, "rollback", "--start", sid.String(), "--host=fixture.invalid", "--format=json")
	var reply rollbackStartResult
	if err := json.Unmarshal([]byte(out), &reply); err != nil {
		t.Fatalf("decode --start result: %v; stdout=%q stderr=%q", err, out, errOut)
	}
	if code == 0 || !fault.written || reply.Attempted != 1 || reply.Failed != 1 || reply.Succeeded != 0 ||
		len(reply.PerTxn) != 1 || reply.PerTxn[0].Success || !strings.Contains(reply.PerTxn[0].Error, "cannot be confirmed") ||
		len(reply.NotAttempted) != 1 || reply.NotAttempted[0].TransactionID != ids[0].String() ||
		!strings.Contains(errOut, "rollback failed or could not be confirmed") || strings.Contains(errOut, "rollback succeeded") {
		t.Fatalf("--start asserted a completed rollback or dispatched older work: code=%d reply=%+v stderr=%q", code, reply, errOut)
	}
	check, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i, want := range []api.TransactionStatus{api.StatusCommitted, api.StatusRolledBack} {
		rec, err := check.Get(ctx, ids[i])
		if err != nil || rec == nil || rec.Status != want {
			t.Fatalf("durable member %d: %+v %v, want %s", i, rec, err, want)
		}
		var events int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rollback_events WHERE transaction_id = ?`, ids[i].String()).Scan(&events); err != nil {
			t.Fatal(err)
		}
		if (i == 0 && events != 0) || (i == 1 && events == 0) {
			t.Errorf("member %d has %d rollback event(s)", i, events)
		}
	}
	marker, err := check.LoadResolution(ctx, ids[1])
	if err != nil || marker == nil || !marker.Resolved || len(marker.Pending) != 0 {
		t.Fatalf("newest durable marker: %+v %v", marker, err)
	}
	if b, err := os.ReadFile(paths[0]); err != nil || string(b) != "changed-0\n" {
		t.Fatalf("older file was touched: %q %v", b, err)
	}
	if b, err := os.ReadFile(paths[1]); err != nil || string(b) != "before-1\n" {
		t.Fatalf("newer inverse did not run: %q %v", b, err)
	}
}

func TestSessionStopsOlderDispatchAfterUnconfirmedRead(t *testing.T) {
	ids := []uuid.UUID{uuid.New(), uuid.New(), uuid.New()}
	refs := []store.TxnRef{{TxnID: ids[0], RuleID: "runtime"}, {TxnID: ids[1], RuleID: "unconfirmed"}, {TxnID: ids[2], RuleID: "older"}}
	var calls []uuid.UUID
	h := hostRollback{
		rollback: func(_ context.Context, id uuid.UUID) (*api.RollbackResult, error) {
			calls = append(calls, id)
			switch id {
			case ids[0]:
				return &api.RollbackResult{PartialRestore: true, Detail: "running state pending"}, nil
			case ids[1]:
				return &api.RollbackResult{Success: false, Detail: "manual rollback outcome cannot be confirmed; reload rollback safety: injected read failure"}, nil
			default:
				t.Fatal("older rollback dispatched after unconfirmed result")
				return nil, nil
			}
		},
		residueStanding: func(_ context.Context, id uuid.UUID) (bool, error) { return id == ids[0], nil },
	}
	var result rollbackStartResult
	rollbackNewestFirst(context.Background(), refs, h, &result)
	if len(calls) != 2 || result.Attempted != 2 || result.Partial != 1 || result.Failed != 1 ||
		len(result.NotAttempted) != 1 || result.NotAttempted[0].TransactionID != ids[2].String() ||
		len(result.PerTxn) != 2 || !result.PerTxn[0].RuntimePending || result.PerTxn[1].Success {
		t.Fatalf("session continued after an unconfirmed read: calls=%v result=%+v", calls, result)
	}
}

// keptOutputsCLIFixture records, in a store on host fixture.invalid, one
// committed audit_rule_set transaction whose rollback over direct SSH kept
// the audit outputs (a kept_outputs row), through a stand-in audit handler
// that keeps marking them kept. The --txn rollback uses that handler, and
// the ssh stand-in answers the identity probe with probeCase and runs
// every other command here. With unidentified, the transaction is recorded
// without a target identity, as one from before identities were recorded.
func keptOutputsCLIFixture(t *testing.T, probeCase string, unidentified bool) (string, *api.Transaction) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "store.db")
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	reg := handler.NewRegistry()
	audit := auditWithRestoredDropIn()
	reg.Register(audit)
	e := engine.New(engine.WithStore(s), engine.WithRegistry(reg))
	txn := &api.Transaction{ID: uuid.New(), HostID: "fixture.invalid", RuleID: "rule-audit", Transactional: true, StartedAt: time.Now().UTC(), Steps: []api.Step{{Index: 0, Mechanism: "audit_rule_set"}}}
	if res, err := e.Run(ctx, engine.NewFakeTransport(), txn, false); err != nil || res.Status != api.StatusCommitted {
		t.Fatalf("fixture transaction did not commit: %+v, %v", res, err)
	}
	rec, err := s.Get(ctx, txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	audit.RollbackResult = &api.RollbackResult{Success: false, PartialRestore: true, Detail: "drop-in restored; but kept as they are now: /etc/audit/audit.rules sha256 aa; /etc/audit/audit.rules.prev sha256 bb"}
	audit.RollbackOutputsKept = true
	if _, err := e.RollbackTransaction(ctx, engine.NewFakeTransport(), rec); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if unidentified {
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE recover_journal SET target_identity_json = NULL WHERE txn_id = ?`, txn.ID.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE transactions SET target_identity_json = NULL WHERE id = ?`, txn.ID.String()); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	installShim(t, dir, execShim(probeCase))
	prev := rollbackTxnEngineOptions
	t.Cleanup(func() { rollbackTxnEngineOptions = prev })
	rollbackTxnEngineOptions = func() []engine.Option { return []engine.Option{engine.WithRegistry(reg)} }
	return dbPath, txn
}

// A target-identity refusal printed during an acceptance repeats
// --accept-kept-outputs in its --txn command, so running that command, as
// printed, accepts the target and the kept outputs together and exits 0;
// a recover command does not take it.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestATargetRetryKeepsTheKeptOutputsAcceptance(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	dbPath, txn := keptOutputsCLIFixture(t, cliProbeCaseAs(unmarkedFixture()), true)
	id := txn.ID.String()
	before := eventRows(t, dbPath)
	code, out, errOut := runCLICapture(t, "--db", dbPath, "rollback", "--txn", id, "--host=fixture.invalid", "--accept-kept-outputs="+id)
	if code == 0 {
		t.Fatalf("a rollback on another machine was not refused:\n%s\n%s", out, errOut)
	}
	cmds := printedCommands(t, out+"\n"+errOut, dbPath)
	if len(cmds) == 0 {
		t.Fatalf("the refusal printed no command:\n%s\n%s", out, errOut)
	}
	if !hasFlag(cmds[0], "--accept-target") || !hasFlag(cmds[0], "--accept-kept-outputs="+id) {
		t.Errorf("the printed command drops an acceptance: %v", cmds[0])
	}
	if eventRows(t, dbPath) != before {
		t.Error("a refused rollback wrote a row")
	}
	code, out, errOut = runCLICapture(t, append([]string{"--db", dbPath}, cmds[0]...)...)
	if code != 0 || !strings.Contains(errOut, "accepted with --accept-kept-outputs") {
		t.Errorf("the printed command did not record the acceptance (exit %d):\n%s\n%s", code, out, errOut)
	}
	cc := commandContext{DBPath: defaultDBPath, Host: api.HostConfig{Hostname: "h"}, AcceptKeptOutputs: txn.ID}
	if got := targetCommand("recover", cc, txn.ID, "kt1-x"); strings.Contains(got, "accept-kept-outputs") {
		t.Errorf("a recover command takes the acceptance: %s", got)
	}
}

// In agent mode, kensa rollback --txn ID --accept-target TOKEN, on a
// machine without an instance marker, of a transaction whose rollback over
// direct SSH kept the audit outputs, is refused before the marker write:
// the machine receives no marker, the agent is not started, no row is
// written, the transaction stays committed, and the refusal names the
// direct SSH command on the same store with the same token.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestAnAgentModeAcceptTargetOverAKeptPartialWritesNoMarker(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	dbPath, txn := keptOutputsCLIFixture(t, cliProbeCase(), true)
	dir := filepath.Dir(dbPath)
	a := newMarkRoute(t, dir, "a", unmarkedFixture())
	installMarkRoutes(t, dir, a, a)
	agent := installFakeAgent(t)
	id := txn.ID.String()
	token := tokenFor(txn.ID, unmarkedFixture())
	before := eventRows(t, dbPath)

	code, out, errOut := runCLICapture(t, "--db", dbPath, "rollback", "--txn", id, "--host", "fixture.invalid", "--user", "fixture", "--accept-target", token)
	want := "KENSA_NO_AGENT=1 " + rollbackCommandFor(dbPath) + " --accept-target " + shellWord(token) + " --txn " + id + " --host fixture.invalid"
	if code == 0 {
		t.Fatalf("not refused:\n%s\n%s", out, errOut)
	}
	if !strings.Contains(errOut, want) {
		t.Errorf("the refusal does not name %q:\n%s", want, errOut)
	}
	unmarkedUntouched(t, a)
	if opened, rollbacks := agent.counts(); opened != 0 || rollbacks != 0 {
		t.Errorf("the refused rollback opened the agent %d time(s) and rolled back %d time(s)", opened, rollbacks)
	}
	if eventRows(t, dbPath) != before {
		t.Error("the refused rollback wrote a row")
	}
	if st := statuses(t, dbPath, []uuid.UUID{txn.ID}); st[0] != api.StatusCommitted {
		t.Errorf("the refused transaction's status changed: %v", st)
	}
}

// --start over a session whose only member's kept-outputs partial was
// accepted rolls back nothing and reaches no host: it lists the member as
// accepted, does not name it on a "not restored:" line, counts it neither
// partial nor attempted, and exits 0. Before the acceptance the same
// --start stops at the member.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestRollbackStart_AnAcceptedMemberAloneExitsZero(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	ctx := context.Background()
	dbPath, _, ids, sess := committedFixture(t, []*api.TargetIdentity{cliFixtureIdentity()}, true)
	results := []api.RollbackResult{{StepIndex: 0, Mechanism: "audit_rule_set", PartialRestore: true, Detail: "drop-in restored; but kept as they are now: /etc/audit/audit.rules sha256 " + strings.Repeat("ab", 32)}}
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PersistKeptOutputs(ctx, ids[0], results, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.PersistAcceptedPartial(ctx, ids[0], results, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLICapture(t, "--db", dbPath, "rollback", "--start", sess.String(), "--host=fixture.invalid")
	t.Logf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	if !strings.Contains(out, "accepted with --accept-kept-outputs") || !strings.Contains(out, ids[0].String()) {
		t.Errorf("--start does not list the accepted member:\n%s", out)
	}
	if code != 0 || strings.Contains(out, "not restored:") || strings.Contains(out, "not rolled back by --start") || strings.Contains(out, "partial:") || !strings.Contains(out, "  attempted:  0\n") {
		t.Errorf("--start names the accepted member as not known to be restored, or counts it partial: exit %d\n%s", code, out)
	}
	if got := eventRows(t, dbPath); got != 2 {
		t.Errorf("--start wrote rollback rows: %d, want the 2 recorded", got)
	}
}

// The command a kept-outputs partial prints to accept it runs on the
// store in use and keeps an --accept-target token the rollback was given:
// on a store other than the default it names that store, and with a token
// it repeats it.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestTheKeptOutputsAcceptCommandKeepsTheStoreAndToken(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	t.Run("another store", func(t *testing.T) {
		dbPath, txn := keptOutputsCLIFixture(t, cliProbeCase(), false)
		id := txn.ID.String()
		code, out, errOut := runCLICapture(t, "--db", dbPath, "rollback", "--txn", id, "--host=fixture.invalid")
		want := "KENSA_NO_AGENT=1 " + rollbackCommandFor(dbPath) + " --txn " + id + " --host fixture.invalid --accept-kept-outputs=" + id
		if code == 0 || !strings.Contains(out+errOut, want) {
			t.Errorf("exit %d; the kept partial does not name %q:\n%s\n%s", code, want, out, errOut)
		}
	})
	t.Run("with a target token", func(t *testing.T) {
		dbPath, txn := keptOutputsCLIFixture(t, cliProbeCaseAs(unmarkedFixture()), true)
		id := txn.ID.String()
		token := tokenFor(txn.ID, unmarkedFixture())
		code, out, errOut := runCLICapture(t, "--db", dbPath, "rollback", "--txn", id, "--host=fixture.invalid", "--accept-target", token)
		want := "KENSA_NO_AGENT=1 " + rollbackCommandFor(dbPath) + " --accept-target " + shellWord(token) + " --txn " + id + " --host fixture.invalid --accept-kept-outputs=" + id
		if code == 0 || !strings.Contains(out+errOut, want) {
			t.Errorf("exit %d; the kept partial does not name %q:\n%s\n%s", code, want, out, errOut)
		}
	})
}
