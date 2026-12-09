package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// gateRow is one transaction as the newer-transaction check reads it.
type gateRow struct {
	host       string
	status     string
	seq        int64
	startedAt  string
	capturable bool
	// rolledBack lists the steps the run's own rollback restored whole.
	rolledBack []int
	// noSteps records the transaction with no step at all.
	noSteps bool
	// applyFailed records the step as failed at apply.
	applyFailed bool
	// manuallyRestored records a manual rollback that restored the step.
	manuallyRestored bool
	// session attaches the transaction to a session.
	session string
	rule    string
}

func insertGateRow(t *testing.T, s *SQLite, r gateRow) uuid.UUID {
	t.Helper()
	id := uuid.New()
	env := api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: id, RuleID: "r", HostID: r.host, Decision: api.TransactionStatus(r.status),
		ApplySteps: []api.StepResult{{StepIndex: 0, Mechanism: "m", Capturable: r.capturable, Success: !r.applyFailed}}}
	for _, i := range r.rolledBack {
		env.RollbackResults = append(env.RollbackResults, api.RollbackResult{StepIndex: i, Mechanism: "m", Success: true})
	}
	envJSON, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if r.startedAt == "" {
		r.startedAt = "2026-12-01T00:00:00Z"
	}
	if r.rule == "" {
		r.rule = "r"
	}
	var session interface{}
	if r.session != "" {
		session = r.session
	}
	if _, err := s.db.Exec(`INSERT INTO transactions (id, rule_id, host_id, status, transactional, started_at, finished_at, envelope_json, envelope_sig, start_seq, session_id)
		VALUES (?, ?, ?, ?, 1, ?, ?, ?, x'', ?, ?)`, id.String(), r.rule, r.host, r.status, r.startedAt, r.startedAt, string(envJSON), r.seq, session); err != nil {
		t.Fatal(err)
	}
	if r.noSteps {
		return id
	}
	if _, err := s.db.Exec(`INSERT INTO steps (transaction_id, step_index, mechanism, capturable, success) VALUES (?, 0, 'm', ?, ?)`, id.String(), boolToInt(r.capturable), boolToInt(!r.applyFailed)); err != nil {
		t.Fatal(err)
	}
	if r.manuallyRestored {
		if _, err := s.db.Exec(`INSERT INTO rollback_events (transaction_id, step_index, source, executed_at, success) VALUES (?, 0, 'manual', ?, 1)`, id.String(), r.startedAt); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

// The newer-transaction check counts a transaction on the same host that
// may still hold a change (committed, staged, rollback_failed, or
// partially_applied or errored when its run's rollback left a capturable
// step unrestored), that has a capturable step, and that started after the
// target by start order, or by recorded start time for two transactions
// from before the start order existed; an order it cannot establish counts
// too. Everything else is left out.
//
// @spec cli-rollback-session-aware
// @ac AC-22
func TestNewerRevertibleOn(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-22", func(t *testing.T) {})
	ctx := context.Background()
	open := func(t *testing.T, legacyMax int64) *SQLite {
		s, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		if _, err := s.db.Exec(`DELETE FROM start_order_mark; INSERT INTO start_order_mark(legacy_max) VALUES (?)`, legacyMax); err != nil {
			t.Fatal(err)
		}
		return s
	}
	for _, tc := range []struct {
		name    string
		target  gateRow
		other   gateRow
		counted bool
		unknown bool
	}{
		{"committed, newer", gateRow{host: "h", status: "committed", seq: 11, capturable: true}, gateRow{host: "h", status: "committed", seq: 12, capturable: true}, true, false},
		{"committed, older", gateRow{host: "h", status: "committed", seq: 12, capturable: true}, gateRow{host: "h", status: "committed", seq: 11, capturable: true}, false, false},
		{"another host", gateRow{host: "h", status: "committed", seq: 11, capturable: true}, gateRow{host: "g", status: "committed", seq: 12, capturable: true}, false, false},
		{"no capturable step", gateRow{host: "h", status: "committed", seq: 11, capturable: true}, gateRow{host: "h", status: "committed", seq: 12}, false, false},
		{"staged", gateRow{host: "h", status: "committed", seq: 11, capturable: true}, gateRow{host: "h", status: "staged", seq: 12, capturable: true}, true, false},
		{"rollback_failed", gateRow{host: "h", status: "committed", seq: 11, capturable: true}, gateRow{host: "h", status: "rollback_failed", seq: 12, capturable: true}, true, false},
		{"rollback_failed, its only change failed to apply", gateRow{host: "h", status: "committed", seq: 11, capturable: true}, gateRow{host: "h", status: "rollback_failed", seq: 12, capturable: true, applyFailed: true}, false, false},
		{"rollback_failed, restored by a manual rollback", gateRow{host: "h", status: "committed", seq: 11, capturable: true}, gateRow{host: "h", status: "rollback_failed", seq: 12, capturable: true, manuallyRestored: true}, false, false},
		{"committed, restored by a manual rollback that left its status", gateRow{host: "h", status: "committed", seq: 11, capturable: true}, gateRow{host: "h", status: "committed", seq: 12, capturable: true, manuallyRestored: true}, false, false},
		{"partially_applied, restored whole", gateRow{host: "h", status: "committed", seq: 11, capturable: true}, gateRow{host: "h", status: "partially_applied", seq: 12, capturable: true, rolledBack: []int{0}}, false, false},
		{"partially_applied, not restored", gateRow{host: "h", status: "committed", seq: 11, capturable: true}, gateRow{host: "h", status: "partially_applied", seq: 12, capturable: true}, true, false},
		{"rolled_back", gateRow{host: "h", status: "committed", seq: 11, capturable: true}, gateRow{host: "h", status: "rolled_back", seq: 12, capturable: true}, false, false},
		{"errored after its steps applied", gateRow{host: "h", status: "committed", seq: 11, capturable: true}, gateRow{host: "h", status: "errored", seq: 12, capturable: true}, true, false},
		{"errored, restored whole by its run", gateRow{host: "h", status: "committed", seq: 11, capturable: true}, gateRow{host: "h", status: "errored", seq: 12, capturable: true, rolledBack: []int{0}}, false, false},
		{"errored before any step", gateRow{host: "h", status: "committed", seq: 11, capturable: true}, gateRow{host: "h", status: "errored", seq: 12, noSteps: true}, false, false},
		{"after the upgrade, over a legacy one", gateRow{host: "h", status: "committed", seq: 0, capturable: true}, gateRow{host: "h", status: "committed", seq: 11, capturable: true}, true, false},
		{"legacy, later start time", gateRow{host: "h", status: "committed", seq: 0, startedAt: "2026-11-01T00:00:01Z", capturable: true}, gateRow{host: "h", status: "committed", seq: 0, startedAt: "2026-11-01T00:00:02Z", capturable: true}, true, false},
		{"legacy, earlier start time", gateRow{host: "h", status: "committed", seq: 0, startedAt: "2026-11-01T00:00:02Z", capturable: true}, gateRow{host: "h", status: "committed", seq: 0, startedAt: "2026-11-01T00:00:01Z", capturable: true}, false, false},
		{"legacy, same start time", gateRow{host: "h", status: "committed", seq: 0, startedAt: "2026-11-01T00:00:01Z", capturable: true}, gateRow{host: "h", status: "committed", seq: 0, startedAt: "2026-11-01T00:00:01Z", capturable: true}, true, true},
		{"legacy, time contradicts order", gateRow{host: "h", status: "committed", seq: 3, startedAt: "2026-11-01T00:00:01Z", capturable: true}, gateRow{host: "h", status: "committed", seq: 2, startedAt: "2026-11-01T00:00:02Z", capturable: true}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := open(t, 10)
			target := insertGateRow(t, s, tc.target)
			other := insertGateRow(t, s, tc.other)
			found, err := s.NewerRevertibleForTxn(ctx, target)
			if err != nil {
				t.Fatal(err)
			}
			if counted := len(found) == 1 && found[0].TransactionID == other; counted != tc.counted || len(found) > 1 {
				t.Fatalf("found %+v, want counted=%v", found, tc.counted)
			}
			if tc.counted && found[0].OrderUnknown != tc.unknown {
				t.Fatalf("order unknown = %v, want %v", found[0].OrderUnknown, tc.unknown)
			}
		})
	}
	t.Run("a runtime-residue outcome is final", func(t *testing.T) {
		s := open(t, 10)
		target := insertGateRow(t, s, gateRow{host: "h", status: "committed", seq: 11, capturable: true})
		other := insertGateRow(t, s, gateRow{host: "h", status: "committed", seq: 12, capturable: true})
		residue := []api.RollbackResult{{StepIndex: 0, Mechanism: "sysctl_set", PartialRestore: true, Detail: "runtime"}}
		if err := s.PersistRuntimeResidue(ctx, other, residue, time.Now()); err != nil {
			t.Fatal(err)
		}
		if found, err := s.NewerRevertibleForTxn(ctx, target); err != nil || len(found) != 0 {
			t.Fatalf("a newer transaction with a runtime-residue outcome was counted: %+v, %v", found, err)
		}
		if standing, err := s.RuntimeResidueStanding(ctx, other); err != nil || !standing {
			t.Fatalf("residue standing = %v, %v", standing, err)
		}
	})
	for name, record := range map[string]string{
		"a step pending":          `INSERT INTO transaction_resolution (txn_id, resolved, pending_json) VALUES (?, 1, '[0]')`,
		"recorded deadman legs":   `INSERT INTO transaction_resolution (txn_id, resolved, deadman_legs_json) VALUES (?, 1, '[{"kind":"systemd"}]')`,
		"work quiescence unknown": `INSERT INTO transaction_resolution (txn_id, resolved, work_quiescence_unknown) VALUES (?, 1, 1)`,
	} {
		t.Run("residue is refused on a resolved record with "+name, func(t *testing.T) {
			s := open(t, 10)
			id := insertGateRow(t, s, gateRow{host: "h", status: "committed", seq: 12, capturable: true})
			if _, err := s.db.Exec(record, id.String()); err != nil {
				t.Fatal(err)
			}
			residue := []api.RollbackResult{{StepIndex: 0, Mechanism: "sysctl_set", PartialRestore: true, Detail: "runtime"}}
			if err := s.PersistRuntimeResidue(ctx, id, residue, time.Now()); err == nil {
				t.Fatal("a runtime-residue outcome was recorded over a record that is not clear")
			}
		})
	}
	t.Run("residue is refused on an unresolved safety record", func(t *testing.T) {
		s := open(t, 10)
		id := insertGateRow(t, s, gateRow{host: "h", status: "committed", seq: 12, capturable: true})
		if _, err := s.db.Exec(`INSERT INTO transaction_resolution (txn_id, resolved, unrestorable, residual_status) VALUES (?, 1, 1, 'partially_applied')`, id.String()); err != nil {
			t.Fatal(err)
		}
		residue := []api.RollbackResult{{StepIndex: 0, Mechanism: "sysctl_set", PartialRestore: true, Detail: "runtime"}}
		if err := s.PersistRuntimeResidue(ctx, id, residue, time.Now()); err == nil {
			t.Fatal("a runtime-residue outcome was recorded over an unrestorable residual")
		}
		if standing, _ := s.RuntimeResidueStanding(ctx, id); standing {
			t.Fatal("residue stands after a refused record")
		}
	})
}

// A session's plan leaves out a transaction with a runtime-residue outcome,
// whose files an earlier rollback restored, and lists it apart; the session
// listing flags it.
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestSessionRollbackPlan_LeavesOutFilesRestored(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	ctx := context.Background()
	s, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	sess := uuid.New()
	if _, err := s.db.Exec(`INSERT INTO sessions (id, started_at, finished_at, hostname, subcommand) VALUES (?, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', 'h', 'remediate')`, sess.String()); err != nil {
		t.Fatal(err)
	}
	older := insertGateRow(t, s, gateRow{host: "h", status: "committed", seq: 1, capturable: true, session: sess.String(), rule: "older"})
	newer := insertGateRow(t, s, gateRow{host: "h", status: "committed", seq: 2, capturable: true, session: sess.String(), rule: "newer"})
	if err := s.PersistRuntimeResidue(ctx, newer, []api.RollbackResult{{StepIndex: 0, Mechanism: "sysctl_set", PartialRestore: true}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	plan, err := s.SessionRollbackPlan(ctx, sess)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Refs) != 1 || plan.Refs[0].TxnID != older {
		t.Fatalf("plan refs %+v, want only the older transaction", plan.Refs)
	}
	if len(plan.FilesRestored) != 1 || plan.FilesRestored[0].TxnID != newer {
		t.Fatalf("files restored %+v, want the newer transaction", plan.FilesRestored)
	}
	txns, err := s.TransactionsForSession(ctx, sess)
	if err != nil {
		t.Fatal(err)
	}
	for _, tx := range txns {
		if tx.FilesRestored != (tx.RuleID == "newer") {
			t.Fatalf("%s files restored = %v", tx.RuleID, tx.FilesRestored)
		}
	}

}
