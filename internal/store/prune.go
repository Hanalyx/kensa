package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// PruneReport summarizes the rows deleted by PruneSessions.
// Returned to the CLI so `kensa history --prune` can print
// an operator-facing audit summary.
//
// OrphanTransactionsDeleted is a sub-count of TransactionsDeleted
// — it counts transactions that had session_id IS NULL at prune
// time (legacy sessionless / unmigrated rows). Operators auditing the
// summary can tell whether the deleted rows came from real
// session-grouped runs or legacy backfill territory.
type PruneReport struct {
	UnresolvedTransactionsRetained int
	DeadmanTransactionsRetained    int
	// UnfinishedRestorationsRetained counts aged terminal transactions kept
	// because a restoration did not finish: their pending steps can still be
	// restored from the pre-states pruning would delete.
	UnfinishedRestorationsRetained int
	SessionsDeleted                int
	TransactionsDeleted            int
	OrphanTransactionsDeleted      int
	StepsDeleted                   int
	PreStatesDeleted               int
	FrameworkRefsDeleted           int
	RollbackEventsDeleted          int
}

// PruneSessions deletes sessions whose started_at is strictly
// before cutoff, plus the cascade of child rows: attached
// transactions, steps, pre_states, framework_refs,
// rollback_events. Legacy NULL-session transactions
// older than cutoff (by their own started_at) are also pruned;
// operators with a long-running legacy store don't need to run
// `kensa migrate` first to shed old data (C-04 in spec).
//
// Unfinished PREPARE entries retain their journal and explicitly linked session.
// Terminal rows remain prunable with two exceptions. A durable deadman record
// that can still gate host mutation is retained, with its journal, until it
// is confirmed gone or explicitly acknowledged. A rollback_failed or errored
// outcome whose restoration did not finish (unresolved, with pending steps
// and an open journal) is retained with its pre-states, which recovery or
// kensa rollback --txn needs to restore it.
//
// All work runs in a single SQLite transaction (C-02 in spec):
// an interrupt mid-run leaves the store either fully pruned or
// unchanged.
func (s *SQLite) PruneSessions(ctx context.Context, cutoff time.Time) (PruneReport, error) {
	report := PruneReport{}

	cutoffStr := cutoff.UTC().Format(time.RFC3339Nano)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return report, err
	}
	defer func() { _ = tx.Rollback() }()

	// Collect transaction IDs to delete: (a) attached to a
	// session whose started_at < cutoff, (b) NULL-session
	// orphans whose own started_at < cutoff. Both arms feed
	// into the same cascade DELETEs. The is_orphan flag is
	// surfaced in PruneReport so operators can audit the
	// sessionless-row backfill share.
	rows, err := tx.QueryContext(ctx, `
        SELECT t.id, (t.session_id IS NULL) AS is_orphan FROM transactions t
        LEFT JOIN sessions s ON s.id = t.session_id
        LEFT JOIN transaction_resolution m ON m.txn_id = t.id
        WHERE
	        ((t.session_id IS NOT NULL AND s.started_at < ?)
	         OR (t.session_id IS NULL     AND t.started_at < ?))
	        AND m.deadman_legs_json IS NULL
	        AND NOT (`+unfinishedRestoration+`)`,
		cutoffStr, cutoffStr,
	)
	if err != nil {
		return report, fmt.Errorf("query prune candidates: %w", err)
	}
	type cand struct {
		id     string
		orphan bool
	}
	var cands []cand
	for rows.Next() {
		var (
			id       string
			isOrphan int
		)
		if err := rows.Scan(&id, &isOrphan); err != nil {
			rows.Close()
			return report, fmt.Errorf("scan prune candidate: %w", err)
		}
		cands = append(cands, cand{id: id, orphan: isOrphan != 0})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return report, err
	}

	// An open PREPARE has no terminal row yet, but its journal can own a
	// session header too. Count aged retained work without double-counting
	// the terminal candidates above. No journal is pruned independently.
	var preparedRetained int
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM recover_journal j
        LEFT JOIN transaction_resolution m ON m.txn_id=j.txn_id
        LEFT JOIN transactions t ON t.id=j.txn_id
        LEFT JOIN sessions s ON s.id=j.session_id
        WHERE t.id IS NULL AND COALESCE(m.resolved,0)=0 AND ((j.session_id IS NOT NULL AND s.started_at < ?)
           OR (j.session_id IS NULL AND j.created_at < ?))`, cutoffStr, cutoffStr).Scan(&preparedRetained)
	if err != nil {
		return report, fmt.Errorf("count retained prepare entries: %w", err)
	}
	report.UnresolvedTransactionsRetained += preparedRetained
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM transactions t
	        JOIN transaction_resolution m ON m.txn_id=t.id
	        LEFT JOIN sessions s ON s.id=t.session_id
	        WHERE m.deadman_legs_json IS NOT NULL AND ((t.session_id IS NOT NULL AND s.started_at < ?)
	          OR (t.session_id IS NULL AND t.started_at < ?))`, cutoffStr, cutoffStr).Scan(&report.DeadmanTransactionsRetained); err != nil {
		return report, fmt.Errorf("count retained deadman entries: %w", err)
	}

	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM transactions t
	        LEFT JOIN transaction_resolution m ON m.txn_id=t.id
	        LEFT JOIN sessions s ON s.id=t.session_id
	        WHERE m.deadman_legs_json IS NULL AND (`+unfinishedRestoration+`) AND ((t.session_id IS NOT NULL AND s.started_at < ?)
	          OR (t.session_id IS NULL AND t.started_at < ?))`, cutoffStr, cutoffStr).Scan(&report.UnfinishedRestorationsRetained); err != nil {
		return report, fmt.Errorf("count retained unfinished restorations: %w", err)
	}

	// Cascade DELETEs: per-txn rather than per-id-list to
	// avoid a giant IN(...) clause for large prune sets.
	// SQLite handles this in WAL with no per-row commit.
	//
	// Scaling note: this is O(N) round-trips with 7 DELETEs
	// per txn. Acceptable for typical operator stores
	// (≤ low-thousands of txns per prune run); a follow-up
	// can chunk into batched IN-clauses if real-world
	// telemetry shows the whole-WAL hold becomes a problem.
	// The single-tx atomicity guarantee (C-02) is the cost
	// driver here, not the per-statement overhead.
	for _, c := range cands {
		n, err := txDelete(ctx, tx, `DELETE FROM steps           WHERE transaction_id = ?`, c.id)
		if err != nil {
			return report, err
		}
		report.StepsDeleted += n
		n, err = txDelete(ctx, tx, `DELETE FROM pre_states      WHERE transaction_id = ?`, c.id)
		if err != nil {
			return report, err
		}
		report.PreStatesDeleted += n
		n, err = txDelete(ctx, tx, `DELETE FROM framework_refs  WHERE transaction_id = ?`, c.id)
		if err != nil {
			return report, err
		}
		report.FrameworkRefsDeleted += n
		n, err = txDelete(ctx, tx, `DELETE FROM rollback_events WHERE transaction_id = ?`, c.id)
		if err != nil {
			return report, err
		}
		report.RollbackEventsDeleted += n
		if _, err := txDelete(ctx, tx, `DELETE FROM recover_journal WHERE txn_id = ?`, c.id); err != nil {
			return report, err
		}
		if _, err := txDelete(ctx, tx, `DELETE FROM transaction_resolution WHERE txn_id = ?`, c.id); err != nil {
			return report, err
		}
		n, err = txDelete(ctx, tx, `DELETE FROM transactions    WHERE id = ?`, c.id)
		if err != nil {
			return report, err
		}
		report.TransactionsDeleted += n
		if c.orphan {
			report.OrphanTransactionsDeleted += n
		}
	}

	// Sessions themselves. Order inside the tx doesn't
	// matter — we already collected the txn IDs above.
	res, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE started_at < ?
 AND NOT EXISTS (SELECT 1 FROM recover_journal j
 LEFT JOIN transaction_resolution m ON m.txn_id=j.txn_id
 LEFT JOIN transactions t ON t.id=j.txn_id
 WHERE j.session_id=sessions.id AND
   ((t.id IS NULL AND COALESCE(m.resolved,0)=0)
    OR m.deadman_legs_json IS NOT NULL
    OR (`+unfinishedRestoration+`)))
 AND NOT EXISTS (SELECT 1 FROM transactions t
 LEFT JOIN transaction_resolution m ON m.txn_id=t.id
 WHERE t.session_id=sessions.id AND (m.deadman_legs_json IS NOT NULL OR (`+unfinishedRestoration+`)))`, cutoffStr)
	if err != nil {
		return report, fmt.Errorf("delete sessions: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return report, err
	}
	report.SessionsDeleted = int(n)

	if err := tx.Commit(); err != nil {
		return report, err
	}
	return report, nil
}

// unfinishedRestoration matches, for a transaction row t and its resolution
// row m, a terminal outcome whose restoration did not finish: the rows
// LoadResumableJournalEntries selects. A run's own unresolved outcome with
// pending steps and an open journal matches too, and is kept for the same
// reason: its pre-states are what restores it.
const unfinishedRestoration = `t.status IN ('rollback_failed','errored') AND m.resolved=0
	AND m.pending_json IS NOT NULL AND m.pending_json<>'[]'
	AND EXISTS (SELECT 1 FROM recover_journal rj WHERE rj.txn_id=t.id)`

// txDelete runs a DELETE inside the given tx and returns the
// affected-row count as int. Wrapper to keep PruneSessions's
// per-table cascade loop readable.
func txDelete(ctx context.Context, tx *sql.Tx, query string, args ...any) (int, error) {
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("prune exec: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(n), nil
}
