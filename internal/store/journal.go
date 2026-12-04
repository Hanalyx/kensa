package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// PrepareTransaction writes the crash-recovery journal entry AND the
// captured pre-states in ONE atomic SQLite commit, synchronously
// (synchronous=FULL). This is the write-ahead barrier: the intent and the
// pre-state are durable on disk BEFORE the engine mutates the host, so a
// crash mid-apply leaves a recoverable record. It replaces the standalone
// PersistPreStates write on the prepared path.
func (s *SQLite) PrepareTransaction(ctx context.Context, entry api.JournalEntry, preStates []api.PreState) error {
	intentJSON, err := json.Marshal(entry.Intent)
	if err != nil {
		return fmt.Errorf("store: marshal journal intent: %w", err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
        INSERT OR REPLACE INTO recover_journal
            (txn_id, host_id, rule_id, transactional, session_id, phase, cursor, intent_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.TxnID.String(), entry.HostID, entry.RuleID, boolToInt(entry.Transactional),
		nullString(entry.SessionID), entry.Phase, entry.Cursor, string(intentJSON),
		entry.CreatedAt.UTC().Format(time.RFC3339Nano),
	); err != nil {
		return fmt.Errorf("store: insert journal entry: %w", err)
	}

	for _, p := range preStates {
		dataJSON, err := json.Marshal(p.Data)
		if err != nil {
			return fmt.Errorf("store: marshal pre-state %d: %w", p.StepIndex, err)
		}
		if _, err := tx.ExecContext(ctx, `
            INSERT OR REPLACE INTO pre_states
                (transaction_id, step_index, mechanism, capturable, state_json, captured_at)
            VALUES (?, ?, ?, ?, ?, ?)`,
			entry.TxnID.String(), p.StepIndex, p.Mechanism, boolToInt(p.Capturable),
			string(dataJSON), p.CapturedAt.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return fmt.Errorf("store: insert pre-state %d: %w", p.StepIndex, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO transaction_resolution
        (txn_id, resolved, quiescence_unknown) VALUES (?,0,0)`, entry.TxnID.String()); err != nil {
		return fmt.Errorf("store: prepare resolution marker: %w", err)
	}
	return tx.Commit()
}

// AdvanceJournalCursor records, WRITE-AHEAD of the step it guards, the highest
// step index whose mutation may have begun (durability follows the store's
// `synchronous` pragma — do not assume an fsync barrier here). The cursor is FORENSIC:
// legacy open-entry recovery compensates every captured pre-state in
// reverse order regardless of the cursor, so a stale or missing cursor cannot
// make recovery skip a step. The write-ahead ordering is maintained for
// forensic fidelity and so a future cursor-bounded recovery could rely on it;
// until then nothing reads the cursor to make a recovery decision.
func (s *SQLite) AdvanceJournalCursor(ctx context.Context, txnID uuid.UUID, cursor int) error {
	if _, err := s.db.ExecContext(ctx,
		`UPDATE recover_journal SET cursor = ?, phase = 'applying' WHERE txn_id = ?`,
		cursor, txnID.String(),
	); err != nil {
		return fmt.Errorf("store: advance journal cursor: %w", err)
	}
	return nil
}

// LoadOpenJournalEntries returns legacy open entries, new unresolved terminal
// entries with restorable work, and detected-unknown entries for refusal.
// Resolved markers exclude replay even when physical journal deletion failed.
// Legacy terminal history and only-unrestorable terminal effects stay excluded.
func (s *SQLite) LoadOpenJournalEntries(ctx context.Context) ([]api.JournalEntry, error) {
	rows, err := s.db.QueryContext(ctx, `
        SELECT rj.txn_id, rj.host_id, rj.rule_id, rj.transactional,
               rj.session_id, rj.phase, rj.cursor, rj.intent_json, rj.created_at
        FROM recover_journal rj
        LEFT JOIN transactions t ON t.id = rj.txn_id
        LEFT JOIN transaction_resolution m ON m.txn_id = rj.txn_id
        WHERE COALESCE(m.quiescence_unknown,0)=1
           OR (t.id IS NULL AND COALESCE(m.resolved,0)=0)
           OR (t.id IS NOT NULL AND m.resolved=0 AND m.quiescence_unknown=0
               AND m.pending_json IS NOT NULL AND m.pending_json!='[]')
        ORDER BY rj.created_at`)
	if err != nil {
		return nil, fmt.Errorf("store: query open journal entries: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []api.JournalEntry
	for rows.Next() {
		var (
			idStr, hostID, ruleID, phase, intentJSON, createdAt string
			sessionID                                           sql.NullString
			transactional, cursor                               int
		)
		if err := rows.Scan(&idStr, &hostID, &ruleID, &transactional,
			&sessionID, &phase, &cursor, &intentJSON, &createdAt); err != nil {
			return nil, fmt.Errorf("store: scan journal entry: %w", err)
		}
		id, err := uuid.Parse(idStr)
		if err != nil {
			return nil, fmt.Errorf("store: parse journal txn_id %q: %w", idStr, err)
		}
		var intent []api.Step
		if err := json.Unmarshal([]byte(intentJSON), &intent); err != nil {
			return nil, fmt.Errorf("store: unmarshal journal intent for %s: %w", idStr, err)
		}
		created, _ := time.Parse(time.RFC3339Nano, createdAt)
		out = append(out, api.JournalEntry{
			TxnID:         id,
			HostID:        hostID,
			RuleID:        ruleID,
			Transactional: transactional != 0,
			SessionID:     sessionID.String,
			Phase:         phase,
			Cursor:        cursor,
			Intent:        intent,
			CreatedAt:     created,
		})
	}
	return out, rows.Err()
}

// ClearJournalEntry deletes completed intent and rejects an unresolved marker.
// Legacy entries without a marker keep their existing deletion convention.
// Deleting a non-existent entry is not an error.
func (s *SQLite) ClearJournalEntry(ctx context.Context, txnID uuid.UUID) error {
	var actionable bool
	err := s.db.QueryRowContext(ctx, `SELECT (m.resolved=0 AND (m.quiescence_unknown=1 OR m.pending_json IS NULL OR m.pending_json!='[]')) FROM transaction_resolution m WHERE txn_id=?`, txnID.String()).Scan(&actionable)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if err == nil && actionable {
		return fmt.Errorf("store: cannot delete actionable unresolved intent %s", txnID)
	}
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM recover_journal WHERE txn_id = ?`, txnID.String(),
	); err != nil {
		return fmt.Errorf("store: clear journal entry: %w", err)
	}
	return nil
}

// nullString maps "" to a SQL NULL so session_id stays NULL for sessionless
// invocations rather than the empty string.
func nullString(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}
