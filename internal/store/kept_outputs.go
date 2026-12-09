package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// The rollback_events sources of an audit_rule_set rollback on the direct
// SSH path that restored the rule's drop-in and kept the augenrules
// outputs (audit.rules or audit.rules.prev) other than as captured.
// The full list of sources: the step's own source (inline, deadman,
// recovery, manual), [SourceRuntimeResidue], [SourceAgentLegsAfterReboot],
// [SourceKeptOutputs] and [SourceAcceptedPartial].
const (
	// SourceKeptOutputs marks that a manual rollback of the transaction
	// ended in that partial. It is not an outcome: the transaction still
	// holds older rollbacks back. It lets the operator accept the partial
	// (KENSA_NO_AGENT=1 kensa rollback --txn ID --accept-kept-outputs=ID).
	SourceKeptOutputs = "kept_outputs"
	// SourceAcceptedPartial is the final outcome the operator accepted:
	// every step restored, or left only running state, except the kept
	// outputs. Like a runtime-residue outcome, it no longer holds older
	// rollbacks back, and the transaction is never rolled back again.
	SourceAcceptedPartial = "accepted_partial"
)

// standingAccepted is true for a transaction t with an accepted partial
// outcome recorded.
const standingAccepted = `EXISTS (
	SELECT 1 FROM rollback_events r
	 WHERE r.transaction_id = t.id AND r.source = '` + SourceAcceptedPartial + `')`

// PersistKeptOutputs records that a manual rollback of txnID ended in a
// partial whose only unrestored state is kept augenrules outputs, with one
// row per step result. The transaction keeps its status and keeps holding
// older rollbacks back. A transaction whose safety record is unresolved is
// refused, as for a runtime-residue outcome.
func (s *SQLite) PersistKeptOutputs(ctx context.Context, txnID uuid.UUID, results []api.RollbackResult, at time.Time) error {
	return s.persistKeptOutputs(ctx, txnID, results, at, SourceKeptOutputs)
}

// PersistAcceptedPartial records the operator's acceptance of such a
// partial as the transaction's final outcome. It is refused unless an
// earlier manual rollback of txnID recorded the partial (see
// [SQLite.PersistKeptOutputs]) and the safety record is clear, and when the
// outcome is already recorded.
func (s *SQLite) PersistAcceptedPartial(ctx context.Context, txnID uuid.UUID, results []api.RollbackResult, at time.Time) error {
	return s.persistKeptOutputs(ctx, txnID, results, at, SourceAcceptedPartial)
}

func (s *SQLite) persistKeptOutputs(ctx context.Context, txnID uuid.UUID, results []api.RollbackResult, at time.Time, source string) error {
	if txnID == uuid.Nil {
		return errors.New("store: a kept-outputs record requires a non-nil transaction id")
	}
	for _, r := range results {
		if !r.Success && !r.PartialRestore {
			return fmt.Errorf("store: step %d of %s failed, so its rollback did not only keep the audit outputs", r.StepIndex, txnID)
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return s.busy(err)
	}
	defer func() { _ = tx.Rollback() }()
	var resolved, quiescenceUnknown, workUnknown, unrestorable bool
	var pending, legs sql.NullString
	markerErr := markScan(tx.QueryRowContext(ctx, `SELECT resolved, quiescence_unknown, work_quiescence_unknown, unrestorable, pending_json, deadman_legs_json FROM transaction_resolution WHERE txn_id=?`, txnID.String()).Scan(&resolved, &quiescenceUnknown, &workUnknown, &unrestorable, &pending, &legs))
	if markerErr != nil && markerErr != sql.ErrNoRows {
		return markerErr
	}
	if markerErr == nil && (quiescenceUnknown || !resolved || unrestorable || workUnknown || nonEmptyJSONList(pending) || nonEmptyJSONList(legs)) {
		return fmt.Errorf("store: the safety record of %s is unresolved, so its rollback is not complete apart from the audit outputs", txnID)
	}
	var marked, accepted bool
	if err := markScan(tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM rollback_events r WHERE r.transaction_id = t.id AND r.source = ?), `+standingAccepted+` FROM transactions t WHERE t.id = ?`,
		SourceKeptOutputs, txnID.String()).Scan(&marked, &accepted)); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("store: no transaction with id %s", txnID)
		}
		return err
	}
	if accepted {
		return fmt.Errorf("store: the acceptance of %s is already recorded", txnID)
	}
	if source == SourceAcceptedPartial && !marked {
		return fmt.Errorf("store: no rollback of %s is recorded as ending with only the audit outputs kept", txnID)
	}
	for _, r := range results {
		executed := r.ExecutedAt
		if executed.IsZero() {
			executed = at
		}
		if _, err := tx.ExecContext(ctx, `
            INSERT INTO rollback_events
                (transaction_id, step_index, source, executed_at, success, detail, outcome)
            VALUES (?, ?, ?, ?, ?, ?, ?)`,
			txnID.String(), r.StepIndex, source,
			executed.UTC().Format(time.RFC3339Nano),
			boolToInt(r.Success), r.Detail, recordedOutcome(r, false),
		); err != nil {
			return s.busy(fmt.Errorf("store: insert rollback event (step %d): %w", r.StepIndex, err))
		}
	}
	return s.busy(tx.Commit())
}

// KeptOutputsRecorded reports whether a manual rollback of txnID is
// recorded as ending with only the audit outputs kept, and no acceptance
// of it is recorded yet.
func (s *SQLite) KeptOutputsRecorded(ctx context.Context, txnID uuid.UUID) (bool, error) {
	var marked bool
	err := markScan(s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM rollback_events r WHERE r.transaction_id = t.id AND r.source = ?) AND NOT `+standingAccepted+` FROM transactions t WHERE t.id = ?`,
		SourceKeptOutputs, txnID.String()).Scan(&marked))
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return marked, err
}

// AcceptedPartial reports whether an accepted partial outcome is recorded
// for txnID, and the detail of each step it left partial.
func (s *SQLite) AcceptedPartial(ctx context.Context, txnID uuid.UUID) (string, bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT success, detail FROM rollback_events WHERE transaction_id = ? AND source = ? ORDER BY step_index DESC`, txnID.String(), SourceAcceptedPartial)
	if err != nil {
		return "", false, s.busy(err)
	}
	defer rows.Close()
	var details []string
	found := false
	for rows.Next() {
		var success bool
		var detail sql.NullString
		if err := markScan(rows.Scan(&success, &detail)); err != nil {
			return "", false, err
		}
		found = true
		if !success && detail.String != "" {
			details = append(details, detail.String)
		}
	}
	if err := rows.Err(); err != nil {
		return "", false, err
	}
	return strings.Join(details, "; "), found, nil
}
