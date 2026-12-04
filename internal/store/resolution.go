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

// Resolution is private recovery metadata, separate from signed API evidence.
// Pending names effects Kensa can still restore; Unrestorable preserves the
// distinction between completing that subset and restoring the whole host.
type Resolution struct {
	Resolved          bool
	QuiescenceUnknown bool
	Pending           []int
	Unrestorable      bool
	Residual          api.TransactionStatus
}

func pendingJSON(indices []int) (string, error) {
	if indices == nil {
		indices = []int{}
	}
	b, err := json.Marshal(indices)
	return string(b), err
}

func writeResolution(ctx context.Context, tx *sql.Tx, id uuid.UUID, r Resolution) error {
	pending, err := pendingJSON(r.Pending)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO transaction_resolution
        (txn_id,resolved,quiescence_unknown,pending_json,unrestorable,residual_status)
        VALUES (?,?,?,?,?,?)
        ON CONFLICT(txn_id) DO UPDATE SET resolved=excluded.resolved,
        quiescence_unknown=excluded.quiescence_unknown,
        pending_json=excluded.pending_json,unrestorable=excluded.unrestorable,
        residual_status=excluded.residual_status`,
		id.String(), boolToInt(r.Resolved), boolToInt(r.QuiescenceUnknown), pending, boolToInt(r.Unrestorable), string(r.Residual))
	if err != nil {
		return fmt.Errorf("store: persist resolution: %w", err)
	}
	return nil
}

// LoadResolution reads the internal marker. Nil means legacy history.
// A nil Pending on an open prepared row keeps the base crash-replay path.
func (s *SQLite) LoadResolution(ctx context.Context, id uuid.UUID) (*Resolution, error) {
	var r Resolution
	var pending sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT resolved,quiescence_unknown,pending_json,unrestorable,residual_status
        FROM transaction_resolution WHERE txn_id=?`, id.String()).
		Scan(&r.Resolved, &r.QuiescenceUnknown, &pending, &r.Unrestorable, &r.Residual)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if pending.Valid {
		if err := json.Unmarshal([]byte(pending.String), &r.Pending); err != nil {
			return nil, fmt.Errorf("store: invalid pending recovery indices: %w", err)
		}
		if r.Pending == nil {
			r.Pending = []int{}
		}
	}
	return &r, nil
}

// MarkQuiescenceUnknown records detected uncertainty after mutation, not a
// per-step admission barrier. The final outcome repeats it atomically.
func (s *SQLite) MarkQuiescenceUnknown(ctx context.Context, id uuid.UUID, r Resolution) error {
	pending, err := pendingJSON(r.Pending)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `UPDATE transaction_resolution
        SET quiescence_unknown=1,pending_json=?,unrestorable=?,residual_status=?
        WHERE txn_id=? AND resolved=0`, pending, boolToInt(r.Unrestorable), string(r.Residual), id.String())
	if err != nil {
		return fmt.Errorf("store: record unknown quiescence: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("store: no unresolved marker for %s", id)
	}
	return nil
}

// AcknowledgeQuiescence records one explicit host-bound operator act. It
// does not mark resolution or waive the engine's identity validation.
func (s *SQLite) AcknowledgeQuiescence(ctx context.Context, id uuid.UUID, host string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE transaction_resolution
        SET quiescence_unknown=0,clearance_at=?
        WHERE txn_id=? AND resolved=0 AND quiescence_unknown=1
        AND EXISTS (SELECT 1 FROM recover_journal WHERE txn_id=? AND host_id=?)`,
		time.Now().UTC().Format(time.RFC3339Nano), id.String(), id.String(), host)
	if err != nil {
		return fmt.Errorf("store: acknowledge quiescence: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("store: %s is not an unknown unresolved transaction for host %q", id, host)
	}
	return nil
}

// clearUnrestorableJournal bounds retention of known outcomes with no inverse
// left. The original truthful terminal row and marker remain auditable/prunable.
func clearUnrestorableJournal(ctx context.Context, tx *sql.Tx, id uuid.UUID, r Resolution) error {
	if !r.Resolved && !r.QuiescenceUnknown && r.Pending != nil && len(r.Pending) == 0 {
		_, err := tx.ExecContext(ctx, `DELETE FROM recover_journal WHERE txn_id=?`, id.String())
		return err
	}
	return nil
}

func (s *SQLite) persistExistingRecovery(ctx context.Context, tx *sql.Tx, result *api.TransactionResult, resolution *Resolution, envelope []byte) error {
	text := ""
	if result.Error != nil {
		text = result.Error.Error()
	}
	summary, err := json.Marshal(struct {
		Status   api.TransactionStatus `json:"status"`
		Error    string                `json:"error,omitempty"`
		Envelope json.RawMessage       `json:"envelope"`
	}{result.Status, text, envelope})
	if err != nil {
		return err
	}
	ts := result.FinishedAt.UTC().Format(time.RFC3339Nano)
	for _, r := range result.RollbackResults {
		if _, err := tx.ExecContext(ctx, `INSERT INTO rollback_events(transaction_id,step_index,source,executed_at,success,detail) VALUES(?,?,'recovery',?,?,?)`, result.TransactionID.String(), r.StepIndex, ts, boolToInt(r.Success), r.Detail); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO rollback_events(transaction_id,step_index,source,executed_at,success,detail) VALUES(?,-1,'recovery-outcome',?,?,?)`, result.TransactionID.String(), ts, boolToInt(result.HostUnchanged), string(summary)); err != nil {
		return err
	}
	if resolution == nil {
		return fmt.Errorf("store: recovery requires a resolution")
	}
	if err := writeResolution(ctx, tx, result.TransactionID, *resolution); err != nil {
		return err
	}
	if err := clearUnrestorableJournal(ctx, tx, result.TransactionID, *resolution); err != nil {
		return err
	}
	return s.busy(tx.Commit())
}
