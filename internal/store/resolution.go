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

// AcknowledgeQuiescence records one explicit UUID-bound operator act. It
// does not mark resolution or waive the engine's identity validation.
func (s *SQLite) AcknowledgeQuiescence(ctx context.Context, id uuid.UUID, host string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE transaction_resolution
        SET quiescence_unknown=0,clearance_at=?
        WHERE txn_id=? AND resolved=0 AND quiescence_unknown=1
        AND (EXISTS (SELECT 1 FROM recover_journal WHERE txn_id=?) OR EXISTS (SELECT 1 FROM transactions WHERE id=?))
        AND (?='' OR (NOT EXISTS(SELECT 1 FROM recover_journal WHERE txn_id=? AND host_id!='' AND host_id!=?)
          AND NOT EXISTS(SELECT 1 FROM transactions WHERE id=? AND host_id!='' AND host_id!=?)))`,
		time.Now().UTC().Format(time.RFC3339Nano), id.String(), id.String(), id.String(), host, id.String(), host, id.String(), host)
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

// clearTerminalJournal removes known terminal intent. Unknown terminal data
// remains available for explicit UUID clearance, never automatic restoration.
func clearTerminalJournal(ctx context.Context, tx *sql.Tx, id uuid.UUID, r Resolution) error {
	if !r.Resolved && !r.QuiescenceUnknown {
		_, err := tx.ExecContext(ctx, `DELETE FROM recover_journal WHERE txn_id=?`, id.String())
		return err
	}
	return nil
}
