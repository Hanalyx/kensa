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

// SourceNotRestorable is the rollback_events source of a step a manual
// rollback left in place because no rollback restores it: a step of a
// mechanism Kensa cannot restore (see [HostUnrestorableMechanisms]). Its
// success is 0. Such a step counts against older transactions on the host
// whatever rows it has, and a capturable step stops counting only on a row
// with success 1 (see [SQLite.NewerUnrestorableOn]). prune deletes these
// rows with their transaction.
const SourceNotRestorable = "manual-not-restorable"

// notRestoredSteps is, for a transaction t, its steps a manual rollback left
// in place, each as "step N (mechanism)", in step order and joined by ", ",
// or NULL.
const notRestoredSteps = `(
	SELECT GROUP_CONCAT(n.name, ', ') FROM (
		SELECT DISTINCT r.step_index AS i, 'step ' || r.step_index || ' (' || COALESCE(s.mechanism, '?') || ')' AS name
		  FROM rollback_events r
		  LEFT JOIN steps s ON s.transaction_id = r.transaction_id AND s.step_index = r.step_index
		 WHERE r.transaction_id = t.id AND r.source = '` + SourceNotRestorable + `'
		 ORDER BY r.step_index) n)`

// PersistNotRestored records a manual rollback of txnID that restored the
// steps in restored and left the steps in unrestored, which no rollback
// restores: one rollback_events row per restored step with the source
// "manual", and one per unrestored step with the source
// [SourceNotRestorable] and success 0. The transaction keeps its status:
// the change its run made is not undone. A restored step is not restored
// again by a later rollback (see [SQLite.RestoredSteps]), and an older
// transaction's rollback no longer waits for it (see
// [SQLite.NewerRevertibleOn]); an unrestored step goes on counting against
// older rollbacks on the host. A restored result that failed is refused,
// as is a transaction whose safety record is unresolved apart from the
// unrestorable residual this records.
func (s *SQLite) PersistNotRestored(ctx context.Context, txnID uuid.UUID, restored, unrestored []api.RollbackResult, at time.Time) error {
	if txnID == uuid.Nil {
		return errors.New("store: PersistNotRestored requires a non-nil transaction id")
	}
	if len(unrestored) == 0 {
		return fmt.Errorf("store: PersistNotRestored of %s names no step left in place", txnID)
	}
	for _, r := range restored {
		if !r.Success || r.PartialRestore {
			return fmt.Errorf("store: step %d of %s was not restored, so it is not recorded as restored", r.StepIndex, txnID)
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return s.busy(err)
	}
	defer func() { _ = tx.Rollback() }()
	var resolved, quiescenceUnknown, workUnknown bool
	var pending, legs sql.NullString
	markerErr := markScan(tx.QueryRowContext(ctx, `SELECT resolved, quiescence_unknown, work_quiescence_unknown, pending_json, deadman_legs_json FROM transaction_resolution WHERE txn_id=?`, txnID.String()).Scan(&resolved, &quiescenceUnknown, &workUnknown, &pending, &legs))
	if markerErr != nil && markerErr != sql.ErrNoRows {
		return markerErr
	}
	if markerErr == nil && (!resolved || quiescenceUnknown || workUnknown || nonEmptyJSONList(pending) || nonEmptyJSONList(legs)) {
		return fmt.Errorf("store: the safety record of %s is unresolved, so this rollback is not recorded", txnID)
	}
	var n int
	if err := markScan(tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM transactions WHERE id = ?`, txnID.String()).Scan(&n)); err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("store: PersistNotRestored: no transaction with id %s", txnID)
	}
	insert := func(r api.RollbackResult, source string) error {
		executed := r.ExecutedAt
		if executed.IsZero() {
			executed = at
		}
		if _, err := tx.ExecContext(ctx, `
            INSERT INTO rollback_events
                (transaction_id, step_index, source, executed_at, success, detail)
            VALUES (?, ?, ?, ?, ?, ?)`,
			txnID.String(), r.StepIndex, source, executed.UTC().Format(time.RFC3339Nano), boolToInt(r.Success && source == "manual"), r.Detail,
		); err != nil {
			return fmt.Errorf("store: insert rollback event (step %d): %w", r.StepIndex, err)
		}
		return nil
	}
	for _, r := range restored {
		if err := insert(r, "manual"); err != nil {
			return s.busy(err)
		}
	}
	for _, r := range unrestored {
		if err := insert(r, SourceNotRestorable); err != nil {
			return s.busy(err)
		}
	}
	if err := insertAcceptedNote(ctx, tx, txnID, at); err != nil {
		return s.busy(err)
	}
	return s.busy(tx.Commit())
}

// NotRestored returns the steps of txnID a manual rollback left in place
// because no rollback restores them, each as "step N (mechanism)", in step
// order, or nil.
func (s *SQLite) NotRestored(ctx context.Context, txnID uuid.UUID) ([]string, error) {
	var joined sql.NullString
	if err := markScan(s.db.QueryRowContext(ctx, `SELECT `+notRestoredSteps+` FROM transactions t WHERE t.id = ?`, txnID.String()).Scan(&joined)); err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("store: transaction %s is not in the transaction log", txnID)
		}
		return nil, fmt.Errorf("store: read the steps a rollback of %s left in place: %w", txnID, err)
	}
	if !joined.Valid || joined.String == "" {
		return nil, nil
	}
	return strings.Split(joined.String, ", "), nil
}

// UnrestorableMember is a member of a session whose record holds a step Kensa
// cannot restore (see [SQLite.UnrestorableMembers]).
type UnrestorableMember struct {
	Ref    TxnRef
	Status string
	// Steps names each such step as "step N (mechanism)", in step order.
	Steps []string
}

// UnrestorableMembers returns the members of session sessID whose record
// holds a step of a mechanism in [HostUnrestorableMechanisms], whatever their
// status, newest first: a recorded step, whatever its recorded success, or,
// for a member that records no step (such as one kensa recover finished), a
// pre-state marker of such a step. These are the steps the holder query
// counts (see [SQLite.NewerUnrestorableOn]); no rollback undoes them, so
// their effect may stay on the host whatever the member's status says.
func (s *SQLite) UnrestorableMembers(ctx context.Context, sessID uuid.UUID) ([]UnrestorableMember, error) {
	rows, err := s.db.QueryContext(ctx, `
	    SELECT t.id, t.rule_id, t.status,
	           COALESCE((SELECT GROUP_CONCAT(n.name, ', ') FROM (
	               SELECT 'step ' || s.step_index || ' (' || s.mechanism || ')' AS name FROM steps s
	                WHERE s.transaction_id = t.id AND `+unrestorableStep()+` ORDER BY s.step_index) n), ''),
	           COALESCE((SELECT GROUP_CONCAT(n.name, ', ') FROM (
	               SELECT DISTINCT p.step_index AS i, 'step ' || p.step_index || ' (' || p.mechanism || ')' AS name FROM pre_states p
	                WHERE p.transaction_id = t.id AND `+unrestorableMarker()+` ORDER BY p.step_index) n), '')
	      FROM transactions t
	     WHERE t.session_id = ?
	     ORDER BY t.start_seq IS NULL, t.start_seq DESC, t.started_at DESC`, sessID.String())
	if err != nil {
		return nil, fmt.Errorf("store: query a session's steps no rollback restores: %w", err)
	}
	defer rows.Close()
	var found []UnrestorableMember
	for rows.Next() {
		var idStr, ruleID, status, steps, markers string
		if err := markScan(rows.Scan(&idStr, &ruleID, &status, &steps, &markers)); err != nil {
			return nil, err
		}
		if steps == "" {
			steps = markers
		}
		if steps == "" {
			continue
		}
		id, err := uuid.Parse(idStr)
		if err != nil {
			return nil, fmt.Errorf("store: parse txn id %q: %w: %w", idStr, ErrUndecodable, err)
		}
		found = append(found, UnrestorableMember{Ref: TxnRef{TxnID: id, RuleID: ruleID}, Status: status, Steps: strings.Split(steps, ", ")})
	}
	return found, rows.Err()
}
