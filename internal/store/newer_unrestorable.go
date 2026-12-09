package store

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// NewerUnrestorable is a transaction that ran a step Kensa cannot
// restore and that started after the transaction being rolled back, or
// cannot be ordered against it. Mechanisms lists the mechanisms of those
// steps, sorted.
type NewerUnrestorable struct {
	NewerRevertible
	Mechanisms []string
}

// unrestorableStep is the SQL test, on steps aliased s, for a step Kensa
// cannot restore that may have changed the host (see
// [SQLite.NewerUnrestorableOn]).
const unrestorableStep = `s.capturable = 0 AND s.mechanism <> 'manual'`

// NewerUnrestorableOn returns the transactions recorded under any of the
// host keys, other than target, that ran a step Kensa cannot restore and
// started after target, or cannot be ordered against it, newest first. Such
// a step is one that is not capturable and was handed to its handler (a
// step row exists only for those), whatever its recorded success: a step
// that failed may have changed the host before it failed, and one whose
// completion was lost may have finished, and the log cannot tell those from
// a step that changed nothing. A manual step is left out: its handler runs
// nothing on the host. The status of such a transaction does not matter:
// no rollback, its run's own or a manual one, undoes that step, so its
// effect may stay on the host whatever the transaction's status says. An
// empty key matches every host.
//
// Restoring target's pre-state can write over that effect. Which of these
// a rollback of target must answer for is decided by the caller, from the
// mechanisms of both (see the engine's unrestorable-newer check).
func (s *SQLite) NewerUnrestorableOn(ctx context.Context, keys []string, target uuid.UUID) ([]NewerUnrestorable, error) {
	var tk orderKey
	var tseq sql.NullInt64
	if err := markScan(s.db.QueryRowContext(ctx, `SELECT start_seq, started_at FROM transactions WHERE id = ?`, target.String()).Scan(&tseq, &tk.startedAt)); err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("store: transaction %s is not in the transaction log", target)
		}
		return nil, fmt.Errorf("store: read the start order of %s: %w", target, err)
	}
	tk.seq, tk.seqKnown = tseq.Int64, tseq.Valid
	var legacyMax int64
	if err := markScan(s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(legacy_max), 0) FROM start_order_mark`).Scan(&legacyMax)); err != nil {
		return nil, fmt.Errorf("store: read the start order mark: %w", err)
	}
	if len(keys) == 0 {
		keys = []string{""}
	}
	var found []NewerUnrestorable
	seen := map[uuid.UUID]bool{}
	for _, key := range keys {
		rows, err := s.db.QueryContext(ctx, `
	        SELECT t.id, t.status, t.rule_id, t.host_id, COALESCE(t.session_id, ''), t.start_seq, t.started_at,
	               (SELECT GROUP_CONCAT(DISTINCT s.mechanism) FROM steps s
	                 WHERE s.transaction_id = t.id AND `+unrestorableStep+`)
	          FROM transactions t
	         WHERE t.id <> ?
	           AND (? = '' OR t.host_id = ?)
	           AND EXISTS (SELECT 1 FROM steps s
	                        WHERE s.transaction_id = t.id AND `+unrestorableStep+`)`,
			target.String(), key, key)
		if err != nil {
			return nil, fmt.Errorf("store: read transactions with unrestorable steps on host %q: %w", key, err)
		}
		for rows.Next() {
			var raw, status, mechs string
			var n NewerUnrestorable
			var ck orderKey
			var cseq sql.NullInt64
			if err := markScan(rows.Scan(&raw, &status, &n.RuleID, &n.HostID, &n.SessionID, &cseq, &ck.startedAt, &mechs)); err != nil {
				_ = rows.Close()
				return nil, err
			}
			id, err := uuid.Parse(raw)
			if err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("store: parse transaction id %q: %w: %w", raw, ErrUndecodable, err)
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			ck.seq, ck.seqKnown = cseq.Int64, cseq.Valid
			newer, known := startedAfter(ck, tk, legacyMax)
			if known && !newer {
				continue
			}
			n.TransactionID, n.Status, n.OrderUnknown, n.order = id, status, !known, ck
			n.Mechanisms = strings.Split(mechs, ",")
			sort.Strings(n.Mechanisms)
			found = append(found, n)
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return nil, err
		}
	}
	sort.SliceStable(found, func(i, j int) bool {
		newer, known := startedAfter(found[i].order, found[j].order, legacyMax)
		return known && newer
	})
	return found, nil
}

// NewerUnrestorableForTxn is [SQLite.NewerUnrestorableOn] for txnID's
// recorded host. A transaction that records no host is checked against
// every host.
func (s *SQLite) NewerUnrestorableForTxn(ctx context.Context, txnID uuid.UUID) ([]NewerUnrestorable, error) {
	var host string
	if err := markScan(s.db.QueryRowContext(ctx, `SELECT host_id FROM transactions WHERE id = ?`, txnID.String()).Scan(&host)); err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("store: transaction %s is not in the transaction log", txnID)
		}
		return nil, fmt.Errorf("store: read the host of %s: %w", txnID, err)
	}
	return s.NewerUnrestorableOn(ctx, []string{host}, txnID)
}

// SourceUnrestorableAccepted is the rollback_events source of the note a
// manual rollback records when it proceeded, by the operator's acceptance,
// past newer transactions that ran steps Kensa cannot restore. Its
// detail names them; its step index is -1, since it is about the whole
// rollback, and success is 0, since the rollback may have written over
// those changes.
const SourceUnrestorableAccepted = "unrestorable_accepted"

type acceptedNoteKey struct{}

// WithUnrestorableAcceptedNote returns ctx carrying note, the record of a
// manual rollback that runs with --accept-unrestorable past newer changes
// Kensa cannot restore. The write that records that rollback's outcome
// ([SQLite.PersistRollback], [SQLite.PersistWholeRollback] or
// [SQLite.PersistRuntimeResidue]) records the note in the same SQL
// transaction, under [SourceUnrestorableAccepted], so the outcome is never
// recorded without it.
func WithUnrestorableAcceptedNote(ctx context.Context, note string) context.Context {
	return context.WithValue(ctx, acceptedNoteKey{}, note)
}

// insertAcceptedNote records, within tx, the note ctx carries (see
// [WithUnrestorableAcceptedNote]) for txnID's rollback. Without one it
// records nothing.
func insertAcceptedNote(ctx context.Context, tx *sql.Tx, txnID uuid.UUID, at time.Time) error {
	note, _ := ctx.Value(acceptedNoteKey{}).(string)
	if note == "" {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
        INSERT INTO rollback_events (transaction_id, step_index, source, executed_at, success, detail)
        VALUES (?, -1, ?, ?, 0, ?)`,
		txnID.String(), SourceUnrestorableAccepted, at.UTC().Format(time.RFC3339Nano), note); err != nil {
		return fmt.Errorf("store: record that the rollback of %s ran past changes Kensa cannot restore: %w", txnID, err)
	}
	return nil
}

// acceptedUnrestorable is the SQL test, on transactions aliased t, that an
// unrestorable_accepted outcome is recorded for t.
const acceptedUnrestorable = `EXISTS (
	SELECT 1 FROM rollback_events r
	 WHERE r.transaction_id = t.id AND r.source = '` + SourceUnrestorableAccepted + `')`

// UnrestorableAccepted returns the notes recorded for txnID under
// [SourceUnrestorableAccepted], oldest first.
func (s *SQLite) UnrestorableAccepted(ctx context.Context, txnID uuid.UUID) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT detail FROM rollback_events WHERE transaction_id = ? AND source = ? ORDER BY executed_at`, txnID.String(), SourceUnrestorableAccepted)
	if err != nil {
		return nil, fmt.Errorf("store: read the accepted rollbacks of %s: %w", txnID, err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var d sql.NullString
		if err := markScan(rows.Scan(&d)); err != nil {
			return nil, err
		}
		out = append(out, d.String)
	}
	return out, rows.Err()
}
