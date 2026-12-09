package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// NewerUnrestorable is a transaction that applied a step Kensa cannot
// restore and that started after the transaction being rolled back, or
// cannot be ordered against it. Mechanisms lists the mechanisms of those
// steps, sorted.
type NewerUnrestorable struct {
	NewerRevertible
	Mechanisms []string
}

// NewerUnrestorableOn returns the transactions recorded under any of the
// host keys, other than target, that applied a step Kensa cannot restore
// (a step that is not capturable and succeeded) and started after target,
// or cannot be ordered against it, newest first. The status of such a
// transaction does not matter: no rollback, its run's own or a manual one,
// undoes that step, so its effect stays on the host whatever the
// transaction's status says. An empty key matches every host.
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
	                 WHERE s.transaction_id = t.id AND s.capturable = 0 AND s.success = 1)
	          FROM transactions t
	         WHERE t.id <> ?
	           AND (? = '' OR t.host_id = ?)
	           AND EXISTS (SELECT 1 FROM steps s
	                        WHERE s.transaction_id = t.id AND s.capturable = 0 AND s.success = 1)`,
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
// past newer transactions that applied changes Kensa cannot restore. Its
// detail names them; its step index is -1, since it is about the whole
// rollback, and success is 0, since the rollback may have written over
// those changes.
const SourceUnrestorableAccepted = "unrestorable_accepted"

// PersistUnrestorableAccepted records note for txnID's rollback under
// [SourceUnrestorableAccepted].
func (s *SQLite) PersistUnrestorableAccepted(ctx context.Context, txnID uuid.UUID, note string, at time.Time) error {
	if txnID == uuid.Nil {
		return errors.New("store: PersistUnrestorableAccepted requires a non-nil transaction id")
	}
	_, err := s.db.ExecContext(ctx, `
        INSERT INTO rollback_events (transaction_id, step_index, source, executed_at, success, detail)
        SELECT id, -1, ?, ?, 0, ? FROM transactions WHERE id = ?`,
		SourceUnrestorableAccepted, at.UTC().Format(time.RFC3339Nano), note, txnID.String())
	if err != nil {
		return s.busy(fmt.Errorf("store: record the accepted rollback of %s: %w", txnID, err))
	}
	return nil
}

// UnrestorableAccepted returns the notes recorded for txnID under
// [SourceUnrestorableAccepted], oldest first.
// acceptedUnrestorable is the SQL test, on transactions aliased t, that an
// unrestorable_accepted outcome is recorded for t.
const acceptedUnrestorable = `EXISTS (
	SELECT 1 FROM rollback_events r
	 WHERE r.transaction_id = t.id AND r.source = '` + SourceUnrestorableAccepted + `')`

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
