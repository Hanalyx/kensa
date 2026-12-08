package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

// StartMark returns the largest start order a journal entry took when the
// order was introduced. Every order given since is above it.
func (s *SQLite) StartMark(ctx context.Context) (int64, error) {
	var v sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(legacy_max) FROM start_order_mark`).Scan(&v); err != nil {
		return 0, fmt.Errorf("store: read the start order mark: %w", err)
	}
	return v.Int64, nil
}

// StartAfter reports whether order a was given after order b, and whether
// that is known. An order of 0 belongs to a transaction recorded before the
// order existed: it is before every order above mark, and unordered against
// another 0 or an order at or below mark. An order that is not recorded
// (known false) is unordered against everything.
func StartAfter(a int64, aKnown bool, b int64, bKnown bool, mark int64) (after, known bool) {
	switch {
	case !aKnown || !bKnown:
		return false, false
	case a == 0 && b == 0:
		return false, false
	case a == 0:
		return false, b > mark
	case b == 0:
		return a > mark, a > mark
	}
	return a > b, true
}

// NewerChange is a transaction with no journal entry whose change is still
// on the host, prepared after a given entry or not known to be before it.
type NewerChange struct {
	TransactionID uuid.UUID
	HostID        string
	Status        string
	// Ordered is true when the transaction is known to be newer; false
	// when the order of the two is unknown.
	Ordered bool
	// Recorded is false when the transaction has no recorded start order
	// (it never prepared, or the store was edited); an unordered change
	// that has one was recorded by an earlier release, beside an entry
	// prepared before the upgrade.
	Recorded bool
}

// NewerChanges returns, newest first, the transactions recorded under any
// of hosts that have no journal entry, whose change is still on the host,
// and that were prepared after id's journal entry or whose order against it
// is not recorded. A change is still on the host when the status is
// committed, staged or partially_applied, or rollback_failed or errored
// with steps pending in an unresolved safety record, or rollback_failed or
// errored with no safety record and order 0 (an outcome recorded before
// this release, whose pending steps are unknown). An id with no recorded
// order is an error.
func (s *SQLite) NewerChanges(ctx context.Context, id uuid.UUID, hosts []string) ([]NewerChange, error) {
	var seq sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT start_seq FROM recover_journal WHERE txn_id=?`, id.String()).Scan(&seq); err != nil {
		return nil, fmt.Errorf("store: read the start order of %s: %w", id, err)
	}
	if !seq.Valid || seq.Int64 <= 0 || len(hosts) == 0 {
		return nil, fmt.Errorf("store: %s has no recorded start order", id)
	}
	mark, err := s.StartMark(ctx)
	if err != nil {
		return nil, err
	}
	args := []any{id.String()}
	marks := make([]string, 0, len(hosts))
	for _, h := range hosts {
		marks = append(marks, "?")
		args = append(args, h)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT t.id, t.host_id, t.status, t.start_seq FROM transactions t
 LEFT JOIN transaction_resolution m ON m.txn_id=t.id
 WHERE t.id<>? AND t.host_id IN (`+strings.Join(marks, ",")+`)
   AND NOT EXISTS (SELECT 1 FROM recover_journal j WHERE j.txn_id=t.id)
   AND (t.status IN ('committed','staged','partially_applied')
        OR (t.status IN ('rollback_failed','errored') AND m.txn_id IS NOT NULL AND m.resolved=0
            AND m.pending_json IS NOT NULL AND m.pending_json<>'[]')
        OR (t.status IN ('rollback_failed','errored') AND m.txn_id IS NULL AND t.start_seq=0))
 ORDER BY t.start_seq IS NULL DESC, t.start_seq DESC, t.id`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: read newer changes than %s: %w", id, err)
	}
	defer func() { _ = rows.Close() }()
	var out []NewerChange
	for rows.Next() {
		var raw, host, status string
		var other sql.NullInt64
		if err := rows.Scan(&raw, &host, &status, &other); err != nil {
			return nil, err
		}
		after, known := StartAfter(other.Int64, other.Valid, seq.Int64, true, mark)
		if known && !after {
			continue
		}
		tid, err := uuid.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("store: parse transaction id %q: %w", raw, err)
		}
		out = append(out, NewerChange{TransactionID: tid, HostID: host, Status: status, Ordered: known, Recorded: other.Valid})
	}
	return out, rows.Err()
}
