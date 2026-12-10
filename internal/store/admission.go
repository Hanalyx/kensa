package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// UnfinishedKind says why a transaction counts as unfinished on its host.
type UnfinishedKind string

const (
	// UnfinishedOpen is a journal entry with no recorded outcome: an
	// interrupted transaction, or one whose recovery has not written one.
	UnfinishedOpen UnfinishedKind = "open"
	// UnfinishedPending is an outcome whose safety record still lists
	// restorable steps, whatever its status.
	UnfinishedPending UnfinishedKind = "pending"
	// UnfinishedUnknown is a safety record whose completion, or whose remote
	// work, is unknown.
	UnfinishedUnknown UnfinishedKind = "unknown"
	// UnfinishedTimers is a safety record that still holds deadman or
	// restoration-gate legs and none of the above.
	UnfinishedTimers UnfinishedKind = "timers"
)

// Unfinished is a transaction that keeps new work off its host.
type Unfinished struct {
	TransactionID uuid.UUID
	HostID        string
	// UniqueID is the UniqueID the transaction recorded, or empty.
	UniqueID string
	// ByUniqueID reports that no host name of the keys matched it: it was
	// found by its host id alone.
	ByUniqueID bool
	Kind       UnfinishedKind
	// Recorded is the target identity the transaction recorded; nil when
	// it recorded none.
	Recorded *api.TargetIdentity
	// Clearance, when set, admits work beside the transaction on one other
	// machine (GateClearance.Admits).
	Clearance *GateClearance
}

// ClearedFor reports whether u's clearance admits the observed target.
func (u Unfinished) ClearedFor(observed *api.TargetIdentity) bool {
	return u.Clearance.Admits(u.Recorded, observed)
}

// Blocking returns the transactions in found that observed does not clear.
// A nil observation clears none.
func Blocking(found []Unfinished, observed *api.TargetIdentity) []Unfinished {
	var out []Unfinished
	for _, u := range found {
		if !u.ClearedFor(observed) {
			out = append(out, u)
		}
	}
	return out
}

// UnfinishedError refuses a PREPARE: another transaction on one of the
// host keys is unfinished. Nothing was written.
type UnfinishedError struct {
	Unfinished []Unfinished
}

func (e *UnfinishedError) Error() string {
	ids := make([]string, 0, len(e.Unfinished))
	for _, u := range e.Unfinished {
		ids = append(ids, fmt.Sprintf("%s (%s, host %q)", u.TransactionID, u.Kind, u.HostID))
	}
	return "store: the host has an unfinished transaction: " + strings.Join(ids, ", ")
}

// unfinishedResolution matches a safety record m that keeps its
// transaction unfinished, whatever the transaction's status: unresolved,
// with restorable steps pending, an unknown completion or unknown remote
// work, or recorded legs. Admission and prune retention both use it, so
// prune never deletes a record that still holds its host.
const unfinishedResolution = `m.resolved = 0
       AND ((m.pending_json IS NOT NULL AND m.pending_json <> '[]')
            OR m.quiescence_unknown = 1 OR m.work_quiescence_unknown = 1
            OR (m.deadman_legs_json IS NOT NULL AND m.deadman_legs_json <> '[]'))`

// heldBy matches when the transaction whose id is the SQL expression id
// has a safety record that keeps it unfinished. It is NULL-safe: a
// transaction with no safety record is not held.
func heldBy(id string) string {
	return `EXISTS (SELECT 1 FROM transaction_resolution m WHERE m.txn_id = ` + id + ` AND ` + unfinishedResolution + `)`
}

// unfinishedQuery selects every transaction other than the one given that
// is unfinished and whose recorded host or host id meets cond (see
// [HostKeys.clause]; its columns are host and unique_id): a journal entry with no transactions
// row; or an unresolved safety record with restorable steps pending, an
// unknown completion or unknown remote work, or recorded legs. Status does
// not decide it: a committed, staged, partially applied, rolled-back or
// recovered transaction, a scan row (no journal entry and no safety
// record), and an unrestorable residual with nothing pending are finished.
// Keys that match every host match every transaction, as the retained-work
// gate does.
func unfinishedQuery(cond string) string {
	return `SELECT id, host, unique_id, kind, recorded, clearance FROM (
    SELECT j.txn_id AS id, j.host_id AS host, COALESCE(j.` + uniqueIDColumn + `, '') AS unique_id, 'open' AS kind, j.start_seq AS seq,
           j.target_identity_json AS recorded,
           (SELECT c.identity_clearance_json FROM transaction_resolution c WHERE c.txn_id = j.txn_id) AS clearance
      FROM recover_journal j
     WHERE NOT EXISTS (SELECT 1 FROM transactions t WHERE t.id = j.txn_id)
    UNION ALL
    SELECT m.txn_id, COALESCE(t.host_id, j.host_id, ''), COALESCE(NULLIF(t.` + uniqueIDColumn + `, ''), j.` + uniqueIDColumn + `, ''),
           CASE WHEN m.pending_json IS NOT NULL AND m.pending_json <> '[]' THEN 'pending'
                WHEN m.quiescence_unknown = 1 OR m.work_quiescence_unknown = 1 THEN 'unknown'
                ELSE 'timers' END,
           COALESCE(j.start_seq, t.start_seq),
           COALESCE(t.target_identity_json, j.target_identity_json),
           m.identity_clearance_json
      FROM transaction_resolution m
      JOIN transactions t ON t.id = m.txn_id
      LEFT JOIN recover_journal j ON j.txn_id = m.txn_id
     WHERE ` + unfinishedResolution + `
) WHERE id <> ? AND ` + cond + `
ORDER BY seq IS NULL DESC, seq DESC, id`
}

// afterAdmissionCheck runs between an admission check that found nothing
// and the PREPARE it admits. Tests set it to widen that window; it does
// nothing otherwise.
var afterAdmissionCheck = func() {}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func unfinishedOn(ctx context.Context, q querier, keys HostKeys, exclude uuid.UUID) ([]Unfinished, error) {
	cond, args := keys.clause("host", "unique_id")
	rows, err := q.QueryContext(ctx, unfinishedQuery(cond), append([]any{exclude.String()}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("store: read unfinished transactions on host %s: %w", keys, err)
	}
	defer func() { _ = rows.Close() }()
	var out []Unfinished
	for rows.Next() {
		var raw, host, uniqueID, kind string
		var recorded, clearance sql.NullString
		if err := markScan(rows.Scan(&raw, &host, &uniqueID, &kind, &recorded, &clearance)); err != nil {
			return nil, err
		}
		id, err := uuid.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("store: parse transaction id %q: %w: %w", raw, ErrUndecodable, err)
		}
		u := Unfinished{TransactionID: id, HostID: host, UniqueID: uniqueID, ByUniqueID: keys.MatchedByUniqueIDOnly(host, uniqueID), Kind: UnfinishedKind(kind)}
		// The recorded identity matters only beside a clearance; without
		// one the row refuses as on a store without either.
		if u.Clearance, err = decodeClearance(clearance); err == nil && u.Clearance != nil {
			u.Recorded, err = unmarshalTargetIdentity(recorded)
		}
		if err != nil {
			return nil, fmt.Errorf("store: transaction %s: %w", id, err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// UnfinishedOn returns the transactions other than exclude that are
// unfinished on any of the host keys, newest first. It is a read: the
// authoritative check is the one PrepareAdmitted makes under the write lock.
func (s *SQLite) UnfinishedOn(ctx context.Context, keys HostKeys, exclude uuid.UUID) ([]Unfinished, error) {
	return unfinishedOn(ctx, s.db, keys, exclude)
}

// AdmissionCheckError is [SQLite.PrepareAdmitted]'s refusal when its read
// of the unfinished transactions on the host failed: nothing was written.
// Err is the read's error.
type AdmissionCheckError struct {
	Err error
}

func (e *AdmissionCheckError) Error() string {
	return "store: check the host for unfinished transactions: " + e.Err.Error()
}

// Unwrap returns the read's error.
func (e *AdmissionCheckError) Unwrap() error { return e.Err }

// PrepareAdmitted is PrepareTransaction behind the admission gate. On its
// own connection it takes the store's write lock first (BEGIN IMMEDIATE),
// so the check and the insert are one step for every process on the store:
// it refuses with *UnfinishedError, writing nothing, when another
// transaction is unfinished on any of keys, and otherwise writes the
// PREPARE and commits. An unfinished transaction whose gate clearance
// admits entry.TargetIdentity, the identity this PREPARE records, does not
// refuse.
func (s *SQLite) PrepareAdmitted(ctx context.Context, entry api.JournalEntry, preStates []api.PreState, keys HostKeys) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return s.busy(err)
	}
	defer func() { _ = conn.Close() }()
	started := time.Now()
	for {
		_, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE")
		if err == nil {
			break
		}
		if !isSQLiteBusy(err) || time.Since(started) >= 5*time.Second {
			return s.busy(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
	}()
	found, err := unfinishedOn(ctx, conn, keys, entry.TxnID)
	if err != nil {
		return &AdmissionCheckError{Err: err}
	}
	if found = Blocking(found, entry.TargetIdentity); len(found) > 0 {
		return &UnfinishedError{Unfinished: found}
	}
	afterAdmissionCheck()
	if err := insertPrepared(ctx, conn, entry, preStates); err != nil {
		return err
	}
	// Like Tx.Commit, the commit is not tied to the caller's context: a
	// cancellation there must not leave a durable PREPARE reported as failed.
	if _, err := conn.ExecContext(context.Background(), "COMMIT"); err != nil {
		return fmt.Errorf("store: commit PREPARE: %w", err)
	}
	committed = true
	return nil
}
