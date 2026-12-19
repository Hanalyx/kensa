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

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
)

// NewerRevertible is a transaction that a rollback of an older one on the
// same host must wait for: it still holds a change to restore and started
// after the older one, or the order between the two cannot be established.
type NewerRevertible struct {
	TransactionID uuid.UUID
	RuleID        string
	HostID        string
	// UniqueID is the UniqueID the transaction recorded, or empty.
	UniqueID string
	// ByUniqueID reports that no host name of the keys matched it: it was
	// found by its host id alone.
	ByUniqueID bool
	// SessionID is the session the transaction belongs to, empty when it
	// has none.
	SessionID string
	// Status is the transaction's recorded status.
	Status string
	// OrderUnknown reports that the two transactions' order cannot be
	// established, rather than that this one is known to be newer.
	OrderUnknown bool

	order orderKey
}

// orderKey is what decides a transaction's place in the start order: its
// start order, 0 when it was recorded before the start order existed, and
// its recorded start time. seqKnown is false when the row records no start
// order.
type orderKey struct {
	seq       int64
	seqKnown  bool
	startedAt string
}

// startedAfter reports whether c started after t: newer is the answer and
// known is false when the order cannot be established. A transaction
// prepared after the upgrade that added the start order (start order above
// legacyMax) is newer than every transaction recorded before it. Two
// transactions from before it are ordered by recorded start time, which
// must differ, parse, and agree with their start orders when both have
// one.
func startedAfter(c, t orderKey, legacyMax int64) (newer, known bool) {
	if !c.seqKnown || !t.seqKnown {
		return false, false
	}
	cNew, tNew := c.seq > legacyMax, t.seq > legacyMax
	switch {
	case cNew && tNew:
		if c.seq == t.seq {
			return false, false
		}
		return c.seq > t.seq, true
	case cNew != tNew:
		return cNew, true
	}
	ct, err := time.Parse(time.RFC3339Nano, c.startedAt)
	if err != nil {
		return false, false
	}
	tt, err := time.Parse(time.RFC3339Nano, t.startedAt)
	if err != nil {
		return false, false
	}
	if ct.Equal(tt) {
		return false, false
	}
	newer = ct.After(tt)
	if c.seq > 0 && t.seq > 0 && (c.seq > t.seq) != newer {
		return false, false
	}
	return newer, true
}

// NewerRevertibleOn returns the transactions that match keys (see
// [HostKeys]), other than target, that a rollback of target must wait for, newest
// first. Each
// still holds a change Kensa can restore: its status is committed, staged,
// rollback_failed, partially_applied or errored; it has a capturable step
// that applied successfully and that neither its run's own rollback nor a
// manual rollback restored (see [SQLite.holdsChange]); and no runtime-residue
// outcome is recorded for it (see [SQLite.PersistRuntimeResidue]). It also
// started after target, or cannot be ordered against it. Keys that match
// every host match every transaction, as in [SQLite.UnfinishedOn]. Restoring target's
// pre-state underneath such a transaction, and that transaction's pre-state
// later, would leave the state between the two changes.
//
// A step that failed to apply is not counted here: Kensa does not reverse a
// failed step, so rolling its transaction back first would not clear it.
// [SQLite.NewerUnrestorableOn] counts it instead, as a change no rollback
// restores, which the operator may accept.
func (s *SQLite) NewerRevertibleOn(ctx context.Context, keys HostKeys, target uuid.UUID) ([]NewerRevertible, error) {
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
	cond, args := keys.clause("t.host_id", "t."+uniqueIDColumn)
	var found []NewerRevertible
	seen := map[uuid.UUID]bool{}
	rows, err := s.db.QueryContext(ctx, `
        SELECT t.id, t.status, t.rule_id, t.host_id, COALESCE(t.`+uniqueIDColumn+`, ''), COALESCE(t.session_id, ''), t.start_seq, t.started_at
          FROM transactions t
         WHERE t.id <> ?
           AND t.status IN ('committed', 'staged', 'rollback_failed', 'partially_applied', 'errored')
           AND `+cond+`
           AND EXISTS (SELECT 1 FROM steps s
                        WHERE s.transaction_id = t.id AND s.capturable = 1 AND s.success = 1
                          AND NOT EXISTS (SELECT 1 FROM rollback_events r
                                           WHERE r.transaction_id = t.id AND r.step_index = s.step_index
                                             AND r.source = 'manual' AND r.success = 1))
           AND NOT `+standingResidue+`
           AND NOT `+standingAccepted,
		append([]any{target.String()}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("store: read revertible transactions on host %s: %w", keys, err)
	}
	for rows.Next() {
		var raw, status string
		var n NewerRevertible
		var ck orderKey
		var cseq sql.NullInt64
		if err := markScan(rows.Scan(&raw, &status, &n.RuleID, &n.HostID, &n.UniqueID, &n.SessionID, &cseq, &ck.startedAt)); err != nil {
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
		n.ByUniqueID = keys.MatchedByUniqueIDOnly(n.HostID, n.UniqueID)
		found = append(found, n)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return nil, err
	}
	// The query above leaves out a step a manual rollback restored. A
	// transaction whose run failed also ran its own rollback; a step that
	// rollback restored completely holds nothing either.
	out := found[:0]
	for _, n := range found {
		holds, err := s.holdsChange(ctx, n.TransactionID, n.Status)
		if err != nil {
			return nil, err
		}
		if holds {
			out = append(out, n)
		}
	}
	// Newest first, so a caller that undoes them in this order meets no
	// newer holder at each step. A pair whose order cannot be established
	// keeps the order it was read in.
	sort.SliceStable(out, func(i, j int) bool {
		newer, known := startedAfter(out[i].order, out[j].order, legacyMax)
		return known && newer
	})
	return out, nil
}

// NewerRevertibleForTxn is [SQLite.NewerRevertibleOn] for txnID's recorded
// host and host id. A transaction that records no host is checked against
// every host.
func (s *SQLite) NewerRevertibleForTxn(ctx context.Context, txnID uuid.UUID) ([]NewerRevertible, error) {
	var host, hostUUID string
	if err := markScan(s.db.QueryRowContext(ctx, `SELECT host_id, COALESCE(`+uniqueIDColumn+`, '') FROM transactions WHERE id = ?`, txnID.String()).Scan(&host, &hostUUID)); err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("store: transaction %s is not in the transaction log", txnID)
		}
		return nil, fmt.Errorf("store: read the host of %s: %w", txnID, err)
	}
	return s.NewerRevertibleOn(ctx, HostKeys{Names: []string{host}, UniqueIDs: UniqueIDs(hostUUID)}, txnID)
}

// holdsChange reports whether txnID has a capturable step that applied
// successfully and that [SQLite.RestoredSteps] does not report restored.
func (s *SQLite) holdsChange(ctx context.Context, txnID uuid.UUID, status string) (bool, error) {
	rows, err := s.db.QueryContext(ctx, `
        SELECT s.step_index FROM steps s
         WHERE s.transaction_id = ? AND s.capturable = 1 AND s.success = 1`, txnID.String())
	if err != nil {
		return false, fmt.Errorf("store: read the steps of %s: %w", txnID, err)
	}
	var applied []int
	for rows.Next() {
		var i int
		if err := markScan(rows.Scan(&i)); err != nil {
			_ = rows.Close()
			return false, err
		}
		applied = append(applied, i)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return false, err
	}
	if len(applied) == 0 {
		return false, nil
	}
	restored, err := s.restoredSteps(ctx, txnID, status)
	if err != nil {
		return false, err
	}
	for _, i := range applied {
		if !restored[i] {
			return true, nil
		}
	}
	return false, nil
}

// RestoredSteps returns the steps of txnID that a rollback already restored
// completely: its run's own rollback (the envelope's RollbackResults with
// Success and no PartialRestore; only a run that did not commit ran one) or
// a manual rollback (a successful rollback_events row with source
// "manual"), less any step the safety record still lists as pending. The
// newer-transaction check and a manual rollback both decide
// with it, so a step the check treats as restored is one the rollback does
// not run again.
func (s *SQLite) RestoredSteps(ctx context.Context, txnID uuid.UUID) (map[int]bool, error) {
	var status string
	if err := markScan(s.db.QueryRowContext(ctx, `SELECT status FROM transactions WHERE id = ?`, txnID.String()).Scan(&status)); err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("store: transaction %s is not in the transaction log", txnID)
		}
		return nil, fmt.Errorf("store: read the status of %s: %w", txnID, err)
	}
	return s.restoredSteps(ctx, txnID, status)
}

func (s *SQLite) restoredSteps(ctx context.Context, txnID uuid.UUID, status string) (map[int]bool, error) {
	restored := map[int]bool{}
	rows, err := s.db.QueryContext(ctx, `SELECT step_index FROM rollback_events WHERE transaction_id = ? AND source = 'manual' AND success = 1`, txnID.String())
	if err != nil {
		return nil, fmt.Errorf("store: read the rollbacks of %s: %w", txnID, err)
	}
	for rows.Next() {
		var i int
		if err := markScan(rows.Scan(&i)); err != nil {
			_ = rows.Close()
			return nil, err
		}
		restored[i] = true
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return nil, err
	}
	if status != "committed" && status != "staged" {
		rec, err := s.Get(ctx, txnID)
		if err != nil {
			return nil, fmt.Errorf("store: read the record of %s: %w", txnID, err)
		}
		if rec.Envelope != nil {
			for _, r := range rec.Envelope.RollbackResults {
				if r.Success && !r.PartialRestore {
					restored[r.StepIndex] = true
				}
			}
		}
	}
	// A step the safety record still lists as pending is not restored,
	// whatever a rollback reported for it: its restoration did not read
	// back, or never finished.
	marker, err := s.LoadResolution(ctx, txnID)
	if err != nil {
		return nil, fmt.Errorf("store: read the safety record of %s: %w", txnID, err)
	}
	if marker != nil && !marker.Resolved {
		for _, i := range marker.Pending {
			delete(restored, i)
		}
	}
	return restored, nil
}

// SourceRuntimeResidue is the rollback_events source of a manual rollback
// that restored the files its transaction wrote and left only running
// state, and files rebuilt from them at boot, for a reboot or the remedy
// its detail names. One row is written per step result of that rollback.
// prune deletes these rows with their transaction.
const SourceRuntimeResidue = "manual-runtime-residue"

// standingResidue is true for a transaction t with a runtime-residue
// outcome recorded. The outcome is final: the files are restored, and no
// later rollback restores them again (see [SQLite.PersistRuntimeResidue]).
const standingResidue = `EXISTS (
	SELECT 1 FROM rollback_events r
	 WHERE r.transaction_id = t.id AND r.source = '` + SourceRuntimeResidue + `')`

// RuntimeResidueStanding reports whether a runtime-residue outcome is
// recorded for txnID: a manual rollback restored the files it wrote and
// left only running state. Such a transaction keeps its status; a rollback
// of an older transaction does not wait for it, and no rollback of it
// restores its files again.
func (s *SQLite) RuntimeResidueStanding(ctx context.Context, txnID uuid.UUID) (bool, error) {
	var standing bool
	if err := markScan(s.db.QueryRowContext(ctx, `SELECT `+standingResidue+` FROM transactions t WHERE t.id = ?`, txnID.String()).Scan(&standing)); err != nil {
		if err == sql.ErrNoRows {
			return false, fmt.Errorf("store: transaction %s is not in the transaction log", txnID)
		}
		return false, fmt.Errorf("store: read the rollback outcome of %s: %w", txnID, err)
	}
	return standing, nil
}

// PersistRuntimeResidue records a manual rollback of txnID that restored
// the files every step wrote and left only running state, and files rebuilt
// from them at boot, that a reboot or the remedy in each step's detail
// reconciles: one rollback_events row per step result, with the source
// [SourceRuntimeResidue]. The transaction keeps its status. The outcome is
// final: once older transactions are restored underneath it, its own
// pre-state holds their changes, so restoring its files again would put
// them back. A result that failed is refused, as is a transaction whose
// safety record is unresolved (pending steps, an unrestorable residual,
// recorded legs or unknown quiescence): its rollback is not otherwise
// complete.
func (s *SQLite) PersistRuntimeResidue(ctx context.Context, txnID uuid.UUID, results []api.RollbackResult, rolledBackAt time.Time) error {
	if txnID == uuid.Nil {
		return errors.New("store: PersistRuntimeResidue requires a non-nil transaction id")
	}
	for _, r := range results {
		if !r.Success && !r.PartialRestore {
			return fmt.Errorf("store: step %d of %s failed, which is not runtime residue", r.StepIndex, txnID)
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
	if markerErr == nil && quiescenceUnknown {
		return s.quiescenceUnknown(ctx, tx, txnID)
	}
	if markerErr == nil && (!resolved || unrestorable || workUnknown || nonEmptyJSONList(pending) || nonEmptyJSONList(legs)) {
		return fmt.Errorf("store: the safety record of %s is unresolved, so its rollback is not complete apart from running state", txnID)
	}
	var n int
	if err := markScan(tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM transactions WHERE id = ?`, txnID.String()).Scan(&n)); err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("store: PersistRuntimeResidue: no transaction with id %s", txnID)
	}
	for _, r := range results {
		if _, err := tx.ExecContext(ctx, `
            INSERT INTO rollback_events
                (transaction_id, step_index, source, executed_at, success, detail, outcome)
            VALUES (?, ?, ?, ?, ?, ?, ?)`,
			txnID.String(), r.StepIndex, SourceRuntimeResidue,
			r.ExecutedAt.UTC().Format(time.RFC3339Nano),
			boolToInt(r.Success), r.Detail, recordedOutcome(r, true),
		); err != nil {
			return s.busy(fmt.Errorf("store: insert rollback event (step %d): %w", r.StepIndex, err))
		}
	}
	if err := insertAcceptedNote(ctx, tx, txnID, rolledBackAt); err != nil {
		return s.busy(err)
	}
	return s.busy(tx.Commit())
}

// recordedOutcome is the outcome a rollback_events row records for r:
// restored for a step restored; for a partial step, runtime_pending when
// the row is a runtime-residue outcome, else partial; failed otherwise.
// Its names are the classes of internal/rollbackoutcome.
func recordedOutcome(r api.RollbackResult, residue bool) string {
	switch {
	case r.PartialRestore && residue:
		return string(rollbackoutcome.RuntimePending)
	case r.PartialRestore:
		return string(rollbackoutcome.Partial)
	case r.Success:
		return string(rollbackoutcome.Restored)
	}
	return string(rollbackoutcome.Failed)
}

// nonEmptyJSONList reports whether a stored JSON list holds anything: a
// NULL, empty, "null" or "[]" value holds nothing.
func nonEmptyJSONList(v sql.NullString) bool {
	t := strings.TrimSpace(v.String)
	return v.Valid && t != "" && t != "null" && t != "[]"
}
