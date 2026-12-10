package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"
)

// RollbackOrderSource names what a session rollback's order was taken from.
type RollbackOrderSource string

const (
	// OrderStartSequence is the start order each transaction took at
	// PREPARE (transactions.start_seq).
	OrderStartSequence RollbackOrderSource = "start_order"
	// OrderStartTime is the recorded start time, used for a session with a
	// transaction recorded before the start order existed.
	OrderStartTime RollbackOrderSource = "start_time"
)

// ErrRollbackOrderUnknown reports a session whose transactions cannot be put
// in an order that undoes them newest first. Nothing has been rolled back.
var ErrRollbackOrderUnknown = errors.New("the order to roll this session back in cannot be established")

// SessionRollbackPlan is the revertible transactions of a session, newest
// first, and what that order was taken from.
type SessionRollbackPlan struct {
	Refs   []TxnRef
	Source RollbackOrderSource
	// FilesRestored lists the session's committed or staged transactions
	// with a runtime-residue outcome recorded: an earlier rollback restored
	// the files they wrote and left running state not reconciled. They
	// are not in Refs, since no rollback restores their files again.
	FilesRestored []TxnRef
	// KeptOutputsAccepted lists the session's committed or staged
	// transactions whose partial rollback, which kept the audit outputs, the
	// operator accepted as final (see [SourceAcceptedPartial]). They are
	// not in Refs, since no rollback runs on them again.
	KeptOutputsAccepted []TxnRef
}

// rollbackOrderRow is one revertible transaction as the order is decided
// from it. seq is the start order, 0 for a transaction recorded before the
// start order existed; seqKnown is false when the row records none.
type rollbackOrderRow struct {
	ref       TxnRef
	seq       int64
	seqKnown  bool
	startedAt string
}

// SessionRollbackPlan returns the transactions of sessID that carry
// revertible pre-state (committed or staged), ordered so each is undone
// before any transaction that started before it. A later transaction may
// have captured what an earlier one wrote, so undoing them in any other
// order can restore an intermediate state and report success.
//
// The order is the start order every transaction takes at PREPARE. A
// session holding a transaction recorded before that order existed (start
// order 0) is ordered by recorded start time instead, and refused, with
// [ErrRollbackOrderUnknown], when that order is not certain. See
// [planRollbackOrder].
func (s *SQLite) SessionRollbackPlan(ctx context.Context, sessID uuid.UUID) (SessionRollbackPlan, error) {
	rows, err := s.db.QueryContext(ctx, `
        SELECT t.id, t.rule_id, t.start_seq, t.started_at, `+standingResidue+`, `+standingAccepted+` FROM transactions t
        WHERE t.session_id = ? AND t.status IN ('committed', 'staged')`,
		sessID.String(),
	)
	if err != nil {
		return SessionRollbackPlan{}, fmt.Errorf("store: query a session's revertible transactions: %w", err)
	}
	defer rows.Close()
	var found []rollbackOrderRow
	var restored, accepted []TxnRef
	for rows.Next() {
		var idStr, ruleID, startedAt string
		var seq sql.NullInt64
		var residue, acceptedPartial bool
		if err := markScan(rows.Scan(&idStr, &ruleID, &seq, &startedAt, &residue, &acceptedPartial)); err != nil {
			return SessionRollbackPlan{}, err
		}
		id, err := uuid.Parse(idStr)
		if err != nil {
			return SessionRollbackPlan{}, fmt.Errorf("store: parse txn id %q: %w: %w", idStr, ErrUndecodable, err)
		}
		if acceptedPartial {
			accepted = append(accepted, TxnRef{TxnID: id, RuleID: ruleID})
			continue
		}
		if residue {
			restored = append(restored, TxnRef{TxnID: id, RuleID: ruleID})
			continue
		}
		found = append(found, rollbackOrderRow{ref: TxnRef{TxnID: id, RuleID: ruleID}, seq: seq.Int64, seqKnown: seq.Valid, startedAt: startedAt})
	}
	if err := rows.Err(); err != nil {
		return SessionRollbackPlan{}, err
	}
	var legacyMax int64
	if err := markScan(s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(legacy_max), 0) FROM start_order_mark`).Scan(&legacyMax)); err != nil {
		return SessionRollbackPlan{}, fmt.Errorf("store: read the start order mark: %w", err)
	}
	plan, err := planRollbackOrder(sessID, found, legacyMax)
	sort.Slice(restored, func(i, j int) bool { return restored[i].RuleID < restored[j].RuleID })
	plan.FilesRestored = restored
	sort.Slice(accepted, func(i, j int) bool { return accepted[i].RuleID < accepted[j].RuleID })
	plan.KeptOutputsAccepted = accepted
	return plan, err
}

// planRollbackOrder orders a session's revertible transactions newest first.
//
// When every transaction has a start order, it orders by that, and refuses
// two that share one. When any has start order 0 (recorded before the start
// order existed), it orders the whole session by recorded start time, and
// refuses before anything is rolled back when:
//   - a transaction with a start order above legacyMax (prepared after the
//     upgrade that added the order) is in the session too, since one run
//     cannot hold records from both sides of the upgrade;
//   - two transactions have the same recorded start time;
//   - the start-time order contradicts the start order of two transactions
//     that both have one.
//
// A transaction with no recorded start order at all is refused.
func planRollbackOrder(sessID uuid.UUID, found []rollbackOrderRow, legacyMax int64) (SessionRollbackPlan, error) {
	legacy := false
	for _, r := range found {
		if !r.seqKnown {
			return SessionRollbackPlan{}, fmt.Errorf("%w: transaction %s (%s) in session %s has no recorded start order", ErrRollbackOrderUnknown, r.ref.TxnID, r.ref.RuleID, sessID)
		}
		if r.seq == 0 {
			legacy = true
		}
	}
	if !legacy {
		sort.SliceStable(found, func(i, j int) bool { return found[i].seq > found[j].seq })
		for i := 1; i < len(found); i++ {
			if found[i].seq == found[i-1].seq {
				return SessionRollbackPlan{}, fmt.Errorf("%w: transactions %s and %s in session %s have the same start order", ErrRollbackOrderUnknown, found[i-1].ref.TxnID, found[i].ref.TxnID, sessID)
			}
		}
		return SessionRollbackPlan{Refs: refsOf(found), Source: OrderStartSequence}, nil
	}
	return planByStartTime(sessID, found, legacyMax)
}

// planByStartTime is planRollbackOrder's path for a session holding a
// transaction recorded before the start order existed.
func planByStartTime(sessID uuid.UUID, found []rollbackOrderRow, legacyMax int64) (SessionRollbackPlan, error) {
	for _, r := range found {
		if r.seq > legacyMax {
			return SessionRollbackPlan{}, fmt.Errorf("%w: session %s holds transactions recorded both before and after this release's start order existed (%s has start order %d), which one run cannot produce", ErrRollbackOrderUnknown, sessID, r.ref.TxnID, r.seq)
		}
	}
	times := make([]time.Time, len(found))
	for i, r := range found {
		t, err := time.Parse(time.RFC3339Nano, r.startedAt)
		if err != nil {
			return SessionRollbackPlan{}, fmt.Errorf("%w: transaction %s in session %s has a start time that cannot be read (%q)", ErrRollbackOrderUnknown, r.ref.TxnID, sessID, r.startedAt)
		}
		times[i] = t
	}
	idx := make([]int, len(found))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return times[idx[a]].After(times[idx[b]]) })
	ordered := make([]rollbackOrderRow, len(found))
	for i, k := range idx {
		ordered[i] = found[k]
		if i > 0 && times[k].Equal(times[idx[i-1]]) {
			return SessionRollbackPlan{}, fmt.Errorf("%w: transactions %s and %s in session %s have the same recorded start time", ErrRollbackOrderUnknown, found[idx[i-1]].ref.TxnID, found[k].ref.TxnID, sessID)
		}
	}
	var newer *rollbackOrderRow
	for i := range ordered {
		r := &ordered[i]
		if r.seq == 0 {
			continue
		}
		if newer != nil && r.seq >= newer.seq {
			return SessionRollbackPlan{}, fmt.Errorf("%w: in session %s, %s started after %s by recorded time but before it by start order", ErrRollbackOrderUnknown, sessID, newer.ref.TxnID, r.ref.TxnID)
		}
		newer = r
	}
	return SessionRollbackPlan{Refs: refsOf(ordered), Source: OrderStartTime}, nil
}

func refsOf(rows []rollbackOrderRow) []TxnRef {
	out := make([]TxnRef, len(rows))
	for i, r := range rows {
		out[i] = r.ref
	}
	return out
}
