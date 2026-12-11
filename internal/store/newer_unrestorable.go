package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// NewerUnrestorable is a transaction that started after the transaction
// being rolled back, or cannot be ordered against it, and holds a step that
// may have changed the host and that no rollback restores. Mechanisms lists,
// sorted, the mechanisms of its steps Kensa cannot restore that run on the
// host (see [HostUnrestorableMechanisms]). Written lists its capturable steps
// recorded as failed that no rollback restored, with their captured
// pre-states, which say what each step was about to change.
type NewerUnrestorable struct {
	NewerRevertible
	Mechanisms []string
	Written    []WrittenStep
}

// WrittenStep is a capturable step recorded as failed that no rollback
// restored. Its handler may have written before it failed, and a rollback
// restores only steps recorded as applied, so what it wrote may stay on
// the host. Data is its captured pre-state.
type WrittenStep struct {
	StepIndex int
	Mechanism string
	Data      map[string]interface{}
}

// HostUnrestorableMechanisms are the registered mechanisms that are not
// capturable and run something on the host, sorted. Only their steps count
// as changes Kensa cannot restore. Other steps that are not capturable run
// nothing on the host: manual records an action for the operator, and
// kensa check --store records its checks as steps of mechanism "check". A
// test sweeps the handler registry so that every handler that is not
// capturable is listed here or is manual.
var HostUnrestorableMechanisms = []string{"command_exec", "crypto_policy_subpolicy", "grub_parameter_remove", "grub_parameter_set"}

// IsHostUnrestorable reports whether m is one of
// [HostUnrestorableMechanisms].
func IsHostUnrestorable(m string) bool {
	for _, h := range HostUnrestorableMechanisms {
		if m == h {
			return true
		}
	}
	return false
}

// hostUnrestorableIn is the SQL list of [HostUnrestorableMechanisms].
func hostUnrestorableIn() string {
	return "('" + strings.Join(HostUnrestorableMechanisms, "', '") + "')"
}

// notRefusedStep is the SQL test, on steps aliased s, that the step's
// transaction is not refused. A refused transaction's one step declined
// before changing anything: for a step Kensa captures, the engine read its
// state back and found it equal to the captured pre-state; for one it
// cannot capture (the grub mechanisms), the record rests on the handler
// refusing before any change, as the transaction's HostUnchanged does. So
// its step is never counted as a change that may stay on the host.
const notRefusedStep = `NOT EXISTS (SELECT 1 FROM transactions rt WHERE rt.id = s.transaction_id AND rt.status = 'refused')`

// unrestorableStep is the SQL test, on steps aliased s, for a step Kensa
// cannot restore that runs on the host, of a transaction that is not
// refused.
func unrestorableStep() string {
	return `s.capturable = 0 AND s.mechanism IN ` + hostUnrestorableIn() + ` AND ` + notRefusedStep
}

// unrestorableMarker is the SQL test, on pre_states aliased p of a
// transaction t that records no step, for such a step. kensa recover
// finishes an interrupted transaction without recording its steps, so its
// pre-state markers are the only record of them. A transaction that stopped
// after its markers were written and before its first step also records
// no step and is counted too, though its step never ran: the log does not
// tell the two apart.
func unrestorableMarker() string {
	return `NOT EXISTS (SELECT 1 FROM steps s0 WHERE s0.transaction_id = t.id)
	        AND p.capturable = 0 AND p.mechanism IN ` + hostUnrestorableIn()
}

// writtenStep is the SQL test, on steps aliased s, for a capturable step
// recorded as failed that no rollback_events row records as restored, of a
// transaction that is not refused. A manual rollback that restores a step
// its run's safety record left pending writes such a row; a run's own
// rollback does not restore a failed apply.
const writtenStep = `s.capturable = 1 AND s.success = 0
	AND NOT EXISTS (SELECT 1 FROM rollback_events r
	                 WHERE r.transaction_id = s.transaction_id AND r.step_index = s.step_index AND r.success = 1)
	AND ` + notRefusedStep

// NewerUnrestorableOn returns the transactions that match keys (see
// [HostKeys]), other than target, that started after target, or cannot be
// ordered against it (a transaction with no start order, such as one kensa
// check --store recorded, cannot), newest first, and that hold one of these
// steps:
//   - a recorded step of a mechanism in [HostUnrestorableMechanisms],
//     whatever its recorded success: a step that failed may have changed
//     the host before it failed, and the log cannot tell that from a step
//     that changed nothing;
//   - for a transaction that records no step, such as one kensa recover
//     finished or one that stopped before its first step, a pre-state
//     marker of such a mechanism: the step may have run before the run was
//     cut off;
//   - a capturable step recorded as failed that no rollback restored (see
//     [WrittenStep]).
//
// Apart from refused, the status of such a transaction does not matter: no
// rollback, its run's own or a manual one, undoes those steps, so their
// effect may stay on the host whatever the transaction's status says. A
// refused transaction's step changed nothing, so it is never returned for
// its step. Keys that match every host match every transaction.
//
// Restoring target's pre-state can write over that effect. Which of these
// a rollback of target must answer for is decided by the caller, from the
// mechanisms of both (see the engine's unrestorable-newer check).
func (s *SQLite) NewerUnrestorableOn(ctx context.Context, keys HostKeys, target uuid.UUID) ([]NewerUnrestorable, error) {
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
	var found []NewerUnrestorable
	seen := map[uuid.UUID]bool{}
	rows, err := s.db.QueryContext(ctx, `
        SELECT t.id, t.status, t.rule_id, t.host_id, COALESCE(t.`+uniqueIDColumn+`, ''), COALESCE(t.session_id, ''), t.start_seq, t.started_at,
               COALESCE((SELECT GROUP_CONCAT(DISTINCT s.mechanism) FROM steps s
                          WHERE s.transaction_id = t.id AND `+unrestorableStep()+`), '') || ',' ||
               COALESCE((SELECT GROUP_CONCAT(DISTINCT p.mechanism) FROM pre_states p
                          WHERE p.transaction_id = t.id AND `+unrestorableMarker()+`), '')
          FROM transactions t
         WHERE t.id <> ?
           AND `+cond+`
           AND (EXISTS (SELECT 1 FROM steps s WHERE s.transaction_id = t.id AND (`+unrestorableStep()+`))
                OR EXISTS (SELECT 1 FROM pre_states p WHERE p.transaction_id = t.id AND `+unrestorableMarker()+`)
                OR EXISTS (SELECT 1 FROM steps s WHERE s.transaction_id = t.id AND `+writtenStep+`))`,
		append([]any{target.String()}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("store: read transactions with unrestorable steps on host %s: %w", keys, err)
	}
	for rows.Next() {
		var raw, status, mechs string
		var n NewerUnrestorable
		var ck orderKey
		var cseq sql.NullInt64
		if err := markScan(rows.Scan(&raw, &status, &n.RuleID, &n.HostID, &n.UniqueID, &n.SessionID, &cseq, &ck.startedAt, &mechs)); err != nil {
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
		n.Mechanisms = splitMechanisms(mechs)
		found = append(found, n)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return nil, err
	}
	for i := range found {
		w, err := s.writtenSteps(ctx, found[i].TransactionID)
		if err != nil {
			return nil, err
		}
		found[i].Written = w
	}
	sort.SliceStable(found, func(i, j int) bool {
		newer, known := startedAfter(found[i].order, found[j].order, legacyMax)
		return known && newer
	})
	return found, nil
}

// splitMechanisms returns the distinct non-empty names in a comma-separated
// list, sorted.
func splitMechanisms(list string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range strings.Split(list, ",") {
		if m != "" && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

// writtenSteps returns txnID's capturable steps recorded as failed that no
// rollback restored, with their captured pre-states, by step index. A step
// with no captured pre-state is returned with no data.
func (s *SQLite) writtenSteps(ctx context.Context, txnID uuid.UUID) ([]WrittenStep, error) {
	rows, err := s.db.QueryContext(ctx, `
	    SELECT s.step_index, s.mechanism, COALESCE(p.state_json, 'null')
	      FROM steps s
	      LEFT JOIN pre_states p ON p.transaction_id = s.transaction_id AND p.step_index = s.step_index
	     WHERE s.transaction_id = ? AND `+writtenStep+`
	     ORDER BY s.step_index`, txnID.String())
	if err != nil {
		return nil, fmt.Errorf("store: read the failed steps of %s: %w", txnID, err)
	}
	defer rows.Close()
	var out []WrittenStep
	for rows.Next() {
		var w WrittenStep
		var state string
		if err := markScan(rows.Scan(&w.StepIndex, &w.Mechanism, &state)); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(state), &w.Data); err != nil {
			return nil, fmt.Errorf("store: unmarshal pre-state %d of %s: %w: %w", w.StepIndex, txnID, ErrUndecodable, err)
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// NewerUnrestorableForTxn is [SQLite.NewerUnrestorableOn] for txnID's
// recorded host and host id. A transaction that records no host is checked
// against every host.
func (s *SQLite) NewerUnrestorableForTxn(ctx context.Context, txnID uuid.UUID) ([]NewerUnrestorable, error) {
	var host, hostUUID string
	if err := markScan(s.db.QueryRowContext(ctx, `SELECT host_id, COALESCE(`+uniqueIDColumn+`, '') FROM transactions WHERE id = ?`, txnID.String()).Scan(&host, &hostUUID)); err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("store: transaction %s is not in the transaction log", txnID)
		}
		return nil, fmt.Errorf("store: read the host of %s: %w", txnID, err)
	}
	return s.NewerUnrestorableOn(ctx, HostKeys{Names: []string{host}, UniqueIDs: UniqueIDs(hostUUID)}, txnID)
}

// SourceUnrestorableAccepted is the rollback_events source of the note a
// manual rollback records when it proceeded, by the operator's acceptance,
// past newer transactions that hold changes no rollback restores. Its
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
		return fmt.Errorf("store: record that the rollback of %s ran past changes no rollback restores: %w", txnID, err)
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
