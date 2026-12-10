package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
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
	// WorkQuiescenceUnknown distinguishes an uncertain Apply/rollback from
	// uncertainty about the deadman itself. Owning-path cancellation or an
	// explicit operator acknowledgment clears only the latter.
	WorkQuiescenceUnknown bool
	Pending               []int
	Unrestorable          bool
	Residual              api.TransactionStatus
	DeadmanFiresAt        time.Time
	DeadmanLegs           []DeadmanLeg
	// GateClearance, when set, admits work beside this unfinished
	// transaction on one other machine. An acknowledgment drops it.
	GateClearance *GateClearance
}

// DeadmanLeg is one durable scheduled-restorer identity. Marker is the
// transaction-specific token carried by an at(1) job; it prevents a reused
// numeric job ID from being mistaken for the original timer.
type DeadmanLeg struct {
	Scheduler string `json:"scheduler"`
	JobID     string `json:"job_id"`
	Marker    string `json:"marker,omitempty"`
	// BootID is the target's boot id when an agent leg was armed. An
	// agent leg is a timer in the agent process's memory, so a different
	// boot id on the target shows that it can no longer fire; it does not
	// show that it never ran.
	BootID string `json:"boot_id,omitempty"`
}

// RetainedDeadman identifies a scheduled restorer that can still fire for an
// unresolved transaction on a host.
type RetainedDeadman struct {
	TransactionID uuid.UUID
	HostID        string
	// UniqueID is the UniqueID the transaction recorded, or empty.
	UniqueID string
	// ByUniqueID reports that no host name of the keys matched it: it was
	// found by its host id alone.
	ByUniqueID bool
	FiresAt    time.Time
	Legs       []DeadmanLeg
	// RestorationIdle: the only leg is the transaction's restoration gate
	// and its completion is known, so no restoration of it is running. New
	// work is still refused by it; another entry's recovery is not. Its
	// holder is unfinished, so a manual rollback of another transaction is
	// refused beside it by the admission rule, not by the gate.
	RestorationIdle bool
	// StartSeq is the order the transaction's journal entry was prepared
	// in; StartKnown is false when the entry has no recorded order, which
	// only an edited store leaves: every entry is given one at PREPARE and
	// migration gives one to every entry it finds.
	StartSeq   int64
	StartKnown bool
}

// QuiescenceAcknowledgmentPrecondition is the one operator-facing statement
// used everywhere Kensa refuses work behind an unresolved remote operation or
// retained deadman. A fired marker records that rollback started, not that it
// completed, so the operator must distinguish completion from a timer that is
// gone without ever running.
const QuiescenceAcknowledgmentPrecondition = "confirm on the host that remote work has stopped and every listed timer either completed its rollback or is gone without running"

func pendingJSON(indices []int) (string, error) {
	if indices == nil {
		indices = []int{}
	}
	b, err := json.Marshal(indices)
	return string(b), err
}

func deadmanJSON(legs []DeadmanLeg) (any, error) {
	if len(legs) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(legs)
	if err != nil {
		return nil, err
	}
	return string(b), nil
}

func decodeDeadman(raw sql.NullString) ([]DeadmanLeg, error) {
	if !raw.Valid || raw.String == "" {
		return nil, nil
	}
	var legs []DeadmanLeg
	if err := json.Unmarshal([]byte(raw.String), &legs); err != nil {
		return nil, fmt.Errorf("store: invalid retained deadman legs: %w: %w", ErrUndecodable, err)
	}
	return legs, nil
}

func writeResolution(ctx context.Context, tx *sql.Tx, id uuid.UUID, r Resolution) error {
	pending, err := pendingJSON(r.Pending)
	if err != nil {
		return err
	}
	var firesAt any
	if !r.DeadmanFiresAt.IsZero() {
		firesAt = r.DeadmanFiresAt.UnixNano()
	}
	legs, err := deadmanJSON(r.DeadmanLegs)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO transaction_resolution
	        (txn_id,resolved,quiescence_unknown,work_quiescence_unknown,pending_json,unrestorable,residual_status,deadman_fires_at,deadman_legs_json)
	        VALUES (?,?,?,?,?,?,?,?,?)
        ON CONFLICT(txn_id) DO UPDATE SET resolved=excluded.resolved,
        quiescence_unknown=excluded.quiescence_unknown,
	        work_quiescence_unknown=excluded.work_quiescence_unknown,
        pending_json=excluded.pending_json,unrestorable=excluded.unrestorable,
	        residual_status=excluded.residual_status,deadman_fires_at=excluded.deadman_fires_at,
	        deadman_legs_json=excluded.deadman_legs_json`,
		id.String(), boolToInt(r.Resolved), boolToInt(r.QuiescenceUnknown), boolToInt(r.WorkQuiescenceUnknown), pending, boolToInt(r.Unrestorable), string(r.Residual), firesAt, legs)
	if err != nil {
		return fmt.Errorf("store: persist resolution: %w", err)
	}
	return nil
}

// ErrUndecodable marks a stored value that was read but cannot be decoded:
// a permanent fault of the stored row, which reading again does not change,
// unlike a failed read.
var ErrUndecodable = errors.New("the stored value cannot be decoded")

// LoadResolution reads the internal marker. Nil means legacy history.
// A nil Pending on an open prepared row keeps the base crash-replay path.
func (s *SQLite) LoadResolution(ctx context.Context, id uuid.UUID) (*Resolution, error) {
	var r Resolution
	var pending sql.NullString
	var firesAt sql.NullInt64
	var legs, clearance sql.NullString
	err := markScan(s.db.QueryRowContext(ctx, `SELECT resolved,quiescence_unknown,work_quiescence_unknown,pending_json,unrestorable,residual_status,deadman_fires_at,deadman_legs_json,identity_clearance_json
        FROM transaction_resolution WHERE txn_id=?`, id.String()).
		Scan(&r.Resolved, &r.QuiescenceUnknown, &r.WorkQuiescenceUnknown, &pending, &r.Unrestorable, &r.Residual, &firesAt, &legs, &clearance))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if pending.Valid {
		if err := json.Unmarshal([]byte(pending.String), &r.Pending); err != nil {
			return nil, fmt.Errorf("store: invalid pending recovery indices: %w: %w", ErrUndecodable, err)
		}
		if r.Pending == nil {
			r.Pending = []int{}
		}
	}
	if firesAt.Valid {
		r.DeadmanFiresAt = time.Unix(0, firesAt.Int64).UTC()
	}
	r.DeadmanLegs, err = decodeDeadman(legs)
	if err != nil {
		return nil, err
	}
	if r.GateClearance, err = decodeClearance(clearance); err != nil {
		return nil, err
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
	var firesAt any
	if !r.DeadmanFiresAt.IsZero() {
		firesAt = r.DeadmanFiresAt.UnixNano()
	}
	legs, err := deadmanJSON(r.DeadmanLegs)
	if err != nil {
		return err
	}
	// The legacy call shape supplies only Pending. That always means remote
	// work is uncertain. Timer-only uncertainty is the one case with durable
	// leg identities and an explicit false work flag.
	workUnknown := r.WorkQuiescenceUnknown || len(r.DeadmanLegs) == 0
	result, err := s.db.ExecContext(ctx, `UPDATE transaction_resolution
	        SET quiescence_unknown=?,work_quiescence_unknown=?,pending_json=?,unrestorable=?,residual_status=?,deadman_fires_at=?,deadman_legs_json=?
	        WHERE txn_id=? AND resolved=0`, 1, boolToInt(workUnknown), pending, boolToInt(r.Unrestorable), string(r.Residual), firesAt, legs, id.String())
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
	return s.acknowledge(ctx, id, host, nil, "")
}

// AcknowledgeQuiescenceForRestoration is AcknowledgeQuiescence for an
// entry that recovery restores. In the same write it replaces the entry's
// legs, which the caller has confirmed gone, with its restoration gate,
// idle as ParkRestoration leaves it: the host stays gated against new work,
// and the restoration waits its turn. BeginRestoration marks it running
// before the first restoring command.
func (s *SQLite) AcknowledgeQuiescenceForRestoration(ctx context.Context, id uuid.UUID, host string) error {
	gate, err := deadmanJSON([]DeadmanLeg{RestorationGate(id)})
	if err != nil {
		return err
	}
	return s.acknowledge(ctx, id, host, gate, "")
}

// SourceAgentLegsAfterReboot is the rollback_events source of the reason an
// acknowledgment released deadman legs held by the kensa agent process: the
// target's boot id changed since they were armed, so they can no longer
// fire. The stored value names the boot-id rule, not a reboot, which a
// changed boot id does not prove. Its step index is -1, since the legs belong to the transaction, and
// success is 0: it records no restoration, and the legs may have run.
const SourceAgentLegsAfterReboot = "agent_legs_boot_id_changed"

// AcknowledgeQuiescenceNoted is AcknowledgeQuiescence, or with
// forRestoration AcknowledgeQuiescenceForRestoration, that also records
// note under [SourceAgentLegsAfterReboot], in the same SQL transaction:
// neither lands without the other.
func (s *SQLite) AcknowledgeQuiescenceNoted(ctx context.Context, id uuid.UUID, host string, forRestoration bool, note string) error {
	if note == "" {
		return errors.New("store: a noted acknowledgment needs its note")
	}
	var legs any
	if forRestoration {
		gate, err := deadmanJSON([]DeadmanLeg{RestorationGate(id)})
		if err != nil {
			return err
		}
		legs = gate
	}
	return s.acknowledge(ctx, id, host, legs, note)
}

// AcknowledgmentNotes returns the notes recorded for txnID under
// [SourceAgentLegsAfterReboot], oldest first.
func (s *SQLite) AcknowledgmentNotes(ctx context.Context, txnID uuid.UUID) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT detail FROM rollback_events WHERE transaction_id = ? AND source = ? ORDER BY executed_at`, txnID.String(), SourceAgentLegsAfterReboot)
	if err != nil {
		return nil, fmt.Errorf("store: read the acknowledgment notes of %s: %w", txnID, err)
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

func (s *SQLite) acknowledge(ctx context.Context, id uuid.UUID, host string, legs any, note string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return s.busy(err)
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := tx.ExecContext(ctx, `UPDATE transaction_resolution
	        SET quiescence_unknown=0,work_quiescence_unknown=0,clearance_at=?,deadman_fires_at=NULL,deadman_legs_json=?,identity_clearance_json=NULL
		WHERE txn_id=? AND resolved=0 AND (quiescence_unknown=1 OR deadman_legs_json IS NOT NULL)
        AND (EXISTS (SELECT 1 FROM recover_journal WHERE txn_id=?) OR EXISTS (SELECT 1 FROM transactions WHERE id=?))
        AND (?='' OR (NOT EXISTS(SELECT 1 FROM recover_journal WHERE txn_id=? AND host_id!='' AND host_id!=?)
          AND NOT EXISTS(SELECT 1 FROM transactions WHERE id=? AND host_id!='' AND host_id!=?)))`,
		now, legs, id.String(), id.String(), id.String(), host, id.String(), host, id.String(), host)
	if err != nil {
		return fmt.Errorf("store: acknowledge quiescence: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("store: %s has no unknown work or retained deadman for host %q", id, host)
	}
	if note != "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO rollback_events (transaction_id, step_index, source, executed_at, success, detail) VALUES (?, -1, ?, ?, 0, ?)`,
			id.String(), SourceAgentLegsAfterReboot, now, note); err != nil {
			return fmt.Errorf("store: record the acknowledgment's reason: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return s.busy(fmt.Errorf("store: acknowledge quiescence: %w", err))
	}
	return nil
}

// RecordDeadman durably records every scheduled restorer after arm and before
// the first Apply. Fire time is informational only; admission never clears on
// a clock.
func (s *SQLite) RecordDeadman(ctx context.Context, id uuid.UUID, legs []DeadmanLeg, firesAt time.Time) error {
	encoded, err := deadmanJSON(legs)
	if err != nil {
		return err
	}
	if encoded == nil {
		return nil
	}
	var fire any
	if !firesAt.IsZero() {
		fire = firesAt.UnixNano()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE transaction_resolution
	        SET deadman_legs_json=?,deadman_fires_at=? WHERE txn_id=? AND resolved=0`, encoded, fire, id.String())
	if err != nil {
		return fmt.Errorf("store: record retained deadman: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("store: no unresolved marker for retained deadman %s", id)
	}
	return nil
}

// ClearDeadman removes only the admission record after the owning process has
// confirmed cancellation. Admission never clears another process's record;
// operator acknowledgment uses AcknowledgeQuiescence instead.
func (s *SQLite) ClearDeadman(ctx context.Context, id uuid.UUID) error {
	_, err := s.db.ExecContext(ctx, `UPDATE transaction_resolution
	        SET deadman_legs_json=NULL,deadman_fires_at=NULL,
	            quiescence_unknown=work_quiescence_unknown
	        WHERE txn_id=?`, id.String())
	if err != nil {
		return fmt.Errorf("store: clear retained deadman: %w", err)
	}
	return nil
}

// RestorationGateScheduler is the kind of the restoration gate. It is
// Kensa's own record, not a timer on the host, so no arm records it.
const RestorationGateScheduler = "restoration-gate"

// RestorationGate is the leg that keeps a host gated while a recovery's
// restoration of transaction id is pending, keyed by the transaction. Its
// kind is its own, so it is never mistaken for an unconfirmed arm's
// opaque leg, and it is released without asking the host.
func RestorationGate(id uuid.UUID) DeadmanLeg {
	return DeadmanLeg{Scheduler: RestorationGateScheduler, JobID: id.String()}
}

// IsRestorationGate reports whether leg is a restoration gate.
func IsRestorationGate(leg DeadmanLeg) bool { return leg.Scheduler == RestorationGateScheduler }

// AgentArmingScheduler is the kind of the sentinel an agent-mode arm
// records before it asks the kensa agent for a timer. The agent may have
// set the timer when the controller died before the reply was recorded, so
// the sentinel is held like an agent leg, with the target's boot id.
const AgentArmingScheduler = "agent-arming"

// IsAgentHeld reports whether leg may be a timer in the memory of the kensa
// agent process: an agent leg, or the sentinel of an agent arm. No command
// on the host can cancel it.
func IsAgentHeld(leg DeadmanLeg) bool {
	return leg.Scheduler == "agent" || leg.Scheduler == AgentArmingScheduler
}

// BeginRestoration gates the host before a recovery sends its first
// restoring command. In one write it replaces the entry's recorded legs,
// which the caller has confirmed gone, with the restoration gate, and marks
// the restoration's completion unknown. The outcome write replaces both:
// the gate stays until an outcome with nothing pending, and the completion
// stays unknown unless the outcome is known. A recovery that dies while
// restoring leaves the host gated, and only an acknowledgment resumes it.
func (s *SQLite) BeginRestoration(ctx context.Context, id uuid.UUID) error {
	gate, err := deadmanJSON([]DeadmanLeg{RestorationGate(id)})
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO transaction_resolution
	        (txn_id,resolved,quiescence_unknown,work_quiescence_unknown,unrestorable,residual_status,deadman_legs_json)
	        VALUES (?,0,1,1,0,'',?)
	        ON CONFLICT(txn_id) DO UPDATE SET deadman_legs_json=excluded.deadman_legs_json,deadman_fires_at=NULL,
	            quiescence_unknown=1,work_quiescence_unknown=1
	        WHERE transaction_resolution.resolved=0`, id.String(), gate)
	if err != nil {
		return fmt.Errorf("store: gate the restoration: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("store: no unresolved marker to gate the restoration of %s", id)
	}
	return nil
}

// ParkRestoration keeps the host gated by a restoration that did not start:
// the entry's recorded legs, which the caller has confirmed gone, are
// replaced by its restoration gate, as ClearDeadman clears them. No
// restoring command was sent, so the gate is idle: it refuses new work but
// not another entry's recovery, nor a manual rollback of an entry prepared
// after it.
func (s *SQLite) ParkRestoration(ctx context.Context, id uuid.UUID) error {
	gate, err := deadmanJSON([]DeadmanLeg{RestorationGate(id)})
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `UPDATE transaction_resolution
	        SET deadman_legs_json=?,deadman_fires_at=NULL,quiescence_unknown=work_quiescence_unknown
	        WHERE txn_id=? AND resolved=0`, gate, id.String())
	if err != nil {
		return fmt.Errorf("store: keep the restoration gate: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("store: no unresolved marker to keep the restoration gate of %s", id)
	}
	return nil
}

// RetainedDeadmen returns every durable restorer record that matches keys
// (see [HostKeys]) except the caller's own transaction. The record's
// host id is its journal entry's, or none for an entry that recorded none.
// Fire time is never used as an admission decision.
//
// A record is found through its journal row, so a leg, the restoration gate
// included, refuses new work only while that row exists. Every leg therefore
// keeps its journal row: no path deletes the journal of an entry with legs.
// Pending steps keep it only for a rollback_failed or errored outcome:
// prune can delete the journal of another terminal outcome that still lists
// pending steps. Recovery refuses to restore an entry that has no journal
// row, since it has no recorded start order.
//
// The join on recover_journal loses no marker the engine writes: an entry
// whose marker records legs keeps its journal entry until the legs are
// cleared (ClearJournalEntry, clearTerminalJournal, persistRollback and
// prune each keep it), so only an edited store has legs without one.
func (s *SQLite) RetainedDeadmen(ctx context.Context, keys HostKeys, exclude uuid.UUID) ([]RetainedDeadman, error) {
	cond, args := keys.clause("j.host_id", journalUniqueID("j"))
	rows, err := s.db.QueryContext(ctx, `SELECT m.txn_id,j.host_id,`+journalUniqueID("j")+`,m.deadman_fires_at,m.deadman_legs_json,m.quiescence_unknown,j.start_seq
	        FROM transaction_resolution m
	        JOIN recover_journal j ON j.txn_id=m.txn_id
	        WHERE m.resolved=0 AND m.deadman_legs_json IS NOT NULL
	          AND m.deadman_legs_json!='[]' AND `+cond+` AND m.txn_id!=?
	        ORDER BY j.created_at,m.txn_id`, append(args, exclude.String())...)
	if err != nil {
		return nil, fmt.Errorf("store: query retained deadman: %w", err)
	}
	defer rows.Close()
	var out []RetainedDeadman
	for rows.Next() {
		var idText, hostID, hostUUID string
		var firesAt sql.NullInt64
		var raw sql.NullString
		var unknown bool
		var seq sql.NullInt64
		if err := markScan(rows.Scan(&idText, &hostID, &hostUUID, &firesAt, &raw, &unknown, &seq)); err != nil {
			return nil, err
		}
		id, err := uuid.Parse(idText)
		if err != nil {
			return nil, fmt.Errorf("store: invalid retained deadman transaction %q: %w: %w", idText, ErrUndecodable, err)
		}
		legs, err := decodeDeadman(raw)
		if err != nil {
			return nil, err
		}
		r := RetainedDeadman{TransactionID: id, HostID: hostID, UniqueID: hostUUID, ByUniqueID: keys.MatchedByUniqueIDOnly(hostID, hostUUID), Legs: legs,
			RestorationIdle: !unknown && len(legs) == 1 && IsRestorationGate(legs[0]),
			StartSeq:        seq.Int64, StartKnown: seq.Valid}
		if firesAt.Valid {
			r.FiresAt = time.Unix(0, firesAt.Int64).UTC()
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// clearTerminalJournal removes known terminal intent. Unknown terminal data
// remains available for explicit UUID clearance, never automatic restoration.
// An entry with a pending step keeps its journal, which resuming the
// restoration and prune retention both read.
func clearTerminalJournal(ctx context.Context, tx *sql.Tx, id uuid.UUID, r Resolution) error {
	if !r.Resolved && !r.QuiescenceUnknown && len(r.DeadmanLegs) == 0 && len(r.Pending) == 0 {
		_, err := tx.ExecContext(ctx, `DELETE FROM recover_journal WHERE txn_id=?`, id.String())
		return err
	}
	return nil
}

// markScan marks a Scan error that database/sql raised converting a stored
// column into its Go value (a stored value of the wrong type) as
// ErrUndecodable. Any other error, from the query, the connection or the
// context, is returned as it is: reading again may succeed.
func markScan(err error) error {
	if err != nil && strings.HasPrefix(err.Error(), "sql: Scan error on column index ") {
		return fmt.Errorf("%w: %w", ErrUndecodable, err)
	}
	return err
}
