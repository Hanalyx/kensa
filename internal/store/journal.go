package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/prestatecheck"
)

// PrepareTransaction writes the crash-recovery journal entry AND the
// captured pre-states in ONE atomic SQLite commit, synchronously
// (synchronous=FULL). This is the write-ahead barrier: the intent and the
// pre-state are durable on disk BEFORE the engine mutates the host, so a
// crash mid-apply leaves a recoverable record. It replaces the standalone
// PersistPreStates write on the prepared path.
func (s *SQLite) PrepareTransaction(ctx context.Context, entry api.JournalEntry, preStates []api.PreState) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := insertPrepared(ctx, tx, entry, preStates); err != nil {
		return err
	}
	return tx.Commit()
}

// execer is the part of *sql.Tx and *sql.Conn the PREPARE insert uses.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// insertPrepared writes a PREPARE: the journal entry with the next start
// order and the target identity it records, its pre-states and an
// unresolved safety record. A bundle holding text that is not valid UTF-8 is
// refused before anything is written: JSON would store it altered
// (engine-transaction spec C-24).
func insertPrepared(ctx context.Context, tx execer, entry api.JournalEntry, preStates []api.PreState) error {
	if err := prestatecheck.PreStates(preStates); err != nil {
		return fmt.Errorf("store: refuse pre-state: %w", err)
	}
	intentJSON, err := json.Marshal(entry.Intent)
	if err != nil {
		return fmt.Errorf("store: marshal journal intent: %w", err)
	}
	identityJSON, err := marshalTargetIdentity(entry.TargetIdentity)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
        INSERT OR REPLACE INTO recover_journal
            (txn_id, host_id, rule_id, transactional, session_id, phase, cursor, intent_json, created_at, target_identity_json, `+uniqueIDColumn+`, start_seq)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, `+nextStartSeq+`)`,
		entry.TxnID.String(), entry.HostID, entry.RuleID, boolToInt(entry.Transactional),
		nullString(entry.SessionID), entry.Phase, entry.Cursor, string(intentJSON),
		entry.CreatedAt.UTC().Format(time.RFC3339Nano), identityJSON, nullString(entry.HostUUID),
	); err != nil {
		return fmt.Errorf("store: insert journal entry: %w", err)
	}
	for _, p := range preStates {
		dataJSON, err := json.Marshal(p.Data)
		if err != nil {
			return fmt.Errorf("store: marshal pre-state %d: %w", p.StepIndex, err)
		}
		if _, err := tx.ExecContext(ctx, `
            INSERT OR REPLACE INTO pre_states
                (transaction_id, step_index, mechanism, capturable, state_json, captured_at)
            VALUES (?, ?, ?, ?, ?, ?)`,
			entry.TxnID.String(), p.StepIndex, p.Mechanism, boolToInt(p.Capturable),
			string(dataJSON), p.CapturedAt.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return fmt.Errorf("store: insert pre-state %d: %w", p.StepIndex, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO transaction_resolution
        (txn_id, resolved, quiescence_unknown) VALUES (?,0,0)`, entry.TxnID.String()); err != nil {
		return fmt.Errorf("store: prepare resolution marker: %w", err)
	}
	return nil
}

// AdvanceJournalCursor records, WRITE-AHEAD of the step it guards, the highest
// step index whose mutation may have begun (durability follows the store's
// `synchronous` pragma — do not assume an fsync barrier here). The cursor is FORENSIC:
// legacy open-entry recovery compensates every captured pre-state in
// reverse order regardless of the cursor, so a stale or missing cursor cannot
// make recovery skip a step. The write-ahead ordering is maintained for
// forensic fidelity and so a future cursor-bounded recovery could rely on it;
// until then nothing reads the cursor to make a recovery decision.
func (s *SQLite) AdvanceJournalCursor(ctx context.Context, txnID uuid.UUID, cursor int) error {
	if _, err := s.db.ExecContext(ctx,
		`UPDATE recover_journal SET cursor = ?, phase = 'applying' WHERE txn_id = ?`,
		cursor, txnID.String(),
	); err != nil {
		return fmt.Errorf("store: advance journal cursor: %w", err)
	}
	return nil
}

// LoadOpenJournalEntries selects only unfinished entries without a terminal.
// A resolved marker excludes replay despite a failed physical journal deletion.
func (s *SQLite) LoadOpenJournalEntries(ctx context.Context) ([]api.JournalEntry, error) {
	return s.loadJournalEntries(ctx, `SELECT rj.txn_id,rj.host_id,rj.rule_id,rj.transactional,rj.session_id,rj.phase,rj.cursor,rj.intent_json,rj.created_at,rj.target_identity_json,`+journalUniqueID("rj")+`
 FROM recover_journal rj
 LEFT JOIN transactions t ON t.id=rj.txn_id
 LEFT JOIN transaction_resolution m ON m.txn_id=rj.txn_id
 WHERE t.id IS NULL AND COALESCE(m.resolved,0)=0 ORDER BY rj.created_at`)
}

// LoadResumableJournalEntries selects the entries that may be restorations
// that did not finish: a rollback_failed or errored terminal whose safety
// record is unresolved and still names pending steps. Recovery decides from
// the record which of them it wrote and resumes only those.
func (s *SQLite) LoadResumableJournalEntries(ctx context.Context) ([]api.JournalEntry, error) {
	return s.loadJournalEntries(ctx, `SELECT rj.txn_id,rj.host_id,rj.rule_id,rj.transactional,rj.session_id,rj.phase,rj.cursor,rj.intent_json,rj.created_at,rj.target_identity_json,`+journalUniqueID("rj")+`
 FROM recover_journal rj
 JOIN transactions t ON t.id=rj.txn_id
 JOIN transaction_resolution m ON m.txn_id=rj.txn_id
 WHERE t.status IN ('rollback_failed','errored') AND m.resolved=0 AND m.pending_json IS NOT NULL AND m.pending_json<>'[]'
 ORDER BY rj.created_at`)
}

// LoadRecoverableJournalEntries returns the entries LoadOpenJournalEntries
// and LoadResumableJournalEntries select, newest first by the order they
// were prepared, so that entries on one host restore newest first: two
// entries that changed one file then leave it at its bytes from before both.
func (s *SQLite) LoadRecoverableJournalEntries(ctx context.Context) ([]api.JournalEntry, error) {
	return s.loadJournalEntries(ctx, `SELECT txn_id,host_id,rule_id,transactional,session_id,phase,cursor,intent_json,created_at,target_identity_json,`+journalUniqueID("")+` FROM (
 SELECT rj.*
 FROM recover_journal rj
 LEFT JOIN transactions t ON t.id=rj.txn_id
 LEFT JOIN transaction_resolution m ON m.txn_id=rj.txn_id
 WHERE t.id IS NULL AND COALESCE(m.resolved,0)=0
 UNION ALL
 SELECT rj.*
 FROM recover_journal rj
 JOIN transactions t ON t.id=rj.txn_id
 JOIN transaction_resolution m ON m.txn_id=rj.txn_id
 WHERE t.status IN ('rollback_failed','errored') AND m.resolved=0 AND m.pending_json IS NOT NULL AND m.pending_json<>'[]'
 ) ORDER BY start_seq DESC, txn_id`)
}

// NewerJournalEntries returns, newest first, the entries recorded under any
// of hosts.Names, or with hosts.UniqueID when it is set, that were prepared
// after id and that still have steps to
// restore: an entry with no terminal record, or a rollback_failed or errored
// one whose safety record is unresolved with steps pending, whoever wrote
// it. An entry with no recorded order, which only an edited store has, is
// returned too: it may be newer. An id with no journal entry is an error.
func (s *SQLite) NewerJournalEntries(ctx context.Context, id uuid.UUID, hosts HostKeys) ([]uuid.UUID, error) {
	var seq sql.NullInt64
	if err := markScan(s.db.QueryRowContext(ctx, `SELECT start_seq FROM recover_journal WHERE txn_id=?`, id.String()).Scan(&seq)); err != nil {
		return nil, fmt.Errorf("store: read the start order of %s: %w", id, err)
	}
	if !seq.Valid || seq.Int64 <= 0 {
		return nil, fmt.Errorf("store: %s has no recorded start order: %w", id, ErrUndecodable)
	}
	if len(hosts.Names) == 0 {
		return nil, fmt.Errorf("store: no host names to compare the start order of %s with", id)
	}
	// An empty name matches only an entry that recorded no host.
	cond, keyArgs := hosts.exactClause("rj.host_id", journalUniqueID("rj"))
	args := append([]any{seq.Int64, id.String()}, keyArgs...)
	rows, err := s.db.QueryContext(ctx, `SELECT rj.txn_id FROM recover_journal rj
 LEFT JOIN transactions t ON t.id=rj.txn_id
 LEFT JOIN transaction_resolution m ON m.txn_id=rj.txn_id
 WHERE (rj.start_seq IS NULL OR rj.start_seq > ?) AND rj.txn_id<>? AND `+cond+` AND COALESCE(m.resolved,0)=0
   AND (t.id IS NULL OR (t.status IN ('rollback_failed','errored') AND m.pending_json IS NOT NULL AND m.pending_json<>'[]'))
 ORDER BY rj.start_seq IS NULL DESC, rj.start_seq DESC`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: read newer entries than %s: %w", id, err)
	}
	defer func() { _ = rows.Close() }()
	var out []uuid.UUID
	for rows.Next() {
		var raw string
		if err := markScan(rows.Scan(&raw)); err != nil {
			return nil, err
		}
		newer, err := uuid.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("store: parse journal txn_id %q: %w: %w", raw, ErrUndecodable, err)
		}
		out = append(out, newer)
	}
	return out, rows.Err()
}

// nextStartSeq is the next start order. One counter serves the journal and
// the transactions rows, which keep a journal entry's order after the entry
// is deleted, so the new order is above every order a row now holds, and
// above the migration's mark. An order whose rows were all deleted (the
// largest, pruned) can be given again; no remaining row is compared with
// the deleted one.
const nextStartSeq = `(SELECT MAX(COALESCE((SELECT MAX(start_seq) FROM recover_journal), 0),
        COALESCE((SELECT MAX(start_seq) FROM transactions), 0),
        COALESCE((SELECT MAX(legacy_max) FROM start_order_mark), 0)) + 1)`

// StartOrder returns the order id was prepared in, from its journal entry
// or, once that is deleted, from its transactions row. A transaction
// recorded before this order existed has order 0. known is
// false, with no error, when neither row records one: a transaction that
// never prepared, or an edited store.
func (s *SQLite) StartOrder(ctx context.Context, id uuid.UUID) (seq int64, known bool, err error) {
	var v sql.NullInt64
	if err := markScan(s.db.QueryRowContext(ctx, `SELECT COALESCE(
	        (SELECT start_seq FROM recover_journal WHERE txn_id=?),
	        (SELECT start_seq FROM transactions WHERE id=?))`, id.String(), id.String()).Scan(&v)); err != nil {
		return 0, false, fmt.Errorf("store: read the start order of %s: %w", id, err)
	}
	return v.Int64, v.Valid, nil
}

// LoadJournalEntry resolves an explicit UUID independently of host wiring.
// It does not make a terminal entry eligible for restoration.
func (s *SQLite) LoadJournalEntry(ctx context.Context, id uuid.UUID) (api.JournalEntry, error) {
	entries, err := s.loadJournalEntries(ctx, `SELECT txn_id,host_id,rule_id,transactional,session_id,phase,cursor,intent_json,created_at,target_identity_json,`+journalUniqueID("")+` FROM recover_journal WHERE txn_id=?`, id.String())
	if err != nil {
		return api.JournalEntry{}, err
	}
	if len(entries) != 1 {
		record, err := s.Get(ctx, id)
		if err != nil {
			return api.JournalEntry{}, err
		}
		entry := api.JournalEntry{TxnID: id, HostID: record.HostID, RuleID: record.RuleID, Transactional: record.Transactional, CreatedAt: record.StartedAt, TargetIdentity: record.TargetIdentity, HostUUID: record.HostUUID}
		for _, step := range record.Steps {
			entry.Intent = append(entry.Intent, api.Step{Index: step.StepIndex, Mechanism: step.Mechanism})
		}
		return entry, nil
	}
	return entries[0], nil
}

// journalUniqueID is the SQL expression for the host id of the journal entry
// whose recover_journal columns are qualified by alias ("" for none). It is
// the empty string for an entry that recorded none, including every entry
// written before entries recorded one.
func journalUniqueID(alias string) string {
	q := ""
	if alias != "" {
		q = alias + "."
	}
	return `COALESCE(` + q + uniqueIDColumn + `, '')`
}

func (s *SQLite) loadJournalEntries(ctx context.Context, query string, args ...any) ([]api.JournalEntry, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: query open journal entries: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []api.JournalEntry
	for rows.Next() {
		var (
			idStr, hostID, ruleID, phase, intentJSON, createdAt string
			sessionID, identityJSON                             sql.NullString
			hostUUID                                            string
			transactional, cursor                               int
		)
		if err := markScan(rows.Scan(&idStr, &hostID, &ruleID, &transactional,
			&sessionID, &phase, &cursor, &intentJSON, &createdAt, &identityJSON, &hostUUID)); err != nil {
			return nil, fmt.Errorf("store: scan journal entry: %w", err)
		}
		id, err := uuid.Parse(idStr)
		if err != nil {
			return nil, fmt.Errorf("store: parse journal txn_id %q: %w: %w", idStr, ErrUndecodable, err)
		}
		var intent []api.Step
		if err := json.Unmarshal([]byte(intentJSON), &intent); err != nil {
			return nil, fmt.Errorf("store: unmarshal journal intent for %s: %w: %w", idStr, ErrUndecodable, err)
		}
		identity, err := unmarshalTargetIdentity(identityJSON)
		if err != nil {
			return nil, fmt.Errorf("store: journal target identity for %s: %w", idStr, err)
		}
		created, _ := time.Parse(time.RFC3339Nano, createdAt)
		out = append(out, api.JournalEntry{
			TxnID:          id,
			HostID:         hostID,
			RuleID:         ruleID,
			Transactional:  transactional != 0,
			SessionID:      sessionID.String,
			Phase:          phase,
			Cursor:         cursor,
			Intent:         intent,
			CreatedAt:      created,
			TargetIdentity: identity,
			HostUUID:       hostUUID,
		})
	}
	return out, rows.Err()
}

// ClearJournalEntry deletes completed intent and rejects an unresolved marker.
// Legacy entries without a marker keep their existing deletion convention.
// Deleting a non-existent entry is not an error.
func (s *SQLite) ClearJournalEntry(ctx context.Context, txnID uuid.UUID) error {
	var actionable bool
	err := markScan(s.db.QueryRowContext(ctx, `SELECT (m.quiescence_unknown=1 OR m.deadman_legs_json IS NOT NULL OR (m.resolved=0 AND NOT EXISTS(SELECT 1 FROM transactions t WHERE t.id=m.txn_id))) FROM transaction_resolution m WHERE txn_id=?`, txnID.String()).Scan(&actionable))
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if err == nil && actionable {
		return fmt.Errorf("store: cannot delete actionable unresolved intent %s", txnID)
	}
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM recover_journal WHERE txn_id = ?`, txnID.String(),
	); err != nil {
		return fmt.Errorf("store: clear journal entry: %w", err)
	}
	return nil
}

// nullString maps "" to a SQL NULL so session_id stays NULL for sessionless
// invocations rather than the empty string.
func nullString(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

// marshalTargetIdentity encodes a recorded identity, or SQL NULL when none
// was recorded.
func marshalTargetIdentity(id *api.TargetIdentity) (sql.NullString, error) {
	if id == nil {
		return sql.NullString{}, nil
	}
	b, err := json.Marshal(id)
	if err != nil {
		return sql.NullString{}, fmt.Errorf("store: marshal target identity: %w", err)
	}
	return sql.NullString{String: string(b), Valid: true}, nil
}

// unmarshalTargetIdentity decodes a stored identity. NULL is no identity. A
// stored value that does not decode, or decodes without an instance_id, is
// ErrUndecodable rather than "no identity": a damaged record must not read
// as one that predates identity.
func unmarshalTargetIdentity(v sql.NullString) (*api.TargetIdentity, error) {
	if !v.Valid {
		return nil, nil
	}
	var id api.TargetIdentity
	if err := json.Unmarshal([]byte(v.String), &id); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUndecodable, err)
	}
	if id.InstanceID == "" {
		return nil, fmt.Errorf("%w: the stored target identity has no instance_id", ErrUndecodable)
	}
	return &id, nil
}
