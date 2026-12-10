package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite" // pure-Go SQLite driver

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/prestatecheck"
	"github.com/Hanalyx/kensa/internal/redact"
	"github.com/Hanalyx/kensa/internal/shellword"
)

// SQLite is the durable [Store] implementation backed by a SQLite
// database. Per transaction-log spec C-02, all writes use synchronous
// FULL so pre-state persistence completes before the engine proceeds.
type SQLite struct {
	db *sql.DB
	// path is the database location as the operator gave it, kept so a
	// contention error can name the file it is contending for.
	path string
}

// Path is the store's location as it was opened.
func (s *SQLite) Path() string { return s.path }

// storePragmas are carried in the DSN rather than issued after opening.
//
// PRAGMAs are per-connection state. Issued through database/sql they bind only
// to whichever pooled connection happened to run them, so a replacement
// connection comes up with SQLite's defaults: foreign_keys OFF, so referential
// integrity stops being enforced, and busy_timeout 0, so a contended write
// fails instead of waiting. In the DSN the driver applies them in its own
// connection constructor, which every connection goes through. It also sorts
// busy_timeout first, so the remaining pragmas inherit the wait.
//
// journal_mode is here for completeness; WAL is recorded in the database file
// and would survive reconnection on its own.
var storePragmas = []string{
	"busy_timeout(5000)",
	"journal_mode(WAL)",
	"synchronous(FULL)",
	"foreign_keys(1)",
}

// dsn appends the store's pragmas to a database path.
//
// The driver accepts query parameters on a plain filename as well as on a
// file: URI, and strips them from the path itself when there is no file:
// prefix, so this is safe for `/var/lib/kensa/results.db` and `:memory:` alike.
// A path that already carries parameters keeps them.
func dsn(path string) string {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	parts := make([]string, 0, len(storePragmas))
	for _, p := range storePragmas {
		parts = append(parts, "_pragma="+url.QueryEscape(p))
	}
	return path + sep + strings.Join(parts, "&")
}

// DefaultPath is the transaction log's path when none is given: relative to
// the working directory.
const DefaultPath = ".kensa/results.db"

// KensaCommand is the kensa command line for verb against the store at
// path, as a refusal prints it: "kensa --db PATH verb". A relative path is
// made absolute against the working directory, since the operator who runs
// the printed command may be in another one. An empty path prints
// "kensa verb", for a caller whose operator runs kensa where the store is
// the default.
func KensaCommand(path, verb string) string {
	if path == "" {
		return "kensa " + verb
	}
	if !filepath.IsAbs(path) {
		if abs, err := filepath.Abs(path); err == nil {
			path = abs
		}
	}
	return "kensa --db " + shellword.Quote(path) + " " + verb
}

// OpenSQLite opens or creates a SQLite database at path and runs any
// pending schema migrations. The connection is configured with
// PRAGMA synchronous=FULL and PRAGMA journal_mode=WAL.
//
// The parent directory is auto-created (B4 fix, 2026-05-13). Pre-fix,
// the default path `.kensa/results.db` failed to open on first run
// because the `.kensa/` directory didn't exist; operators had to
// mkdir manually before kensa would work. The mkdir uses mode 0755
// so the dir is operator-readable; the DB file itself gets the
// default umask from sql.Open. Skipped for in-memory paths (`:memory:`,
// `file::memory:?...`) which SQLite handles internally.
func OpenSQLite(ctx context.Context, path string) (*SQLite, error) {
	if path != "" && !strings.HasPrefix(path, ":memory:") && !strings.Contains(path, "mode=memory") {
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("store: ensure parent dir %s: %w", dir, err)
			}
		}
	}
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	// modernc/sqlite handles concurrency at the connection level;
	// limit to 1 to avoid SQLITE_BUSY on the embedded WAL.
	db.SetMaxOpenConns(1)

	s := &SQLite{db: db, path: path}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the underlying database handle.
func (s *SQLite) Close() error { return s.db.Close() }

// ErrLedgerBusy means the ledger was locked by another client for longer than
// the busy timeout. It is a contention condition, not corruption: the write did
// not happen, and retrying against an uncontended ledger will succeed.
var ErrLedgerBusy = errors.New("store: ledger is busy")

// busy annotates a lock-contention failure with the database it is contending
// for and the flag that separates clients.
//
// Without this the caller reports whichever rule it happened to be working on,
// so several clients sharing one ledger look like several broken rules. That
// misdirection was the whole of the reported harm in KN-KN-022: seventeen rules
// appeared to fail at once and the investigation went to the rule corpus.
func (s *SQLite) busy(err error) error {
	if err == nil {
		return nil
	}
	// modernc/sqlite reports the condition in the message rather than as a
	// typed error, so matching the text is the portable check.
	if !isSQLiteBusy(err) {
		return err
	}
	return fmt.Errorf(
		"%w: %s is locked by another kensa client. Give each concurrent client its "+
			"own ledger with the top-level --db flag, for example "+
			"`kensa --db /tmp/run-1.db remediate ...`: %w",
		ErrLedgerBusy, s.path, err)
}

func isSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "database is locked") || strings.Contains(msg, "sqlite_busy")
}

// migrate applies pending migrations in order. Idempotent
// (transaction-log spec AC-08).
func (s *SQLite) migrate(ctx context.Context) error {
	// A current-schema open is read-only. Do not take BEGIN IMMEDIATE merely
	// to discover that no migration is due: concurrent embedders may hold an
	// ordinary writer and must not pay the five-second migration lock timeout.
	started := time.Now()
	var current int
	var err error
	for {
		current, err = readSchemaVersionSnapshot(ctx, s.db)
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
	if current == schemaVersion {
		return nil
	}

	// Concurrent creation can contend while the driver initializes WAL, before
	// BEGIN IMMEDIATE is reachable. Retry only that lock condition within the
	// same five-second busy window used by the connection pragmas.
	var conn *sql.Conn
	started = time.Now()
	for {
		conn, err = s.db.Conn(ctx)
		if err == nil {
			break
		}
		if !errors.Is(s.busy(err), ErrLedgerBusy) || time.Since(started) >= 5*time.Second {
			return s.busy(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	defer func() { _ = conn.Close() }()
	started = time.Now()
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
	defer func() { _, _ = conn.ExecContext(context.Background(), "ROLLBACK") }()
	// Another opener may have completed the migration while this connection
	// waited for BEGIN IMMEDIATE. Re-read under the write lock.
	current, err = readSchemaVersion(ctx, conn)
	if err != nil {
		return err
	}
	for v := current; v < schemaVersion; v++ {
		if v == 3 {
			if err := refuseInterruptedLegacy(ctx, conn, s.path); err != nil {
				return err
			}
		}
		if _, err := conn.ExecContext(ctx, migrations[v]); err != nil {
			return fmt.Errorf("store: migration %d failed: %w", v+1, err)
		}
		history := "schema_version"
		if v+1 >= 4 {
			history = "schema_migration_history"
		}
		if _, err := conn.ExecContext(ctx, "INSERT OR REPLACE INTO "+history+"(version) VALUES (?)", v+1); err != nil {
			return fmt.Errorf("store: recording migration %d failed: %w", v+1, err)
		}
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return fmt.Errorf("store: commit migration: %w", err)
	}
	return nil
}

// ErrInterruptedLegacy refuses migration 4 of a store that holds a
// transaction an earlier release left interrupted.
var ErrInterruptedLegacy = errors.New("store: holds interrupted transactions recorded by an earlier release")

// refuseInterruptedLegacy refuses migration 4 while the store holds a
// journal entry with no recorded outcome: a transaction an earlier release
// left interrupted. Such an entry records no timers and no safety record,
// so this release could neither keep new work off its host nor know what
// it left running. The earlier release's kensa recover finishes it; the
// store is left unchanged (the caller rolls back) so that release can still
// open it. A failed run's terminal outcome is not refused: earlier releases
// record no pending steps for it, so nothing shows it unfinished.
func refuseInterruptedLegacy(ctx context.Context, conn *sql.Conn, path string) error {
	found, err := interruptedLegacy(ctx, conn)
	if err != nil {
		return fmt.Errorf("store: check for interrupted transactions before migration 4: %w", err)
	}
	if len(found) == 0 {
		return nil
	}
	named := make([]string, 0, 5)
	for _, entry := range found {
		if len(named) == 5 {
			break
		}
		named = append(named, fmt.Sprintf("%s on host %q", entry.TransactionID, entry.Host))
	}
	more := ""
	if len(found) > len(named) {
		more = fmt.Sprintf(" and %d more", len(found)-len(named))
	}
	return fmt.Errorf("%w: %s holds %d interrupted transaction(s) (%s%s); run the earlier release's kensa recover against each host first, then open the store with this release; nothing was changed",
		ErrInterruptedLegacy, path, len(found), strings.Join(named, ", "), more)
}

// LegacyEntry is a transaction an earlier release left interrupted: a
// journal entry with no recorded outcome.
type LegacyEntry struct {
	// TransactionID is the entry's transaction id, as the journal holds it.
	TransactionID string
	// Host is the host the entry recorded.
	Host string
}

// interruptedLegacy returns, in the order they were journaled, the entries
// that make migration 4 refuse the store (see [refuseInterruptedLegacy]).
// Migration 4 and [CheckReadOnly] both read them here, so the check cannot
// disagree with the migration.
func interruptedLegacy(ctx context.Context, q querier) ([]LegacyEntry, error) {
	rows, err := q.QueryContext(ctx, `SELECT j.txn_id, j.host_id FROM recover_journal j
	    WHERE NOT EXISTS (SELECT 1 FROM transactions t WHERE t.id = j.txn_id) ORDER BY j.rowid`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var found []LegacyEntry
	for rows.Next() {
		var entry LegacyEntry
		if err := markScan(rows.Scan(&entry.TransactionID, &entry.Host)); err != nil {
			return nil, err
		}
		found = append(found, entry)
	}
	return found, rows.Err()
}

// currentSchemaVersion returns the highest migration applied, or 0
// if the database has no schema_version table yet.
func (s *SQLite) currentSchemaVersion(ctx context.Context) (int, error) {
	return readSchemaVersion(ctx, s.db)
}

type schemaQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// readSchemaVersionSnapshot keeps the history-table probe and its legacy
// fallback in one SQLite snapshot. Without that boundary, a concurrent first
// opener can create/rename the two schema objects between SELECTs and make a
// fresh database appear malformed.
//
// A read transaction takes its snapshot at its first successful read, and a
// probe of a missing table is not one, so the snapshot is pinned first with
// a read of sqlite_master.
func readSchemaVersionSnapshot(ctx context.Context, db *sql.DB) (int, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var objects int
	if err := markScan(tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master").Scan(&objects)); err != nil {
		return 0, err
	}
	return readSchemaVersion(ctx, tx)
}

// betweenSchemaProbes, when set by a test, runs between the history-table
// probe and the legacy fallback.
var betweenSchemaProbes func()

func readSchemaVersion(ctx context.Context, q schemaQuerier) (int, error) {
	var v int
	err := markScan(q.QueryRowContext(ctx,
		"SELECT COALESCE(MAX(version), 0) FROM schema_migration_history").Scan(&v))
	if err == nil {
		if v > schemaVersion {
			return 0, fmt.Errorf("store: schema %d requires a newer Kensa (this build supports %d); use a compatible binary or restore the pre-upgrade backup", v, schemaVersion)
		}
		return v, nil
	}
	if !strings.Contains(err.Error(), "no such table") {
		return 0, err
	}
	if betweenSchemaProbes != nil {
		betweenSchemaProbes()
	}
	err = markScan(q.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&v))
	if err != nil {
		// modernc/sqlite returns the missing-table condition as a
		// string error; pattern-match is the portable check.
		if strings.Contains(err.Error(), "no such table") {
			return 0, nil
		}
		return 0, err
	}
	return v, nil
}

// PersistPreStates writes the pre-state bundle for txnID. Synchronous
// (transaction-log spec AC-01). A bundle holding text that is not valid
// UTF-8 is refused whole, writing nothing: JSON would store it altered
// (engine-transaction spec C-24).
func (s *SQLite) PersistPreStates(ctx context.Context, txnID uuid.UUID, preStates []api.PreState) error {
	if err := prestatecheck.PreStates(preStates); err != nil {
		return fmt.Errorf("store: refuse pre-state: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return s.busy(err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, p := range preStates {
		dataJSON, err := json.Marshal(p.Data)
		if err != nil {
			return fmt.Errorf("store: marshal pre-state %d: %w", p.StepIndex, err)
		}
		if _, err := tx.ExecContext(ctx, `
            INSERT OR REPLACE INTO pre_states
                (transaction_id, step_index, mechanism, capturable, state_json, captured_at)
            VALUES (?, ?, ?, ?, ?, ?)`,
			txnID.String(), p.StepIndex, p.Mechanism, boolToInt(p.Capturable),
			string(dataJSON), p.CapturedAt.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return s.busy(fmt.Errorf("store: insert pre-state %d: %w", p.StepIndex, err))
		}
	}
	return s.busy(tx.Commit())
}

// PersistResult writes the terminal transaction record plus its
// per-step results, framework refs, and rollback events. The record's start
// order and target identity are copied from the transaction's journal entry
// or, once that entry is deleted, kept from the record it replaces.
func (s *SQLite) PersistResult(ctx context.Context, result *api.TransactionResult) error {
	return s.persistResult(ctx, result, nil)
}

// PersistOutcome commits the terminal result and internal resolution together.
func (s *SQLite) PersistOutcome(ctx context.Context, result *api.TransactionResult, resolution Resolution) error {
	return s.persistResult(ctx, result, &resolution)
}

func (s *SQLite) persistResult(ctx context.Context, result *api.TransactionResult, resolution *Resolution) error {
	if result == nil || result.Envelope == nil {
		return errors.New("store: PersistResult requires non-nil result and envelope")
	}
	// Scrub credential values from the envelope's captured-state bundles
	// before it hits the log. Signed envelopes were already redacted (and
	// signed) over the same content by evidence.Sign, so re-redaction is
	// idempotent and leaves the signature valid; this call additionally
	// covers the unsigned errored path, which persists an envelope without
	// going through Sign. The separate pre_states table is left verbatim —
	// it is the rollback restoration source, not an audit surface.
	for i := range result.Envelope.PreStateBundle {
		redact.Tree(result.Envelope.PreStateBundle[i].Data)
	}
	for i := range result.Envelope.PostStateBundle {
		redact.Tree(result.Envelope.PostStateBundle[i].Data)
	}
	envJSON, err := json.Marshal(result.Envelope)
	if err != nil {
		return fmt.Errorf("store: marshal envelope: %w", err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return s.busy(err)
	}
	defer func() { _ = tx.Rollback() }()

	var committedAt, rolledBackAt sql.NullString
	if result.CommittedAt != nil {
		committedAt = sql.NullString{String: result.CommittedAt.UTC().Format(time.RFC3339Nano), Valid: true}
	}
	if result.RolledBackAt != nil {
		rolledBackAt = sql.NullString{String: result.RolledBackAt.UTC().Format(time.RFC3339Nano), Valid: true}
	}
	var errText sql.NullString
	if result.Error != nil {
		errText = sql.NullString{String: result.Error.Error(), Valid: true}
	}

	// envelope_sig is NOT NULL. An unsigned errored/demoted transaction carries
	// an empty signature; a nil []byte would bind as SQL NULL and violate the
	// constraint, dropping the errored row from the audit log. Coerce nil to an
	// empty (non-null) BLOB so every terminal outcome is durably recorded — the
	// "evidence written to the transaction log" guarantee must hold for errored
	// transactions too, not just committed ones.
	envSig := result.Envelope.Signature
	if envSig == nil {
		envSig = []byte{}
	}

	if _, err := tx.ExecContext(ctx, `
        INSERT OR REPLACE INTO transactions (
            id, rule_id, host_id, fleet_id, status, transactional, severity,
            started_at, finished_at, committed_at, rolled_back_at,
            envelope_json, envelope_sig, error_text, start_seq, target_identity_json, `+uniqueIDColumn+`)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
            COALESCE((SELECT start_seq FROM recover_journal WHERE txn_id=?1),
                     (SELECT start_seq FROM transactions WHERE id=?1)),
            COALESCE((SELECT target_identity_json FROM recover_journal WHERE txn_id=?1),
                     (SELECT target_identity_json FROM transactions WHERE id=?1)),
            COALESCE((SELECT `+uniqueIDColumn+` FROM recover_journal WHERE txn_id=?1),
                     (SELECT `+uniqueIDColumn+` FROM transactions WHERE id=?1)))`,
		result.TransactionID.String(),
		result.Envelope.RuleID,
		result.Envelope.HostID,
		result.Envelope.FleetID,
		string(result.Status),
		boolToInt(true), // engine populates result.Envelope; transactional comes from the transaction itself, recorded later
		result.Envelope.Severity,
		result.StartedAt.UTC().Format(time.RFC3339Nano),
		result.FinishedAt.UTC().Format(time.RFC3339Nano),
		committedAt, rolledBackAt,
		string(envJSON),
		envSig,
		errText,
	); err != nil {
		return s.busy(fmt.Errorf("store: insert transaction: %w", err))
	}

	for _, step := range result.Steps {
		if _, err := tx.ExecContext(ctx, `
            INSERT OR REPLACE INTO steps
                (transaction_id, step_index, mechanism, capturable, success, stranded, detail)
            VALUES (?, ?, ?, ?, ?, ?, ?)`,
			result.TransactionID.String(),
			step.StepIndex, step.Mechanism,
			boolToInt(step.Capturable), boolToInt(step.Success), boolToInt(step.Stranded),
			step.Detail,
		); err != nil {
			return fmt.Errorf("store: insert step %d: %w", step.StepIndex, err)
		}
	}

	for _, ref := range result.Envelope.FrameworkRefs {
		if _, err := tx.ExecContext(ctx, `
            INSERT OR REPLACE INTO framework_refs (transaction_id, framework_id, control_id)
            VALUES (?, ?, ?)`,
			result.TransactionID.String(), ref.FrameworkID, ref.ControlID,
		); err != nil {
			return fmt.Errorf("store: insert framework_ref %s/%s: %w", ref.FrameworkID, ref.ControlID, err)
		}
	}

	if resolution != nil {
		if err := writeResolution(ctx, tx, result.TransactionID, *resolution); err != nil {
			return err
		}
		if err := clearTerminalJournal(ctx, tx, result.TransactionID, *resolution); err != nil {
			return err
		}
	} else {
		// Preserve the old terminal convention only for a fresh PREPARE.
		// A plain writer cannot clear detected uncertainty or an explicitly
		// unresolved terminal outcome. Do not backfill historical markers.
		// This branch does not check recorded deadman legs. The engine never
		// reaches it for a transaction that can hold legs: SQLite is a
		// resolution store, so every such outcome is written through
		// PersistOutcome or MarkQuiescenceUnknown instead.
		if _, err := tx.ExecContext(ctx, `UPDATE transaction_resolution
		    SET resolved=1, quiescence_unknown=0, work_quiescence_unknown=0,
		        pending_json='[]', unrestorable=0, residual_status=''
            WHERE txn_id=? AND quiescence_unknown=0 AND pending_json IS NULL`, result.TransactionID.String()); err != nil {
			return err
		}
	}
	return s.busy(tx.Commit())
}

// PersistRollback records a deliberate rollback attempt at rolledBackAt. It
// flips the transaction's status to rolled_back only when no resolution marker
// work remains, writes one rollback_events row per completed step result, and
// refreshes the owning session's committed/rolled counters so the session
// stops appearing in `rollback --list`. All in one transaction. It is the
// write path that closes the gap where a rollback reverted the host but the
// transaction log kept reporting the transaction committed.
func (s *SQLite) PersistRollback(ctx context.Context, txnID uuid.UUID, results []api.RollbackResult, rolledBackAt time.Time) error {
	return s.persistRollback(ctx, txnID, results, rolledBackAt, false, false)
}

// PersistWholeRollback is PersistRollback for a manual rollback that
// restored every step its transaction recorded, from the captured
// pre-states: no effect of the run is left on the host, so the record's
// unrestorable residual is cleared with its pending steps, and the record
// resolves when no leg remains.
func (s *SQLite) PersistWholeRollback(ctx context.Context, txnID uuid.UUID, results []api.RollbackResult, rolledBackAt time.Time) error {
	return s.persistRollback(ctx, txnID, results, rolledBackAt, false, true)
}

// PersistResumedRestoration is PersistRollback for a recovery that resumed
// its own restoration and knows its outcome: every result is definite. The
// write clears the completion-unknown mark the recovery set before
// restoring. When nothing is left pending it also removes the restoration
// gate; while a step is pending, the gate stays. Any other leg stays either
// way. Results may be empty: a resume that restored nothing still records
// that its outcome is known.
func (s *SQLite) PersistResumedRestoration(ctx context.Context, txnID uuid.UUID, results []api.RollbackResult, rolledBackAt time.Time) error {
	return s.persistRollback(ctx, txnID, results, rolledBackAt, true, false)
}

func (s *SQLite) persistRollback(ctx context.Context, txnID uuid.UUID, results []api.RollbackResult, rolledBackAt time.Time, resumed, whole bool) error {
	if txnID == uuid.Nil {
		return errors.New("store: PersistRollback requires a non-nil transaction id")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return s.busy(err)
	}
	defer func() { _ = tx.Rollback() }()

	var marker Resolution
	var pending sql.NullString
	var deadman sql.NullString
	markerErr := markScan(tx.QueryRowContext(ctx, `SELECT resolved,quiescence_unknown,work_quiescence_unknown,pending_json,unrestorable,residual_status,deadman_legs_json FROM transaction_resolution WHERE txn_id=?`, txnID.String()).Scan(&marker.Resolved, &marker.QuiescenceUnknown, &marker.WorkQuiescenceUnknown, &pending, &marker.Unrestorable, &marker.Residual, &deadman))
	if markerErr != nil && markerErr != sql.ErrNoRows {
		return markerErr
	}
	if resumed {
		marker.QuiescenceUnknown, marker.WorkQuiescenceUnknown = false, false
	}
	if marker.QuiescenceUnknown {
		return s.quiescenceUnknown(ctx, tx, txnID)
	}
	if pending.Valid {
		if err := json.Unmarshal([]byte(pending.String), &marker.Pending); err != nil {
			return fmt.Errorf("store: invalid pending recovery indices: %w: %w", ErrUndecodable, err)
		}
	}
	if markerErr == nil {
		marker.DeadmanLegs, err = decodeDeadman(deadman)
		if err != nil {
			return err
		}
	}
	if markerErr == nil {
		for _, r := range results {
			if !r.Success || r.PartialRestore {
				return fmt.Errorf("store: incomplete manual rollback at step %d", r.StepIndex)
			}
		}
		remaining := make([]int, 0, len(marker.Pending))
		for _, index := range marker.Pending {
			restored := false
			for _, r := range results {
				restored = restored || r.StepIndex == index
			}
			if !restored {
				remaining = append(remaining, index)
			}
		}
		marker.Pending = remaining
		if whole && len(remaining) == 0 {
			marker.Unrestorable, marker.Residual = false, ""
		}
		if resumed && len(remaining) == 0 {
			kept := marker.DeadmanLegs[:0:0]
			for _, leg := range marker.DeadmanLegs {
				if !IsRestorationGate(leg) {
					kept = append(kept, leg)
				}
			}
			marker.DeadmanLegs = kept
		}
		// Recorded deadman legs keep the row and its journal entry: only a
		// confirmed cancel or an acknowledgment removes them, and the host
		// stays gated until then.
		legs := len(marker.DeadmanLegs) > 0
		marker.Resolved = len(remaining) == 0 && !marker.Unrestorable && !legs
		if err := writeResolution(ctx, tx, txnID, marker); err != nil {
			return err
		}
		if !legs && (marker.Resolved || (len(remaining) == 0 && !marker.QuiescenceUnknown)) {
			if _, err := tx.ExecContext(ctx, `DELETE FROM recover_journal WHERE txn_id=?`, txnID.String()); err != nil {
				return err
			}
		}
	}

	ts := rolledBackAt.UTC().Format(time.RFC3339Nano)

	incomplete := markerErr == nil && (marker.Unrestorable || len(marker.Pending) > 0 || len(marker.DeadmanLegs) > 0)
	res, err := tx.ExecContext(ctx, `
	        UPDATE transactions SET status = CASE WHEN ? THEN status ELSE 'rolled_back' END,
	        rolled_back_at = CASE WHEN ? THEN rolled_back_at ELSE ? END
	        WHERE id = ?`, incomplete, incomplete, ts, txnID.String())
	if err != nil {
		return s.busy(fmt.Errorf("store: mark transaction rolled back: %w", err))
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("store: PersistRollback: no transaction with id %s", txnID)
	}

	for _, r := range results {
		if _, err := tx.ExecContext(ctx, `
            INSERT INTO rollback_events
                (transaction_id, step_index, source, executed_at, success, detail, outcome)
            VALUES (?, ?, ?, ?, ?, ?, ?)`,
			txnID.String(), r.StepIndex, r.Source,
			r.ExecutedAt.UTC().Format(time.RFC3339Nano),
			boolToInt(r.Success), r.Detail, recordedOutcome(r, false),
		); err != nil {
			return fmt.Errorf("store: insert rollback event (step %d): %w", r.StepIndex, err)
		}
	}

	// Refresh the owning session's denormalized counters from the live
	// transaction statuses. This MUST recompute ALL FOUR counters with the
	// exact formula FinishSession uses (internal/store/sessions.go) — not just
	// committed/rolled. The legacy `kensa rollback --txn` path applies no
	// status filter (unlike --start, which is gated to committed txns), so it
	// can roll back a `partially_applied`/`errored` transaction; that row was
	// counted in txn_failed and must leave it. Recomputing only committed/
	// rolled would strand txn_failed and make the session's denormalized
	// counters internally inconsistent. No-op when the transaction has no
	// session (legacy / --txn without a session).
	var sessID sql.NullString
	if err := markScan(tx.QueryRowContext(ctx,
		`SELECT session_id FROM transactions WHERE id = ?`, txnID.String(),
	).Scan(&sessID)); err != nil {
		return fmt.Errorf("store: read session for rolled-back txn: %w", err)
	}
	if sessID.Valid && sessID.String != "" {
		if _, err := tx.ExecContext(ctx, `
            UPDATE sessions SET
                txn_total     = (SELECT COUNT(*) FROM transactions WHERE session_id = ?),
                txn_committed = (SELECT COALESCE(SUM(CASE WHEN status = 'committed'   THEN 1 ELSE 0 END), 0) FROM transactions WHERE session_id = ?),
                txn_rolled    = (SELECT COALESCE(SUM(CASE WHEN status = 'rolled_back' THEN 1 ELSE 0 END), 0) FROM transactions WHERE session_id = ?),
                txn_failed    = (SELECT COALESCE(SUM(CASE WHEN status NOT IN ('committed','rolled_back','staged') THEN 1 ELSE 0 END), 0) FROM transactions WHERE session_id = ?)
            WHERE id = ?`,
			sessID.String, sessID.String, sessID.String, sessID.String, sessID.String,
		); err != nil {
			return fmt.Errorf("store: refresh session counters after rollback: %w", err)
		}
	}

	if !resumed {
		if err := insertAcceptedNote(ctx, tx, txnID, rolledBackAt); err != nil {
			return s.busy(err)
		}
	}
	return s.busy(tx.Commit())
}

// LoadPreStates returns the pre-state bundle for txnID, ordered by
// step_index ascending.
func (s *SQLite) LoadPreStates(ctx context.Context, txnID uuid.UUID) ([]api.PreState, error) {
	rows, err := s.db.QueryContext(ctx, `
        SELECT step_index, mechanism, capturable, state_json, captured_at
        FROM pre_states
        WHERE transaction_id = ?
        ORDER BY step_index`, txnID.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []api.PreState
	for rows.Next() {
		var (
			idx        int
			mech       string
			capturable int
			stateJSON  string
			capturedAt string
		)
		if err := markScan(rows.Scan(&idx, &mech, &capturable, &stateJSON, &capturedAt)); err != nil {
			return nil, err
		}
		var data map[string]interface{}
		if err := json.Unmarshal([]byte(stateJSON), &data); err != nil {
			return nil, fmt.Errorf("store: unmarshal pre-state %d: %w: %w", idx, ErrUndecodable, err)
		}
		ts, err := time.Parse(time.RFC3339Nano, capturedAt)
		if err != nil {
			return nil, fmt.Errorf("store: parse captured_at: %w: %w", ErrUndecodable, err)
		}
		out = append(out, api.PreState{
			StepIndex:  idx,
			Mechanism:  mech,
			Capturable: capturable != 0,
			Data:       data,
			CapturedAt: ts,
		})
	}
	return out, rows.Err()
}

// boolToInt returns 1 for true, 0 for false. SQLite has no boolean
// type; INTEGER 0/1 is the standard mapping.
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
