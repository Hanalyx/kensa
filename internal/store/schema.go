package store

// schemaVersion is the current schema number. Migrations (in
// migrations) are appended; never edited or removed
// (transaction-log spec C-06).
const schemaVersion = 5

// migrations is the ordered list of DDL statements. Each migration's
// index corresponds to the schema version it produces. Migration 0 is
// "no schema yet"; migration 1 is the initial schema.
var migrations = []string{
	// Migration 1: initial schema.
	`
CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS transactions (
    id              TEXT PRIMARY KEY,
    rule_id         TEXT NOT NULL,
    host_id         TEXT NOT NULL,
    fleet_id        TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL,
    transactional   INTEGER NOT NULL,
    severity        TEXT NOT NULL DEFAULT '',
    started_at      TEXT NOT NULL,
    finished_at     TEXT NOT NULL,
    committed_at    TEXT,
    rolled_back_at  TEXT,
    envelope_json   TEXT NOT NULL,
    envelope_sig    BLOB NOT NULL,
    error_text      TEXT
);

CREATE INDEX IF NOT EXISTS idx_transactions_host       ON transactions(host_id);
CREATE INDEX IF NOT EXISTS idx_transactions_fleet      ON transactions(fleet_id);
CREATE INDEX IF NOT EXISTS idx_transactions_rule       ON transactions(rule_id);
CREATE INDEX IF NOT EXISTS idx_transactions_status     ON transactions(status);
CREATE INDEX IF NOT EXISTS idx_transactions_started_at ON transactions(started_at);
CREATE INDEX IF NOT EXISTS idx_transactions_severity   ON transactions(severity);

-- Child tables intentionally have no foreign keys to transactions(id).
-- The engine writes pre_states BEFORE the transactions row exists
-- (engine-transaction spec C-02 / AC-04: pre-state persisted before
-- any apply runs, when terminal status is not yet known). A FK would
-- block this load order. Orphan rows are cleaned up by the retention
-- task per transaction-log spec C-05.
CREATE TABLE IF NOT EXISTS steps (
    transaction_id TEXT NOT NULL,
    step_index     INTEGER NOT NULL,
    mechanism      TEXT NOT NULL,
    capturable     INTEGER NOT NULL,
    success        INTEGER NOT NULL,
    stranded       INTEGER NOT NULL DEFAULT 0,
    detail         TEXT,
    PRIMARY KEY (transaction_id, step_index)
);

CREATE INDEX IF NOT EXISTS idx_steps_mechanism ON steps(mechanism);

CREATE TABLE IF NOT EXISTS pre_states (
    transaction_id TEXT NOT NULL,
    step_index     INTEGER NOT NULL,
    mechanism      TEXT NOT NULL,
    capturable     INTEGER NOT NULL,
    state_json     TEXT NOT NULL,
    captured_at    TEXT NOT NULL,
    PRIMARY KEY (transaction_id, step_index)
);

CREATE TABLE IF NOT EXISTS framework_refs (
    transaction_id TEXT NOT NULL,
    framework_id   TEXT NOT NULL,
    control_id     TEXT NOT NULL,
    PRIMARY KEY (transaction_id, framework_id, control_id)
);

CREATE INDEX IF NOT EXISTS idx_framework_refs_framework_control
    ON framework_refs(framework_id, control_id);

CREATE TABLE IF NOT EXISTS rollback_events (
    transaction_id TEXT NOT NULL,
    step_index     INTEGER NOT NULL,
    source         TEXT NOT NULL,
    executed_at    TEXT NOT NULL,
    success        INTEGER NOT NULL,
    detail         TEXT
);

CREATE INDEX IF NOT EXISTS idx_rollback_events_txn ON rollback_events(transaction_id);
`,
	// Migration 2: introduce the session model.
	//
	// A session groups the transactions produced by one CLI
	// invocation. Before this migration the store had transactions but no
	// session header; queries by "everything that ran on host X
	// at time T" required a string-prefix search on started_at.
	// Sessions make `kensa diff`, `kensa history --stats`, and
	// the session-aware rollback workflow possible.
	//
	// Existing transactions are kept addressable. The session_id
	// column is NULL on legacy rows (everything that lived in
	// the store before this migration). The kensa-migrate tool
	// (C-040) backfills synthetic sessions for those rows; until
	// that runs, queries that filter by session simply see the
	// NULL set as "no sessions yet."
	`
CREATE TABLE IF NOT EXISTS sessions (
    id            TEXT PRIMARY KEY,
    started_at    TEXT NOT NULL,
    finished_at   TEXT NOT NULL,
    hostname      TEXT NOT NULL DEFAULT '',
    subcommand    TEXT NOT NULL DEFAULT '',
    args_summary  TEXT NOT NULL DEFAULT '',
    -- Counts denormalized at write time for fast --stats and
    -- list rendering. The transactions table is the source of
    -- truth; these are caches the writer maintains.
    txn_total     INTEGER NOT NULL DEFAULT 0,
    txn_committed INTEGER NOT NULL DEFAULT 0,
    txn_rolled    INTEGER NOT NULL DEFAULT 0,
    txn_failed    INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_sessions_started_at ON sessions(started_at);
CREATE INDEX IF NOT EXISTS idx_sessions_hostname   ON sessions(hostname);
CREATE INDEX IF NOT EXISTS idx_sessions_subcommand ON sessions(subcommand);

ALTER TABLE transactions ADD COLUMN session_id TEXT;

CREATE INDEX IF NOT EXISTS idx_transactions_session ON transactions(session_id);
`,
	// Migration 3: the crash-recovery intent journal.
	//
	// A recover_journal row is written in the PREPARE phase, in the SAME
	// atomic commit as the pre-states, BEFORE any host mutation — the
	// write-ahead barrier. It records enough intent to drive compensation
	// (rollback) for a transaction that crashed mid-flight. The row is
	// deleted when the transaction reaches a terminal status (its
	// transactions row is the commit marker). An "open" journal entry — a
	// row whose txn_id has no transactions row — is therefore a transaction
	// the engine started but never finished: the recovery target.
	//
	// cursor is the highest step index whose mutation may have begun
	// (advanced write-ahead during APPLY); -1 means nothing was applied yet.
	`
CREATE TABLE IF NOT EXISTS recover_journal (
    txn_id        TEXT PRIMARY KEY,
    host_id       TEXT NOT NULL,
    rule_id       TEXT NOT NULL,
    transactional INTEGER NOT NULL,
    session_id    TEXT,
    phase         TEXT NOT NULL,
    cursor        INTEGER NOT NULL DEFAULT -1,
    intent_json   TEXT NOT NULL,
    created_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_recover_journal_host ON recover_journal(host_id);
`,
	// Migration 4: internal resolution metadata and a fail-closed old-reader
	// guard. Keep numeric history, but make old integer-reading openers refuse.
	//
	// This migration was edited after review candidates had applied it: its
	// CREATE statements became IF NOT EXISTS, and deadman_fires_at was added to the
	// table. A store migrated by the earlier candidate therefore lacks that
	// column; opening it adds the column before migration 5 runs (see
	// ensureRound3ResolutionColumns). Stores migrated by later candidates
	// already have it, and the repair does nothing for them.
	`
CREATE TABLE IF NOT EXISTS transaction_resolution (
    txn_id              TEXT PRIMARY KEY,
    resolved            INTEGER NOT NULL DEFAULT 0 CHECK (resolved IN (0, 1)),
    quiescence_unknown  INTEGER NOT NULL DEFAULT 0 CHECK (quiescence_unknown IN (0, 1)),
    pending_json        TEXT,
    unrestorable        INTEGER NOT NULL DEFAULT 0 CHECK (unrestorable IN (0, 1)),
    residual_status     TEXT NOT NULL DEFAULT '',
    clearance_at        TEXT,
	    deadman_fires_at    INTEGER,
    CHECK (resolved = 0 OR quiescence_unknown = 0)
);
ALTER TABLE schema_version RENAME TO schema_migration_history;
CREATE VIEW IF NOT EXISTS schema_version AS SELECT 'kensa-store:4' AS version;
`,
	// Migration 5: durable deadman-leg identity, and the split of work
	// uncertainty from timer uncertainty. It adds deadman_legs_json and
	// work_quiescence_unknown; deadman_fires_at comes from migration 4. It is
	// a new migration rather than another edit to migration 4, so stores that
	// review candidates already migrated to version 4 upgrade cleanly.
	`
ALTER TABLE transaction_resolution ADD COLUMN deadman_legs_json TEXT;
ALTER TABLE transaction_resolution ADD COLUMN work_quiescence_unknown INTEGER NOT NULL DEFAULT 0
    CHECK (work_quiescence_unknown IN (0, 1));
UPDATE transaction_resolution SET work_quiescence_unknown=quiescence_unknown;
UPDATE transaction_resolution
SET deadman_legs_json='[{"scheduler":"opaque","job_id":"legacy-format-4"}]'
WHERE deadman_fires_at IS NOT NULL;
DROP VIEW schema_version;
CREATE VIEW schema_version AS SELECT 'kensa-store:5' AS version;
`,
}
