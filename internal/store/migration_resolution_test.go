package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	sqlite "modernc.org/sqlite"
)

func legacySchema(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := db.Exec(migrations[i]); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("INSERT INTO schema_version(version) VALUES(?)", i+1); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func schema4(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if _, err := db.Exec(migrations[i]); err != nil {
			t.Fatal(err)
		}
		table := "schema_version"
		if i+1 >= 4 {
			table = "schema_migration_history"
		}
		if _, err := db.Exec("INSERT INTO "+table+"(version) VALUES(?)", i+1); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// This is the byte-for-byte migration-4 body from the round-3 candidate
// 193dc65. It predates deadman_fires_at. Migration 5 must upgrade databases
// that were actually opened by that candidate, not only databases assembled
// from the current migration-4 string.
const round3Migration4 = `
CREATE TABLE IF NOT EXISTS transaction_resolution (
    txn_id              TEXT PRIMARY KEY,
    resolved            INTEGER NOT NULL DEFAULT 0 CHECK (resolved IN (0, 1)),
    quiescence_unknown  INTEGER NOT NULL DEFAULT 0 CHECK (quiescence_unknown IN (0, 1)),
    pending_json        TEXT,
    unrestorable        INTEGER NOT NULL DEFAULT 0 CHECK (unrestorable IN (0, 1)),
    residual_status     TEXT NOT NULL DEFAULT '',
    clearance_at        TEXT,
    CHECK (resolved = 0 OR quiescence_unknown = 0)
);
ALTER TABLE schema_version RENAME TO schema_migration_history;
CREATE VIEW IF NOT EXISTS schema_version AS SELECT 'kensa-store:4' AS version;
`

func round3Schema4(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := db.Exec(migrations[i]); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("INSERT INTO schema_version(version) VALUES(?)", i+1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(round3Migration4); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO schema_migration_history(version) VALUES(4)"); err != nil {
		t.Fatal(err)
	}
	return db
}

// @spec transaction-log
// @ac AC-14
// @ac AC-16
func TestResolutionMigrationPreservesLegacyBytesAndGuardsOldReaders(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-14")
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy.db")
	raw := legacySchema(t, path)
	original := map[string]string{}
	open := uuid.New()
	for _, status := range []string{"committed", "rolled_back", "rollback_failed"} {
		id := uuid.New().String()
		body := fmt.Sprintf(`{ "schema_version":"v1", "decision":%q, "signature":"AQID" }`, status)
		original[id] = body
		if _, err := raw.Exec(`INSERT INTO transactions(id,rule_id,host_id,status,transactional,started_at,finished_at,envelope_json,envelope_sig)
 VALUES(?,'legacy','h',?,1,'2026-11-01T00:00:00Z','2026-11-01T00:00:01Z',?,?)`, id, status, body, []byte{1, 2, 3}); err != nil {
			t.Fatal(err)
		}
	}
	for id := range original {
		if _, err := raw.Exec(`INSERT INTO recover_journal(txn_id,host_id,rule_id,transactional,phase,cursor,intent_json,created_at)
 VALUES(?,'h','legacy',1,'applying',0,'[]','2026-11-01T00:00:00Z')`, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := raw.Exec(`INSERT INTO recover_journal(txn_id,host_id,rule_id,transactional,phase,cursor,intent_json,created_at)
 VALUES(?,'h','legacy',1,'applying',0,'[]','2026-11-01T00:00:00Z')`, open.String()); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for id, want := range original {
		var got string
		var sig []byte
		if err := s.db.QueryRow("SELECT envelope_json,envelope_sig FROM transactions WHERE id=?", id).Scan(&got, &sig); err != nil || got != want || string(sig) != string([]byte{1, 2, 3}) {
			t.Fatalf("legacy bytes changed: %q %v %v", got, sig, err)
		}
	}
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM transaction_resolution").Scan(&count); err != nil || count != 0 {
		t.Fatalf("legacy markers backfilled: count=%d error=%v", count, err)
	}
	entries, err := s.LoadOpenJournalEntries(ctx)
	if err != nil || len(entries) != 1 || entries[0].TxnID != open {
		t.Fatalf("legacy reclassified: %+v %v", entries, err)
	}
	t.Run("transaction-log/AC-16", func(t *testing.T) {
		// Unit guard check complements the separately recorded four-binary matrix.
		var version int
		err := s.db.QueryRow("SELECT COALESCE(MAX(version), 0) FROM schema_version").Scan(&version)
		if err == nil || !strings.Contains(err.Error(), "kensa-store:5") {
			t.Fatalf("old reader admitted schema: %d %v", version, err)
		}
		actual, err := s.currentSchemaVersion(ctx)
		if err != nil || actual != 5 {
			t.Fatalf("new reader version=%d error=%v", actual, err)
		}
	})
}

func TestDeadmanIdentityMigrationPreservesSchema4Gate(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "schema4.db")
	raw := schema4(t, path)
	id := uuid.New()
	if _, err := raw.Exec(`INSERT INTO recover_journal
		(txn_id,host_id,rule_id,transactional,phase,cursor,intent_json,created_at)
		VALUES (?,'host','legacy-deadman',1,'terminal',0,'[]','2026-12-04T00:00:00Z')`, id.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO transaction_resolution
		(txn_id,resolved,quiescence_unknown,pending_json,deadman_fires_at)
		VALUES (?,0,1,'[]',?)`, id.String(), time.Now().Add(-time.Hour).UnixNano()); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	marker, err := s.LoadResolution(ctx, id)
	if err != nil || marker == nil || !marker.QuiescenceUnknown || !marker.WorkQuiescenceUnknown ||
		len(marker.DeadmanLegs) != 1 || marker.DeadmanLegs[0].Scheduler != "opaque" {
		t.Fatalf("schema-4 timer gate was weakened on upgrade: %+v %v", marker, err)
	}
	retained, err := s.RetainedDeadmen(ctx, "host", uuid.Nil)
	if err != nil || len(retained) != 1 || retained[0].TransactionID != id {
		t.Fatalf("expired schema-4 fire time bypassed the identity gate: %+v %v", retained, err)
	}
}

// @spec transaction-log
// @ac AC-20
func TestDeadmanIdentityMigrationUpgradesRound3Schema4(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-20")
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "round3-schema4.db")
	raw := round3Schema4(t, path)
	id := uuid.New()
	if _, err := raw.Exec(`INSERT INTO recover_journal
		(txn_id,host_id,rule_id,transactional,phase,cursor,intent_json,created_at)
		VALUES (?,'round3-host','round3',1,'terminal',0,'[]','2026-12-04T00:00:00Z')`, id.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO transaction_resolution
		(txn_id,resolved,quiescence_unknown,pending_json)
		VALUES (?,0,1,'[]')`, id.String()); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatalf("round-3 schema-4 store did not upgrade: %v", err)
	}
	defer s.Close()
	var version int
	if err := s.db.QueryRow("SELECT MAX(version) FROM schema_migration_history").Scan(&version); err != nil || version != 5 {
		t.Fatalf("migration version=%d error=%v", version, err)
	}
	marker, err := s.LoadResolution(ctx, id)
	if err != nil || marker == nil || !marker.QuiescenceUnknown {
		t.Fatalf("round-3 marker changed: %+v %v", marker, err)
	}
}

// @spec transaction-log
// @ac AC-15
func TestResolutionMigrationCrashAndRetry(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-15")
	if path := os.Getenv("KENSA_TEST_MIGRATION_CRASH_DB"); path != "" {
		sqlite.MustRegisterScalarFunction("kensa_migration_crash", 0, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) { os.Exit(77); return nil, nil })
		raw, err := sql.Open("sqlite", dsn(path))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`CREATE TRIGGER migration_cut BEFORE INSERT ON schema_version
 WHEN NEW.version=4 BEGIN SELECT kensa_migration_crash(); END`); err != nil {
			t.Fatal(err)
		}
		if err := (&SQLite{db: raw, path: path}).migrate(context.Background()); err != nil {
			t.Fatal(err)
		}
		t.Fatal("migration crash cut was missed")
	}
	path := filepath.Join(t.TempDir(), "legacy.db")
	if err := legacySchema(t, path).Close(); err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, "-test.run=^TestResolutionMigrationCrashAndRetry$")
	command.Env = append(os.Environ(), "KENSA_TEST_MIGRATION_CRASH_DB="+path)
	output, err := command.CombinedOutput()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 77 {
		t.Fatalf("migration cut did not occur: %v\n%s", err, output)
	}
	raw, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	var version, count int
	if err := raw.QueryRow("SELECT MAX(version) FROM schema_version").Scan(&version); err != nil || version != 3 {
		t.Fatalf("migration partially committed: %d %v", version, err)
	}
	if err := raw.QueryRow("SELECT count(*) FROM sqlite_master WHERE name IN ('transaction_resolution','schema_migration_history')").Scan(&count); err != nil || count != 0 {
		t.Fatalf("partial migration artifacts: %d %v", count, err)
	}
	if _, err := raw.Exec("DROP TRIGGER migration_cut"); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		s, err := OpenSQLite(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.db.QueryRow("SELECT count(*),MAX(version) FROM schema_migration_history").Scan(&count, &version); err != nil || count != 5 || version != 5 {
			t.Fatalf("non-idempotent history: count=%d version=%d error=%v", count, version, err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
