package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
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
	// A legacy transaction whose journal entry is already gone.
	orphan := uuid.New().String()
	if _, err := raw.Exec(`INSERT INTO transactions(id,rule_id,host_id,status,transactional,started_at,finished_at,envelope_json,envelope_sig)
 VALUES(?,'legacy','h','committed',1,'2026-11-01T00:00:00Z','2026-11-01T00:00:01Z','{}',?)`, orphan, []byte{}); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	// The open entry, interrupted under the earlier release, refuses the
	// migration and leaves the store unchanged.
	before := fileSum(t, path)
	if _, err := OpenSQLite(ctx, path); !errors.Is(err, ErrInterruptedLegacy) || !strings.Contains(err.Error(), open.String()) ||
		!strings.Contains(err.Error(), "run the earlier release's kensa recover") {
		t.Fatalf("a store with an interrupted legacy entry was not refused: %v", err)
	}
	if after := fileSum(t, path); after != before {
		t.Fatalf("the refused store changed: %s -> %s", before, after)
	}
	// What the earlier release's recover leaves: the entry's outcome.
	raw, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO transactions(id,rule_id,host_id,status,transactional,started_at,finished_at,envelope_json,envelope_sig)
 VALUES(?,'legacy','h','recovered',1,'2026-11-01T00:00:00Z','2026-11-01T00:00:01Z','{}',?)`, open.String(), []byte{}); err != nil {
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
	// Each legacy transaction with a journal entry takes that entry's start
	// order; the one without takes 0, recorded before the order existed,
	// and the mark is the largest order a journal entry took.
	for id := range original {
		var tseq, jseq sql.NullInt64
		if err := s.db.QueryRow("SELECT t.start_seq, j.start_seq FROM transactions t JOIN recover_journal j ON j.txn_id=t.id WHERE t.id=?", id).Scan(&tseq, &jseq); err != nil || !tseq.Valid || tseq != jseq {
			t.Fatalf("the legacy transaction did not take its journal entry's start order: %v %v %v", tseq, jseq, err)
		}
	}
	if seq, known, err := s.StartOrder(ctx, uuid.MustParse(orphan)); err != nil || !known || seq != 0 {
		t.Fatalf("a legacy transaction without a journal entry is not ordered before the upgrade: %d %v %v", seq, known, err)
	}
	var top int64
	if err := s.db.QueryRow("SELECT MAX(start_seq) FROM recover_journal").Scan(&top); err != nil {
		t.Fatal(err)
	}
	var mark int64
	if err := s.db.QueryRow("SELECT legacy_max FROM start_order_mark").Scan(&mark); err != nil || mark != top {
		t.Fatalf("the mark is not the largest migrated journal order: %d, want %d, %v", mark, top, err)
	}
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM transaction_resolution").Scan(&count); err != nil || count != 0 {
		t.Fatalf("legacy markers backfilled: count=%d error=%v", count, err)
	}
	entries, err := s.LoadOpenJournalEntries(ctx)
	if err != nil || len(entries) != 0 {
		t.Fatalf("legacy reclassified: %+v %v", entries, err)
	}
	t.Run("transaction-log/AC-16", func(t *testing.T) {
		// Unit guard check complements the separately recorded four-binary matrix.
		var version int
		err := s.db.QueryRow("SELECT COALESCE(MAX(version), 0) FROM schema_version").Scan(&version)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("kensa-store:%d", schemaVersion)) {
			t.Fatalf("old reader admitted schema: %d %v", version, err)
		}
		actual, err := s.currentSchemaVersion(ctx)
		if err != nil || actual != schemaVersion {
			t.Fatalf("new reader version=%d error=%v", actual, err)
		}
	})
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
		if err := s.db.QueryRow("SELECT count(*),MAX(version) FROM schema_migration_history").Scan(&count, &version); err != nil || count != schemaVersion || version != schemaVersion {
			t.Fatalf("non-idempotent history: count=%d version=%d error=%v", count, version, err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// fileSum is the sha256 of a store's main file.
func fileSum(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

// logicalDump is the schema (every sqlite_master row) and every row of
// every table, sorted, read through a fresh connection.
func logicalDump(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var tables, out []string
	rows, err := db.Query(`SELECT type, name, tbl_name, COALESCE(sql,'') FROM sqlite_master ORDER BY type, name`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var kind, name, table, ddl string
		if err := rows.Scan(&kind, &name, &table, &ddl); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("sqlite_master %s %s %s %s", kind, name, table, ddl))
		if kind == "table" {
			tables = append(tables, name)
		}
	}
	rows.Close()
	for _, table := range tables {
		r, err := db.Query(`SELECT * FROM "` + table + `"`)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := r.Columns()
		var lines []string
		for r.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := r.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, fmt.Sprintf("%s %v", table, vals))
		}
		r.Close()
		sort.Strings(lines)
		out = append(out, lines...)
	}
	return strings.Join(out, "\n")
}

// The migration refusal changes no store contents. A store closed cleanly
// keeps its file bytes (above); a store left with a WAL that was never
// checkpointed, as a killed process leaves it, has that WAL folded into the
// main file when the refused open closes, so the file's bytes change while
// its logical contents do not.
//
// @spec transaction-log
// @ac AC-14
func TestTheMigrationRefusalFoldsAnUncheckpointedWALWithoutChangingContents(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-14")
	dir := t.TempDir()
	source, image := filepath.Join(dir, "source.db"), filepath.Join(dir, "image.db")
	raw := legacySchema(t, source)
	open := uuid.New()
	if _, err := raw.Exec(`INSERT INTO recover_journal(txn_id,host_id,rule_id,transactional,phase,cursor,intent_json,created_at)
 VALUES(?,'h','legacy',1,'applying',0,'[]','2026-11-01T00:00:00Z')`, open.String()); err != nil {
		t.Fatal(err)
	}
	// The crash image: the main file and its WAL while the writer is open.
	for _, suffix := range []string{"", "-wal"} {
		b, err := os.ReadFile(source + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(image+suffix, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(image + "-wal"); err != nil || info.Size() == 0 {
		t.Fatalf("the image has no WAL to fold, so it does not test the case: %v %v", info, err)
	}
	want := logicalDump(t, source)
	before := fileSum(t, image)
	if _, err := OpenSQLite(context.Background(), image); !errors.Is(err, ErrInterruptedLegacy) || !strings.Contains(err.Error(), open.String()) {
		t.Fatalf("the crash image with an interrupted legacy entry was not refused: %v", err)
	}
	if fileSum(t, image) == before {
		t.Fatal("the main file kept its bytes although a WAL was folded: the documented case did not occur")
	}
	if got := logicalDump(t, image); got != want {
		t.Fatalf("the refused store's contents changed:\n got %s\nwant %s", got, want)
	}
}
