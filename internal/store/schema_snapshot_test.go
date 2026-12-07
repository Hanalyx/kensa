package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

// The schema-version read takes one snapshot even when its first probe finds
// no history table: an opener that migrates between the probe and the legacy
// fallback, turning schema_version into a view, is not seen by it.
//
// @spec transaction-log
// @ac AC-20
func TestSchemaVersionReadIsOneSnapshot(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-20")
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "s.db")
	if err := legacySchema(t, path).Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	writer, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	ran := false
	betweenSchemaProbes = func() {
		ran = true
		for _, stmt := range []string{
			"CREATE TABLE schema_migration_history (version INTEGER PRIMARY KEY)",
			"INSERT INTO schema_migration_history(version) VALUES (4)",
			"DROP TABLE schema_version",
			"CREATE VIEW schema_version AS SELECT 'kensa-store:4' AS version",
		} {
			if _, err := writer.ExecContext(ctx, stmt); err != nil {
				t.Errorf("concurrent migration %q: %v", stmt, err)
			}
		}
	}
	defer func() { betweenSchemaProbes = nil }()
	v, err := readSchemaVersionSnapshot(ctx, reader)
	if !ran {
		t.Fatal("the read did not reach the legacy fallback")
	}
	if err != nil || v != 3 {
		t.Fatalf("schema version %d, %v; want 3 from the snapshot before the concurrent migration", v, err)
	}
}
