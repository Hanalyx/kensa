package kensa

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
)

// format3WithInterrupted writes, at path, the part of a format-3 store that
// migration 4's refusal reads: the format-3 history, a journal and a
// transaction log, with one journal entry that has no recorded outcome.
func format3WithInterrupted(t *testing.T, path string) uuid.UUID {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	open := uuid.New()
	for _, stmt := range []string{
		`CREATE TABLE schema_version (version INTEGER PRIMARY KEY)`,
		`INSERT INTO schema_version(version) VALUES (1), (2), (3)`,
		`CREATE TABLE transactions (id TEXT PRIMARY KEY)`,
		`CREATE TABLE recover_journal (txn_id TEXT PRIMARY KEY, host_id TEXT NOT NULL)`,
		`INSERT INTO recover_journal(txn_id, host_id) VALUES ('` + open.String() + `', '10.0.0.7')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	return open
}

// A library caller tells the store-open refusal apart with errors.Is and
// kensa.ErrInterruptedLegacy, and CheckStore reports the same entries
// before any open, changing nothing.
//
// @spec pkg-held-host-integration
// @ac AC-08
func TestTheLibraryReportsAnInterruptedLegacyStore(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-08")
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "remediation.db")
	open := format3WithInterrupted(t, path)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	check, err := CheckStore(ctx, path)
	if err != nil || !check.Exists || check.Version != 3 || !check.WouldMigrate || len(check.InterruptedLegacy) != 1 ||
		check.InterruptedLegacy[0].TransactionID != open.String() || check.InterruptedLegacy[0].Host != "10.0.0.7" {
		t.Fatalf("CheckStore: %+v, %v", check, err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("CheckStore changed the store")
	}
	svc, err := Default(ctx, path)
	if err == nil {
		_ = svc.Close()
		t.Fatal("Default opened a store holding an interrupted legacy transaction")
	}
	if !errors.Is(err, ErrInterruptedLegacy) {
		t.Fatalf("the open error is not kensa.ErrInterruptedLegacy: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "none", "remediation.db")
	if check, err := CheckStore(ctx, missing); err != nil || check.Exists {
		t.Fatalf("CheckStore on a missing store: %+v, %v", check, err)
	}
	if _, err := os.Stat(filepath.Dir(missing)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CheckStore created the missing store's directory: %v", err)
	}
}
