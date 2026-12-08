package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// @spec transaction-log
// @ac AC-20
func TestConcurrentInitialMigration(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-20")
	for _, legacy := range []bool{false, true} {
		name := "new"
		if legacy {
			name = "schema-3"
		}
		t.Run(name, func(t *testing.T) {
			for trial := 0; trial < 6; trial++ {
				path := filepath.Join(t.TempDir(), "s.db")
				if legacy {
					if err := legacySchema(t, path).Close(); err != nil {
						t.Fatal(err)
					}
				}
				start := make(chan struct{})
				errs := make(chan error, 4)
				var wg sync.WaitGroup
				for i := 0; i < 4; i++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						s, err := OpenSQLite(context.Background(), path)
						if err == nil {
							var version int
							version, err = s.currentSchemaVersion(context.Background())
							if err == nil && version != schemaVersion {
								t.Errorf("version=%d", version)
							}
							s.Close()
						}
						errs <- err
					}()
				}
				close(start)
				wg.Wait()
				close(errs)
				for err := range errs {
					if err != nil {
						t.Errorf("trial %d concurrent open: %v", trial, err)
					}
				}
			}
		})
	}
}

// A current-schema open is read-only. It must not wait behind an unrelated
// writer merely to discover that no migration is due.
//
// @spec transaction-log
// @ac AC-20
func TestCurrentSchemaOpenDoesNotTakeMigrationWriteLock(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-20")
	path := filepath.Join(t.TempDir(), "current.db")
	seed, err := OpenSQLite(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	conn, err := raw.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	defer conn.ExecContext(context.Background(), "ROLLBACK") //nolint:errcheck // test cleanup cannot affect the lock-timing assertion

	ctx, cancel := context.WithTimeout(context.Background(), 750*time.Millisecond)
	defer cancel()
	started := time.Now()
	opened, err := OpenSQLite(ctx, path)
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("current-schema open waited for a migration lock: elapsed=%s error=%v", elapsed, err)
	}
	defer opened.Close()
	if elapsed > 250*time.Millisecond {
		t.Fatalf("current-schema open took a write-lock-scale delay: %s", elapsed)
	}
}
