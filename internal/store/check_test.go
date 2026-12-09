package store

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
)

// dirState is every file in dir with its sha256, so a check can show it
// created, removed and changed nothing.
func dirState(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		out = append(out, e.Name()+"="+hex.EncodeToString(sum[:8]))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func currentStore(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "kensa store.db")
	s, err := OpenSQLite(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// A missing store is reported as absent and nothing is created, neither the
// file nor its directory.
//
// @spec pkg-held-host-integration
// @ac AC-01
func TestCheckReadOnlyMissingStoreCreatesNothing(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-01")
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "kensa.db")
	got, err := CheckReadOnly(context.Background(), path)
	if err != nil || got.Exists || got.Version != 0 || got.WouldMigrate || got.Current != schemaVersion {
		t.Fatalf("missing store: %+v, %v", got, err)
	}
	if state := dirState(t, dir); state != "" {
		t.Fatalf("the check created %q", state)
	}
}

// A current store closed cleanly is read without a lock and without a side
// file: nothing to migrate, and every file byte for byte as before. The
// same holds when its directory is not writable, where a plain read-only
// open of a WAL store fails.
//
// @spec pkg-held-host-integration
// @ac AC-02
// @ac AC-04
func TestCheckReadOnlyCurrentStoreChangesNothing(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-02\n// @ac AC-04")
	t.Run("pkg-held-host-integration/AC-02", func(t *testing.T) {})
	t.Run("pkg-held-host-integration/AC-04", func(t *testing.T) {})
	for _, writable := range []bool{true, false} {
		t.Run(fmt.Sprintf("directory writable %v", writable), func(t *testing.T) {
			dir := t.TempDir()
			path := currentStore(t, dir)
			before := dirState(t, dir)
			if !writable {
				if os.Geteuid() == 0 {
					t.Skip("root writes into a read-only directory")
				}
				if err := os.Chmod(dir, 0o555); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
			}
			got, err := CheckReadOnly(context.Background(), path)
			if err != nil || !got.Exists || got.Version != schemaVersion || got.WouldMigrate || len(got.InterruptedLegacy) != 0 {
				t.Fatalf("current store: %+v, %v", got, err)
			}
			if after := dirState(t, dir); after != before {
				t.Fatalf("the check changed the directory:\n before %s\n after  %s", before, after)
			}
		})
	}
}

// A format-3 store holding a transaction an earlier release left
// interrupted is reported as one the migration would refuse, naming the
// same entries the migration names, and the check changes nothing. Opening
// it then refuses with ErrInterruptedLegacy.
//
// @spec pkg-held-host-integration
// @ac AC-03
func TestCheckReadOnlyReportsWhatMigrationFourRefuses(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-03")
	dir := t.TempDir()
	path := filepath.Join(dir, "legacy.db")
	raw := legacySchema(t, path)
	open := uuid.New()
	if _, err := raw.Exec(`INSERT INTO recover_journal(txn_id, host_id, rule_id, transactional, phase, intent_json, created_at) VALUES (?, 'web-1', 'r', 1, 'applied', '[]', '2026-01-01T00:00:00Z')`, open.String()); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	before := dirState(t, dir)
	got, err := CheckReadOnly(context.Background(), path)
	if err != nil || got.Version != 3 || !got.WouldMigrate || len(got.InterruptedLegacy) != 1 ||
		got.InterruptedLegacy[0].TransactionID != open.String() || got.InterruptedLegacy[0].Host != "web-1" {
		t.Fatalf("format-3 store with an interrupted entry: %+v, %v", got, err)
	}
	if after := dirState(t, dir); after != before {
		t.Fatalf("the check changed the directory:\n before %s\n after  %s", before, after)
	}
	if _, err := OpenSQLite(context.Background(), path); !errors.Is(err, ErrInterruptedLegacy) || !strings.Contains(err.Error(), open.String()) {
		t.Fatalf("the migration did not refuse what the check reported: %v", err)
	}
}

// TestCheckReadOnlyHelperWriter is the other process of
// TestCheckReadOnlyBesideALiveWriter: it holds the store open with a write
// transaction in progress until its stdin closes.
func TestCheckReadOnlyHelperWriter(t *testing.T) {
	path := os.Getenv("KENSA_CHECK_HELPER_STORE")
	if path == "" {
		t.Skip("helper process only")
	}
	s, err := OpenSQLite(context.Background(), path)
	if err != nil {
		fmt.Println("helper:", err)
		os.Exit(2)
	}
	tx, err := s.db.Begin()
	if err == nil {
		_, err = tx.Exec(`INSERT INTO schema_migration_history(version) VALUES (0)`)
	}
	if err != nil {
		fmt.Println("helper:", err)
		os.Exit(2)
	}
	fmt.Println("WRITING")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	_ = tx.Rollback()
	_ = s.Close()
	os.Exit(0)
}

// Beside another process holding the store open in the middle of a write,
// the check reads the committed state under the normal read lock and
// creates no file; the store file itself is unchanged.
//
// @spec pkg-held-host-integration
// @ac AC-05
func TestCheckReadOnlyBesideALiveWriter(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-05")
	dir := t.TempDir()
	path := currentStore(t, dir)
	helper := exec.Command(os.Args[0], "-test.run=^TestCheckReadOnlyHelperWriter$")
	helper.Env = append(os.Environ(), "KENSA_CHECK_HELPER_STORE="+path)
	stdin, err := helper.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := helper.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stdin.Close(); _ = helper.Wait() })
	ready := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		ready <- line
	}()
	select {
	case line := <-ready:
		if strings.TrimSpace(line) != "WRITING" {
			t.Fatalf("the writer did not start: %q", line)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the writer did not start within 30s")
	}
	names := func() []string {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var n []string
		for _, e := range entries {
			n = append(n, e.Name())
		}
		return n
	}
	sum := func() string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	beforeNames, beforeSum := names(), sum()
	if len(beforeNames) != 3 {
		t.Fatalf("the writer's store should have -wal and -shm beside it: %v", beforeNames)
	}
	got, err := CheckReadOnly(context.Background(), path)
	if err != nil || got.Version != schemaVersion || got.WouldMigrate {
		t.Fatalf("check beside a live writer: %+v, %v", got, err)
	}
	if after := names(); strings.Join(after, " ") != strings.Join(beforeNames, " ") || sum() != beforeSum {
		t.Fatalf("the check changed the store beside a live writer: files %v -> %v", beforeNames, after)
	}
}

// When another process opens the store during an immutable read, the
// answer is refused, not given from a possibly torn read. A write-ahead log
// with no shared-memory file is refused before any read, creating nothing.
// A store newer than this build is refused, as opening it is.
//
// @spec pkg-held-host-integration
// @ac AC-06
// @ac AC-07
func TestCheckReadOnlyRefusesWhatItCannotReadSafely(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-06\n// @ac AC-07")
	t.Run("pkg-held-host-integration/AC-06", func(t *testing.T) {})
	t.Run("pkg-held-host-integration/AC-07", func(t *testing.T) {})
	ctx := context.Background()
	t.Run("opened during the read", func(t *testing.T) {
		dir := t.TempDir()
		path := currentStore(t, dir)
		afterCheckRead = func() {
			if err := os.WriteFile(path+"-shm", nil, 0o600); err != nil {
				t.Error(err)
			}
		}
		t.Cleanup(func() { afterCheckRead = nil })
		if got, err := CheckReadOnly(ctx, path); !errors.Is(err, ErrStoreChangedDuringCheck) || got != nil {
			t.Fatalf("a store opened during the read was answered: %+v, %v", got, err)
		}
	})
	t.Run("written during the read", func(t *testing.T) {
		dir := t.TempDir()
		path := currentStore(t, dir)
		afterCheckRead = func() {
			later := time.Now().Add(time.Hour)
			if err := os.Chtimes(path, later, later); err != nil {
				t.Error(err)
			}
		}
		t.Cleanup(func() { afterCheckRead = nil })
		if got, err := CheckReadOnly(ctx, path); !errors.Is(err, ErrStoreChangedDuringCheck) || got != nil {
			t.Fatalf("a store written during the read was answered: %+v, %v", got, err)
		}
	})
	t.Run("a log with no shared-memory file", func(t *testing.T) {
		dir := t.TempDir()
		path := currentStore(t, dir)
		if err := os.WriteFile(path+"-wal", nil, 0o600); err != nil {
			t.Fatal(err)
		}
		before := dirState(t, dir)
		if got, err := CheckReadOnly(ctx, path); !errors.Is(err, ErrStoreNotClosedCleanly) || got != nil {
			t.Fatalf("a store with a log and no -shm was answered: %+v, %v", got, err)
		}
		if after := dirState(t, dir); after != before {
			t.Fatalf("the refused check changed the directory:\n before %s\n after  %s", before, after)
		}
	})
	t.Run("newer than this build", func(t *testing.T) {
		dir := t.TempDir()
		path := currentStore(t, dir)
		s, err := OpenSQLite(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`INSERT INTO schema_migration_history(version) VALUES (?)`, schemaVersion+1); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if got, err := CheckReadOnly(ctx, path); err == nil || !strings.Contains(err.Error(), "requires a newer Kensa") {
			t.Fatalf("a newer store was answered: %+v, %v", got, err)
		}
	})
	t.Run("a DSN, not a path", func(t *testing.T) {
		if _, err := CheckReadOnly(ctx, "file:x.db?mode=rw"); err == nil {
			t.Fatal("a DSN was accepted")
		}
	})
}
