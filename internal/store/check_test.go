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

// TestCheckReadOnlyHelperWriter is the other process of the tests beside a
// live writer: it commits a change that stays in the write-ahead log
// (removing the newest migration record, so a reader of the log alone sees
// the store one format back), then holds a write transaction open until
// its stdin closes, and then closes the store, which checkpoints the log
// and removes -wal and -shm.
func TestCheckReadOnlyHelperWriter(t *testing.T) {
	path := os.Getenv("KENSA_CHECK_HELPER_STORE")
	if path == "" {
		t.Skip("helper process only")
	}
	fail := func(err error) {
		fmt.Println("helper:", err)
		os.Exit(2)
	}
	s, err := OpenSQLite(context.Background(), path)
	if err != nil {
		fail(err)
	}
	s.db.SetMaxOpenConns(1)
	if _, err := s.db.Exec(`PRAGMA wal_autocheckpoint=0`); err != nil {
		fail(err)
	}
	if _, err := s.db.Exec(`DELETE FROM schema_migration_history WHERE version = (SELECT MAX(version) FROM schema_migration_history)`); err != nil {
		fail(err)
	}
	tx, err := s.db.Begin()
	if err == nil {
		_, err = tx.Exec(`INSERT INTO schema_migration_history(version) VALUES (0)`)
	}
	if err != nil {
		fail(err)
	}
	fmt.Println("WRITING")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	_ = tx.Rollback()
	if err := s.Close(); err != nil {
		fail(err)
	}
	os.Exit(0)
}

// liveWriter starts TestCheckReadOnlyHelperWriter on the store at path and
// returns once it holds its write transaction. stop closes its stdin and
// waits for it to close the store and exit.
func liveWriter(t *testing.T, path string) (stop func()) {
	t.Helper()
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
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		_ = stdin.Close()
		if err := helper.Wait(); err != nil {
			t.Errorf("the writer did not close cleanly: %v", err)
		}
	}
	t.Cleanup(stop)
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
	return stop
}

// Beside another process holding the store open in the middle of a write,
// the check reads the committed state, the write-ahead log included, and
// leaves every file as it was: the store, its -wal and its -shm keep their
// bytes, and no file is created. So does a store left with -wal and -shm
// that no process has open, which SQLite reads without the -shm index.
//
// @spec pkg-held-host-integration
// @ac AC-05
func TestCheckReadOnlyBesideALiveWriter(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-05")
	dir := t.TempDir()
	path := currentStore(t, dir)
	liveWriter(t, path)
	check := func(t *testing.T, dir, path string) {
		t.Helper()
		before := dirState(t, dir)
		if n := strings.Count(before, "="); n != 3 {
			t.Fatalf("the store should have -wal and -shm beside it:\n%s", before)
		}
		got, err := CheckReadOnly(context.Background(), path)
		if err != nil || got.Version != schemaVersion-1 || !got.WouldMigrate {
			t.Fatalf("the check did not read the committed change in the log: %+v, %v", got, err)
		}
		if after := dirState(t, dir); after != before {
			t.Fatalf("the check changed a file:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	}
	t.Run("held open by a writer", func(t *testing.T) { check(t, dir, path) })
	t.Run("left by a writer, held by none", func(t *testing.T) {
		copied := t.TempDir()
		for _, suffix := range []string{"", "-wal", "-shm"} {
			b, err := os.ReadFile(path + suffix)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(copied, filepath.Base(path)+suffix), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		check(t, copied, filepath.Join(copied, filepath.Base(path)))
	})
}

// A writer that closes the store between the check's look at its side
// files and its open removes -wal and -shm. The check does not report an
// answer as if nothing had changed: it is refused, and any side file
// present afterwards is named as one the check may have created and left
// in place.
//
// @spec pkg-held-host-integration
// @ac AC-15
func TestCheckReadOnlyAWriterClosingDuringTheCheck(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-15")
	dir := t.TempDir()
	path := currentStore(t, dir)
	stop := liveWriter(t, path)
	beforeCheckOpen = stop
	t.Cleanup(func() { beforeCheckOpen = nil })
	got, err := CheckReadOnly(context.Background(), path)
	if !errors.Is(err, ErrStoreChangedDuringCheck) {
		t.Fatalf("the check answered across a writer's close: %+v, %v", got, err)
	}
	left := dirState(t, dir)
	t.Logf("refusal: %v\nfiles after:\n%s", err, left)
	for _, suffix := range []string{"-wal", "-shm"} {
		_, statErr := os.Lstat(path + suffix)
		switch {
		case statErr == nil && !(strings.Contains(err.Error(), suffix) && strings.Contains(err.Error(), "may have been created by this check")):
			t.Errorf("%s is present after the check, and the refusal does not name it: %v", suffix, err)
		case errors.Is(statErr, os.ErrNotExist) && !strings.Contains(err.Error(), "removed"):
			t.Errorf("%s was removed, and the refusal does not say so: %v", suffix, err)
		}
	}
	if strings.Contains(err.Error(), "nothing was changed") {
		t.Errorf("the refusal claims nothing was changed: %v", err)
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
