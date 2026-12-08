package store_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

// KN-KN-022: several Kensa clients started from one working directory all write
// to `.kensa/results.db` and contend for its lock.
//
// There are two shapes of that, and only one of them is the reported bug.

// Both tests below hold the ledger's write lock on a separate connection while
// the writers start, so every writer's first write meets a held lock and must
// wait it out. That is the regression: a connection without busy_timeout fails
// at once. The writers then do only a little work each, because SQLite's busy
// wait is a poll, not a queue: a writer that commits and writes again retakes
// the lock before a sleeping waiter wakes, so one waiter's five seconds must
// cover every other writer's whole run. With many back-to-back transactions per
// writer that exceeds five seconds on a slow or busy machine, and the last
// writer to get in then fails with ErrLedgerBusy, as the store says it will.
// The tests therefore keep the work after the release small and fixed, and
// release the lock a fixed time after the writers are told to start, so neither
// the disk's speed nor how long the writers take to start uses up the wait.
//
// Even that work can outlast the wait on a heavily loaded machine, where a
// single disk stall can take seconds. A write that reports ErrLedgerBusy only
// after waiting the whole busy timeout is behaving as designed, so it is
// retried; a busy write that did not wait that long is the regression, and
// fails the test.

// ledgerBusyTimeout is the store's busy_timeout pragma (storePragmas in
// sqlite.go).
const ledgerBusyTimeout = 5 * time.Second

// lockHold is how long the lock stays held after the writers are told to
// write.
const lockHold = 200 * time.Millisecond

// holdWriteLock takes the ledger's write lock on a connection of its own and
// returns the function that releases it.
func holdWriteLock(ctx context.Context, t *testing.T, path string) func() {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("holder open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatalf("holder conn: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatalf("holder BEGIN IMMEDIATE: %v", err)
	}
	return func() {
		if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
			t.Fatalf("holder COMMIT: %v", err)
		}
	}
}

// TestSQLite_ConcurrentHandlesInOneProcess covers several *store.SQLite
// handles in one process. A single handle serializes internally
// (SetMaxOpenConns(1)), but each handle has its own connection, and those
// connections contend for the file lock as separate processes do.
func TestSQLite_ConcurrentHandlesInOneProcess(t *testing.T) {
	const (
		writers       = 6
		txnsPerWriter = 2
	)

	path := filepath.Join(t.TempDir(), "results.db")
	ctx := context.Background()

	stores := make([]*store.SQLite, writers)
	for i := range stores {
		s, err := store.OpenSQLite(ctx, path)
		if err != nil {
			t.Fatalf("writer %d: OpenSQLite: %v", i, err)
		}
		t.Cleanup(func() { _ = s.Close() })
		stores[i] = s
	}

	release := holdWriteLock(ctx, t, path)
	start := make(chan struct{})

	var (
		mu   sync.Mutex
		errs []error
		wg   sync.WaitGroup
	)
	for i, s := range stores {
		wg.Add(1)
		go func(writer int, s *store.SQLite) {
			defer wg.Done()
			<-start
			for n := 0; n < txnsPerWriter; n++ {
				if err := writeOne(ctx, t, s, writer, n); err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
				}
			}
		}(i, s)
	}
	close(start)
	time.Sleep(lockHold)
	release()
	wg.Wait()

	reportErrs(t, errs)
	assertTotal(ctx, t, stores[0], writers*txnsPerWriter)
}

// TestSQLite_ConcurrentProcessesShareOneLedger is the real regression test.
// Separate processes take separate SQLite file locks, which is the case the bug
// was measured on: six shards of the round-trip harness against one ledger
// produced 17 errors, and giving each shard its own `--db` removed all of them.
//
// The child re-runs this binary with KENSA_LEDGER_WRITER set, so the writers are
// genuinely separate processes rather than goroutines. Each writer opens the
// ledger, reports that it is ready, and waits for the start signal, so a writer
// that is slow to start does not spend the others' busy wait.
func TestSQLite_ConcurrentProcessesShareOneLedger(t *testing.T) {
	if os.Getenv("KENSA_LEDGER_WRITER") != "" {
		runLedgerWriter(t)
		return
	}
	if testing.Short() {
		t.Skip("spawns subprocesses")
	}

	const (
		writers       = 6
		txnsPerWriter = 2
	)

	dir := t.TempDir()
	path := filepath.Join(dir, "results.db")
	ctx := context.Background()

	// Create the schema once up front. Concurrent first-open would otherwise
	// race on migration, which is a different bug from the one under test.
	seed, err := store.OpenSQLite(ctx, path)
	if err != nil {
		t.Fatalf("seed OpenSQLite: %v", err)
	}
	_ = seed.Close()

	release := holdWriteLock(ctx, t, path)

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("Executable: %v", err)
	}

	var (
		mu     sync.Mutex
		failed []string
		wg     sync.WaitGroup
	)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(writer int) {
			defer wg.Done()
			cmd := exec.Command(exe,
				"-test.run", "^TestSQLite_ConcurrentProcessesShareOneLedger$",
				"-test.count=1")
			cmd.Env = append(os.Environ(),
				"KENSA_LEDGER_WRITER="+strconv.Itoa(writer),
				"KENSA_LEDGER_PATH="+path,
				"KENSA_LEDGER_TXNS="+strconv.Itoa(txnsPerWriter))
			out, err := cmd.CombinedOutput()
			if err != nil {
				mu.Lock()
				failed = append(failed, fmt.Sprintf("writer %d: %v\n%s", writer, err, out))
				mu.Unlock()
			}
		}(i)
	}
	// Start the writers once every one has opened the store or has already
	// exited, then release the lock they are waiting on.
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		ready, _ := filepath.Glob(path + ".ready.*")
		mu.Lock()
		done := len(ready)+len(failed) >= writers
		mu.Unlock()
		if done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := os.WriteFile(path+".start", nil, 0o600); err != nil {
		t.Fatalf("start signal: %v", err)
	}
	time.Sleep(lockHold)
	release()
	wg.Wait()

	for i, f := range failed {
		if i >= 3 {
			t.Errorf("... and %d more failed writers", len(failed)-i)
			break
		}
		t.Errorf("%s", f)
	}
	if len(failed) > 0 {
		t.Fatalf("%d of %d concurrent processes failed", len(failed), writers)
	}

	check, err := store.OpenSQLite(ctx, path)
	if err != nil {
		t.Fatalf("verify OpenSQLite: %v", err)
	}
	defer func() { _ = check.Close() }()
	assertTotal(ctx, t, check, writers*txnsPerWriter)
}

// runLedgerWriter is the child half of the cross-process test.
func runLedgerWriter(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	writer, _ := strconv.Atoi(os.Getenv("KENSA_LEDGER_WRITER"))
	total, _ := strconv.Atoi(os.Getenv("KENSA_LEDGER_TXNS"))

	path := os.Getenv("KENSA_LEDGER_PATH")
	s, err := store.OpenSQLite(ctx, path)
	if err != nil {
		t.Fatalf("writer %d: OpenSQLite: %v", writer, err)
	}
	defer func() { _ = s.Close() }()
	if err := os.WriteFile(path+".ready."+strconv.Itoa(writer), nil, 0o600); err != nil {
		t.Fatalf("writer %d: ready marker: %v", writer, err)
	}
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(path + ".start"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("writer %d: no start signal", writer)
		}
	}

	for n := 0; n < total; n++ {
		if err := writeOne(ctx, t, s, writer, n); err != nil {
			t.Fatalf("%v", err)
		}
	}
}

// writeOne performs the pair of writes a real remediation performs: the
// pre-state bundle, then the terminal record.
func writeOne(ctx context.Context, t *testing.T, s *store.SQLite, writer, n int) error {
	t.Helper()
	res := sampleTransaction(t, api.StatusCommitted,
		fmt.Sprintf("rule-w%d-n%d", writer, n),
		fmt.Sprintf("host-%d", writer))
	if err := waited(t, fmt.Sprintf("writer %d txn %d pre-states", writer, n), func() error {
		return s.PersistPreStates(ctx, res.TransactionID, []api.PreState{{
			StepIndex:  0,
			Mechanism:  "file_permissions",
			Capturable: true,
			Data:       map[string]interface{}{"mode": "0644"},
			CapturedAt: res.StartedAt,
		}})
	}); err != nil {
		return err
	}
	return waited(t, fmt.Sprintf("writer %d txn %d result", writer, n), func() error {
		return s.PersistResult(ctx, res)
	})
}

// waited runs one store write. A write that finds the ledger busy only after
// waiting the whole busy timeout is retried, at most twice. Any other failure,
// including a busy write that did not wait the full timeout, is returned.
func waited(t *testing.T, what string, write func() error) error {
	t.Helper()
	for attempt := 1; ; attempt++ {
		start := time.Now()
		err := write()
		took := time.Since(start)
		if err == nil {
			return nil
		}
		if errors.Is(err, store.ErrLedgerBusy) && took >= ledgerBusyTimeout && attempt < 3 {
			t.Logf("%s: busy after the full %v wait (took %v); retrying", what, ledgerBusyTimeout, took.Round(time.Millisecond))
			continue
		}
		return fmt.Errorf("%s after %v: %w", what, took.Round(time.Millisecond), err)
	}
}

// reportErrs prints a few failures verbatim. The reported harm in KN-KN-022 was
// that the error text never named the database, so the text is the evidence.
func reportErrs(t *testing.T, errs []error) {
	t.Helper()
	if len(errs) == 0 {
		return
	}
	for i, err := range errs {
		if i >= 5 {
			t.Errorf("... and %d more", len(errs)-i)
			break
		}
		t.Errorf("%v", err)
	}
	t.Fatalf("%d writes failed under concurrency", len(errs))
}

func assertTotal(ctx context.Context, t *testing.T, s *store.SQLite, want int) {
	t.Helper()
	stats, err := s.ComputeStats(ctx, store.StatsFilter{})
	if err != nil {
		t.Fatalf("ComputeStats: %v", err)
	}
	if stats.TransactionsTotal != want {
		t.Fatalf("transactions in ledger = %d, want %d", stats.TransactionsTotal, want)
	}
}
