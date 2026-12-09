package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
)

// ReadOnlyCheck is what [CheckReadOnly] found in a store, without opening
// it for writing.
type ReadOnlyCheck struct {
	// Exists is false when no file is at the path. Nothing else is set
	// then.
	Exists bool
	// Version is the schema format the store records: 0 for a file with no
	// schema yet.
	Version int
	// Current is the schema format this build writes.
	Current int
	// WouldMigrate is true when opening the store with this build would
	// migrate it (Version < Current).
	WouldMigrate bool
	// InterruptedLegacy are the transactions an earlier release left
	// interrupted, which make that migration refuse the store with
	// [ErrInterruptedLegacy]. It is set only when the store is at a format
	// before 4.
	InterruptedLegacy []LegacyEntry
}

// ErrStoreChangedDuringCheck refuses a [CheckReadOnly] answer: another
// process opened or wrote the store while it was read, so the read may not
// be consistent. Nothing was changed; check again.
var ErrStoreChangedDuringCheck = errors.New("store: the store changed while it was checked")

// ErrStoreNotClosedCleanly refuses a [CheckReadOnly] answer for a store with
// a write-ahead log but no shared-memory file beside it, as an unclean
// shutdown leaves it. Its committed changes may still be only in the log,
// and SQLite reads the log only by creating that file, which the check
// never does. Nothing was changed.
var ErrStoreNotClosedCleanly = errors.New("store: the store was not closed cleanly")

// CheckReadOnly reports whether opening the store at path with this build
// would migrate it, and whether that migration would refuse it with
// [ErrInterruptedLegacy], without migrating, creating or writing anything:
// no store, no directory and no side file is created, and no write lock is
// taken. A store newer than this build is reported as an error, as opening
// it would be.
//
// How the store is read depends on the files beside it:
//   - with no -wal, -shm or -journal file, the store was closed cleanly
//     and holds every committed change. It is read as an immutable file,
//     which takes no lock and creates nothing (a plain read-only open would
//     create -wal and -shm files, owned by the caller), and is checked
//     again afterwards: when a side file appeared, or the file's size or
//     modification time changed, another process opened or wrote it during
//     the read, and [ErrStoreChangedDuringCheck] is returned.
//   - with both -wal and -shm, another process may have it open. It is
//     read under SQLite's normal read lock, which records the reader in
//     the existing -shm file and reads the log.
//   - any other combination is refused with [ErrStoreNotClosedCleanly].
//
// path is a file path, not a DSN.
func CheckReadOnly(ctx context.Context, path string) (*ReadOnlyCheck, error) {
	if path == "" || strings.HasPrefix(path, ":memory:") || strings.HasPrefix(path, "file:") || strings.Contains(path, "?") {
		return nil, fmt.Errorf("store: check %q: a file path is required", path)
	}
	out := &ReadOnlyCheck{Current: schemaVersion}
	before, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: check %s: %w", path, err)
	}
	if before.IsDir() {
		return nil, fmt.Errorf("store: check %s: it is a directory", path)
	}
	out.Exists = true
	sides, err := sideFiles(path)
	if err != nil {
		return nil, err
	}
	var query string
	switch {
	case len(sides) == 0:
		query = "mode=ro&immutable=1"
	case len(sides) == 2 && sides[0] == "-shm" && sides[1] == "-wal":
		query = "mode=ro&_pragma=" + url.QueryEscape("busy_timeout(5000)")
	default:
		return nil, fmt.Errorf("%w: %s has %s beside it; open it once with Kensa as the user that owns it, or with the release that last wrote it, and check again; nothing was changed",
			ErrStoreNotClosedCleanly, path, strings.Join(sides, " and "))
	}
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: path}).EscapedPath()+"?"+query)
	if err != nil {
		return nil, fmt.Errorf("store: check %s: %w", path, err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	if out.Version, err = readSchemaVersionSnapshot(ctx, db); err != nil {
		return nil, fmt.Errorf("store: check %s: %w", path, err)
	}
	out.WouldMigrate = out.Version < schemaVersion
	if out.Version == 3 {
		if out.InterruptedLegacy, err = interruptedLegacy(ctx, db); err != nil {
			return nil, fmt.Errorf("store: check %s for interrupted transactions: %w", path, err)
		}
	}
	if err := db.Close(); err != nil {
		return nil, fmt.Errorf("store: check %s: %w", path, err)
	}
	if afterCheckRead != nil {
		afterCheckRead()
	}
	if len(sides) == 0 {
		after, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("store: check %s: %w", path, err)
		}
		now, err := sideFiles(path)
		if err != nil {
			return nil, err
		}
		if len(now) > 0 || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
			return nil, fmt.Errorf("%w: %s; stop every process that uses it and check again; nothing was changed", ErrStoreChangedDuringCheck, path)
		}
	}
	return out, nil
}

// afterCheckRead, when set by a test, runs between the read and the check
// that nothing changed during it.
var afterCheckRead func()

// sideFiles returns, sorted, which of the -journal, -shm and -wal files
// SQLite keeps beside path exist.
func sideFiles(path string) ([]string, error) {
	var found []string
	for _, suffix := range []string{"-journal", "-shm", "-wal"} {
		_, err := os.Lstat(path + suffix)
		if err == nil {
			found = append(found, suffix)
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("store: check %s%s: %w", path, suffix, err)
		}
	}
	return found, nil
}
