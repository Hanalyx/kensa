package kensa

import (
	"context"

	"github.com/Hanalyx/kensa/internal/store"
)

// ErrInterruptedLegacy is the error [Default] and its variants return,
// wrapped, when the store holds a transaction an earlier release of Kensa
// left interrupted and this release would have to migrate it: the store is
// left unchanged, so that release can still open it and its kensa recover
// can finish the transaction. Test for it with errors.Is. [CheckStore]
// reports the same condition before any open.
var ErrInterruptedLegacy = store.ErrInterruptedLegacy

// ErrStoreChangedDuringCheck is returned by [CheckStore] when another
// process opened, wrote or closed the store while it was read. The store
// file was not changed. When a writer closed the store during the read,
// the check's read-only open may have created a -wal file in its place,
// owned by the caller; the error then names it, and it is left in place.
// Check again with every process that uses the store stopped.
var ErrStoreChangedDuringCheck = store.ErrStoreChangedDuringCheck

// ErrStoreNotClosedCleanly is returned by [CheckStore] for a store with a
// write-ahead log but no shared-memory file beside it, as an unclean
// shutdown leaves it. Reading it would create that file, which the check
// never does. Nothing was changed.
var ErrStoreNotClosedCleanly = store.ErrStoreNotClosedCleanly

// StoreCheck is what [CheckStore] found.
type StoreCheck struct {
	// Exists is false when no file is at the path.
	Exists bool
	// Version is the schema format the store records; 0 for a file with no
	// schema yet.
	Version int
	// Current is the schema format this release writes.
	Current int
	// WouldMigrate is true when opening the store with this release
	// migrates it. Migrations are one-way: a release that writes an older
	// format cannot open the store afterwards.
	WouldMigrate bool
	// InterruptedLegacy names the transactions an earlier release left
	// interrupted. When it is not empty, opening the store with this
	// release fails with [ErrInterruptedLegacy] and changes nothing; that
	// release's kensa recover, run against each host, finishes them.
	InterruptedLegacy []InterruptedTransaction
}

// InterruptedTransaction is a transaction an earlier release left
// interrupted.
type InterruptedTransaction struct {
	// TransactionID is the transaction's id as the store records it.
	TransactionID string
	// Host is the host the transaction recorded.
	Host string
}

// CheckStore reports, without migrating the store, whether opening the
// store at storePath with this release would migrate it, and whether that
// open would fail with [ErrInterruptedLegacy]. A missing file is reported
// with Exists false, and nothing is created for it. A store newer than this
// release is an error, as opening it is.
//
// Run it with every process that uses the store stopped, as before an
// upgrade. A store closed cleanly is read as an immutable file, taking no
// lock and creating no side file, and the answer is refused with
// [ErrStoreChangedDuringCheck] if another process opened or wrote the store
// meanwhile. A store left with its write-ahead log and shared-memory file,
// open in another process or not, is read with both opened read-only, so
// the store, the log and the shared-memory file keep their bytes. If a
// writer closes that store during the read, removing them, the answer is
// refused with [ErrStoreChangedDuringCheck], naming any side file the read
// may have created. A store left with a write-ahead log and no
// shared-memory file is refused with [ErrStoreNotClosedCleanly].
//
// An empty storePath is ".kensa/results.db", as for [Default].
func CheckStore(ctx context.Context, storePath string) (*StoreCheck, error) {
	if storePath == "" {
		storePath = store.DefaultPath
	}
	found, err := store.CheckReadOnly(ctx, storePath)
	if err != nil {
		return nil, err
	}
	out := &StoreCheck{Exists: found.Exists, Version: found.Version, Current: found.Current, WouldMigrate: found.WouldMigrate}
	for _, entry := range found.InterruptedLegacy {
		out.InterruptedLegacy = append(out.InterruptedLegacy, InterruptedTransaction{TransactionID: entry.TransactionID, Host: entry.Host})
	}
	return out, nil
}
