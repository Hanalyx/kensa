package engine

import (
	"context"
	"sync"

	"github.com/Hanalyx/kensa/api"
)

// hostLocks owns the per-host locks that satisfy engine-transaction
// spec C-05: concurrent invocations against the same host serialize;
// concurrent invocations against different hosts proceed in parallel.
//
// Each lock is a one-slot channel rather than a sync.Mutex so a waiter can
// give up when its context ends (target-identity C-09).
type hostLocks struct {
	mu    sync.Mutex
	locks map[string]chan struct{}
}

func newHostLocks() *hostLocks {
	return &hostLocks{locks: make(map[string]chan struct{})}
}

// acquire returns a release function for hostID's lock. When
// nonBlocking is true and the lock is held, acquire returns
// [api.ErrHostBusy] instead of waiting. A blocking acquire waits without
// a deadline, as Run always has.
func (h *hostLocks) acquire(hostID string, nonBlocking bool) (release func(), err error) {
	slot := h.slotFor(hostID)
	if nonBlocking {
		select {
		case slot <- struct{}{}:
			return func() { <-slot }, nil
		default:
			return nil, api.ErrHostBusy
		}
	}
	slot <- struct{}{}
	return func() { <-slot }, nil
}

// acquireContext waits for hostID's lock until ctx ends. It returns the
// context's error, without the lock, when ctx ends first.
func (h *hostLocks) acquireContext(ctx context.Context, hostID string) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	slot := h.slotFor(hostID)
	select {
	case slot <- struct{}{}:
		return func() { <-slot }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// slotFor returns the (possibly newly created) lock for hostID.
func (h *hostLocks) slotFor(hostID string) chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	slot, ok := h.locks[hostID]
	if !ok {
		slot = make(chan struct{}, 1)
		h.locks[hostID] = slot
	}
	return slot
}
