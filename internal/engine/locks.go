package engine

import (
	"context"
	"slices"
	"sync"

	"github.com/Hanalyx/kensa/api"
)

// hostLocks owns the per-host locks that satisfy engine-transaction
// spec C-05: concurrent invocations against the same host serialize;
// concurrent invocations against different hosts proceed in parallel.
//
// A call holds one lock per key of its host (see [lockKeys]): each host
// name and each non-empty host id. Two calls that share any key serialize,
// so work under two names with one host id does. Every call takes its keys
// in sorted order and waits for at most one key at a time while holding
// only keys that sort before it, so two calls cannot each hold a key the
// other waits for. No engine method takes these locks while it holds them.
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

// acquire returns a release function for every lock of keys. When
// nonBlocking is true and any of them is held, acquire releases the ones
// it took and returns [api.ErrHostBusy] instead of waiting. A blocking
// acquire waits without a deadline, as Run always has.
func (h *hostLocks) acquire(keys []string, nonBlocking bool) (release func(), err error) {
	slots := h.slotsFor(keys)
	taken := make([]chan struct{}, 0, len(slots))
	for _, slot := range slots {
		if nonBlocking {
			select {
			case slot <- struct{}{}:
			default:
				releaseSlots(taken)
				return nil, api.ErrHostBusy
			}
		} else {
			slot <- struct{}{}
		}
		taken = append(taken, slot)
	}
	return func() { releaseSlots(taken) }, nil
}

// acquireContext waits for every lock of keys until ctx ends. When ctx ends
// first it releases the ones it took and returns the context's error.
func (h *hostLocks) acquireContext(ctx context.Context, keys []string) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	slots := h.slotsFor(keys)
	taken := make([]chan struct{}, 0, len(slots))
	for _, slot := range slots {
		select {
		case slot <- struct{}{}:
			taken = append(taken, slot)
		case <-ctx.Done():
			releaseSlots(taken)
			return nil, ctx.Err()
		}
	}
	return func() { releaseSlots(taken) }, nil
}

// slotsFor returns the (possibly newly created) lock of each distinct key,
// in sorted key order.
func (h *hostLocks) slotsFor(keys []string) []chan struct{} {
	sorted := slices.Clone(keys)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	h.mu.Lock()
	defer h.mu.Unlock()
	slots := make([]chan struct{}, 0, len(sorted))
	for _, k := range sorted {
		slot, ok := h.locks[k]
		if !ok {
			slot = make(chan struct{}, 1)
			h.locks[k] = slot
		}
		slots = append(slots, slot)
	}
	return slots
}

// releaseSlots releases taken in reverse order.
func releaseSlots(taken []chan struct{}) {
	for i := len(taken) - 1; i >= 0; i-- {
		<-taken[i]
	}
}
