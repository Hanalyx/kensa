package handler

import (
	"errors"
	"sync"

	"github.com/Hanalyx/kensa/api"
)

// ErrNotRestorable is wrapped by a restorability refusal: the host's prior
// state is one the mechanism's rollback cannot bring it back to, so the
// change is refused before it is made.
var ErrNotRestorable = errors.New("refused before any change: a rollback could not restore the prior state")

// RestorabilityCheck reports why a captured pre-state is one its
// mechanism's rollback cannot bring the host back to, or nil when it can.
// It reads only the pre-state, so it judges a capture made by a local
// handler and one made by the agent alike.
type RestorabilityCheck func(pre *api.PreState) error

var (
	restorabilityMu sync.RWMutex
	restorability   = map[string]RestorabilityCheck{}
)

// RegisterRestorability records check for mechanism. A mechanism without
// one is restorable from any pre-state it captures.
func RegisterRestorability(mechanism string, check RestorabilityCheck) {
	restorabilityMu.Lock()
	defer restorabilityMu.Unlock()
	restorability[mechanism] = check
}

// Restorable runs the check registered for pre's mechanism. The engine
// calls it once, on the capture made before any change, so a transaction
// whose prior state no rollback can restore is refused before mutation. It
// is never called on a read-back: a read-back records the state the host is
// in, whatever it is.
func Restorable(pre *api.PreState) error {
	restorabilityMu.RLock()
	check := restorability[pre.Mechanism]
	restorabilityMu.RUnlock()
	if check == nil {
		return nil
	}
	return check(pre)
}

// unrestorable is an Apply refusal for a prior state the rollback could not
// restore, found only by asking the host before the change.
type unrestorable struct{ reason string }

func (e *unrestorable) Error() string {
	return e.reason + ", so a rollback could not restore it: " + api.ErrRefused.Error()
}

// Is matches both ErrNotRestorable and api.ErrRefused.
func (e *unrestorable) Is(target error) bool {
	return target == ErrNotRestorable || target == api.ErrRefused
}

// RefuseUnrestorable returns the error an Apply returns, before it changes
// anything, when the host shows that the step's rollback could not restore
// the captured state. It wraps both ErrNotRestorable and api.ErrRefused, and
// its text ends as api.ErrRefused documents, so the engine records reason as
// the refusal.
func RefuseUnrestorable(reason string) error { return &unrestorable{reason: reason} }
