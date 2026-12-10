// Package restoration records, for one rollback handler invocation, what
// the handler established about the step's state on disk when it reports a
// partial restore. The engine reads it to decide whether a partial leaves
// only running state (runtime residue) or may leave state on disk
// unrestored. A handler that records nothing is read as the second.
package restoration

import (
	"context"
	"sync"
)

type scopeKey struct{}

type scope struct {
	mu      sync.Mutex
	running bool
	kept    bool
	outputs bool
	closed  bool
}

// Begin starts one invocation's record. Its function reports whether the
// handler said only running state is left: it called RunningStateOnly and
// neither DiskNotRestored nor OutputsKept. The first call of the function
// freezes the record; a mark made after it is ignored.
func Begin(ctx context.Context) (context.Context, func() bool) {
	s := &scope{}
	return context.WithValue(ctx, scopeKey{}, s), func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.closed = true
		return s.running && !s.kept && !s.outputs
	}
}

// KeptOutputsOnly reports whether the record in ctx, once frozen by
// Begin's function, says the only state on disk left unrestored is files
// derived from the step's own file that the handler names as they are: it
// called OutputsKept and never DiskNotRestored. It is false for a record
// not yet frozen, and without a record.
func KeptOutputsOnly(ctx context.Context) bool {
	s, _ := ctx.Value(scopeKey{}).(*scope)
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed && s.outputs && !s.kept
}

// RunningStateOnly records that the step's state on disk is restored and
// only running state, or files the system rebuilds from the restored ones
// at boot, is left. A handler calls it where it reports such a partial.
func RunningStateOnly(ctx context.Context) { mark(ctx, func(s *scope) { s.running = true }) }

// DiskNotRestored records that state on disk may be left unrestored. It
// outranks RunningStateOnly, whichever came first.
func DiskNotRestored(ctx context.Context) { mark(ctx, func(s *scope) { s.kept = true }) }

// OutputsKept records that files the system derives from the step's file
// (the augenrules outputs) were left other than as captured, in content,
// presence, mode, owner or label, after the handler's own restore
// finished, and that the handler's detail names each as it is. It outranks RunningStateOnly, as
// DiskNotRestored does; only it lets an operator accept the partial.
func OutputsKept(ctx context.Context) { mark(ctx, func(s *scope) { s.outputs = true }) }

func mark(ctx context.Context, set func(*scope)) {
	s, _ := ctx.Value(scopeKey{}).(*scope)
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		set(s)
	}
}
