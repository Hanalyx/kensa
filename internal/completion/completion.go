// Package completion records transaction-local transport acknowledgments.
// An observation belongs to one handler invocation, never a shared connection.
package completion

import (
	"context"
	"errors"
	"sync"
)

// ErrConnectionLost is the error for a call that got no answer from the host:
// whether the command ran, and what it returned, is unknown. Callers fail
// closed on it and never read it as the command's result. Kensa's SSH
// transport wraps it for every Run without an answer: an ssh exit of 255,
// ssh ended by a signal, a closed transport, a client that did not start,
// a client with no exit status, and a caller's deadline or cancellation
// (see the transport's Run). Kensa's check recorder produces it for a call
// that returned neither a result nor an error. A transport that wraps it names the cause it saw,
// such as an exit status or a signal, in its wrapping error.
var ErrConnectionLost = errors.New("no answer: whether the command ran, and what it returned, is unknown")

type scopeKey struct{}
type callbackKey struct{}
type restorationKey struct{}

type scope struct {
	mu        sync.Mutex
	ack       bool
	problem   error
	closed    bool
	onUnknown func(error)
	started   int
	refused   int
	// restoring is an observation begun for a rollback or compensation
	// call, the only kind in which a refusal before sending is not sent.
	restoring bool
}

// WithUnknownHandler installs the transaction's detection-time recording hook.
func WithUnknownHandler(ctx context.Context, f func(error)) context.Context {
	return context.WithValue(ctx, callbackKey{}, f)
}

// ForRestoration marks ctx so that an observation begun in it is a
// rollback or compensation call's. Only there does NotSent record a call
// as not sent; elsewhere, such as in Apply, a refused call stays unknown,
// as it always was.
func ForRestoration(ctx context.Context) context.Context {
	return context.WithValue(ctx, restorationKey{}, true)
}

// Begin starts one observation. Finish freezes its latched result; a late
// transport return cannot change a verdict already handed to the caller.
func Begin(ctx context.Context) (context.Context, func() (bool, error)) {
	f, _ := ctx.Value(callbackKey{}).(func(error))
	restoring, _ := ctx.Value(restorationKey{}).(bool)
	s := &scope{onUnknown: f, restoring: restoring}
	return context.WithValue(ctx, scopeKey{}, s), func() (bool, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.closed = true
		return s.ack, s.problem
	}
}

// Acknowledge records a completed command or validated response. It does not
// clear uncertainty from an earlier command in the same invocation.
func Acknowledge(ctx context.Context) {
	if s, ok := ctx.Value(scopeKey{}).(*scope); ok {
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.closed {
			s.ack = true
			s.started++
		}
	}
}

// Unknown latches lost completion and invokes the detection hook once.
func Unknown(ctx context.Context, err error) {
	if err == nil {
		err = errors.New("transport completion is unknown")
	}
	s, ok := ctx.Value(scopeKey{}).(*scope)
	if !ok {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	first := s.problem == nil
	s.problem = errors.Join(s.problem, err)
	s.started++
	f := s.onUnknown
	s.mu.Unlock()
	if first && f != nil {
		f(err)
	}
}

// NotSent records a call the transport refused before any byte of it left
// the controller: no process started and no frame was written. In a
// rollback or compensation observation (ForRestoration) it latches nothing
// unknown and does not run the detection hook, since the refused call adds
// no uncertainty about the host. In any other observation it is Unknown
// with err, so a step whose Apply was refused partway stays pending.
func NotSent(ctx context.Context, err error) {
	s, ok := ctx.Value(scopeKey{}).(*scope)
	if !ok {
		return
	}
	s.mu.Lock()
	if !s.restoring {
		s.mu.Unlock()
		Unknown(ctx, err)
		return
	}
	defer s.mu.Unlock()
	if !s.closed {
		s.refused++
	}
}

// Calls reports how many calls of the observation in ctx started (each
// acknowledged or unknown) and how many were refused before they were
// sent. observed is false when ctx carries no observation. Read it after
// the observation's finish, when the counts no longer change.
func Calls(ctx context.Context) (started, refused int, observed bool) {
	s, ok := ctx.Value(scopeKey{}).(*scope)
	if !ok {
		return 0, 0, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.started, s.refused, true
}
