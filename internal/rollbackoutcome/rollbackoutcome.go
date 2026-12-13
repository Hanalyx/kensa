// Package rollbackoutcome names what became of one rollback step, and
// carries the classes of one rollback's steps from the engine to its
// caller through the ctx, without a field in api/.
package rollbackoutcome

import (
	"context"
	"sync"
)

// Class is what became of one step's inverse.
type Class string

// The classes, from the best outcome to the worst.
const (
	// Restored: the inverse ran and the step is back to its pre-state.
	Restored Class = "restored"
	// RuntimePending: the handler restored the files the change wrote;
	// only running state is left.
	RuntimePending Class = "runtime_pending"
	// Partial: the inverse ran and some state on disk was not restored.
	Partial Class = "partial"
	// NotSent: no byte of the inverse left the controller: the transport
	// refused its calls before sending them, or no inverse could be called.
	NotSent Class = "not_sent"
	// Failed: the inverse ran, answered, and did not restore.
	Failed Class = "failed"
	// Unknown: a command of the inverse was sent and its answer was lost.
	Unknown Class = "unknown"
)

var rank = map[Class]int{Restored: 0, RuntimePending: 1, Partial: 2, NotSent: 3, Failed: 4, Unknown: 5}

// Worst returns the class that outranks the others: unknown, failed,
// not sent, partial, runtime pending, restored. An unrecognized class
// outranks every known one. No classes give Restored.
func Worst(classes ...Class) Class {
	worst := Restored
	for _, c := range classes {
		r, known := rank[c]
		if !known {
			return c
		}
		if r > rank[worst] {
			worst = c
		}
	}
	return worst
}

// Words says the class to an operator.
func (c Class) Words() string {
	switch c {
	case Restored:
		return "restored"
	case RuntimePending:
		return "files restored, running state pending"
	case Partial:
		return "partly restored"
	case NotSent:
		return "not sent; nothing of its rollback reached the host"
	case Failed:
		return "ran and did not restore"
	case Unknown:
		return "completion unknown; whether it was restored is not known"
	}
	return string(c)
}

// Step is what became of one step's inverse.
type Step struct {
	Index     int
	Mechanism string
	Class     Class
	Detail    string
}

type reportKey struct{}

// Report collects the steps of the rollbacks run under one ctx.
type Report struct {
	mu            sync.Mutex
	steps         []Step
	resolutionErr error
}

// Begin returns a ctx that collects the steps of the rollbacks run under
// it, and the report they are collected in.
func Begin(ctx context.Context) (context.Context, *Report) {
	r := &Report{}
	return context.WithValue(ctx, reportKey{}, r), r
}

// Record adds steps to the report ctx carries. Without one it does
// nothing.
func Record(ctx context.Context, steps ...Step) {
	if r, ok := ctx.Value(reportKey{}).(*Report); ok {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.steps = append(r.steps, steps...)
	}
}

// Steps returns the steps recorded so far, in the order they ran.
func (r *Report) Steps() []Step {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Step(nil), r.steps...)
}

// RecordResolutionError reports a failed safety read after the inverse.
// The caller must distinguish this from an inverse known to be incomplete.
func RecordResolutionError(ctx context.Context, err error) {
	if r, ok := ctx.Value(reportKey{}).(*Report); ok {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.resolutionErr = err
	}
}

// ResolutionError returns the error reading back the rollback safety record.
func (r *Report) ResolutionError() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.resolutionErr
}
