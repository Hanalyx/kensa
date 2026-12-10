package api

import (
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// ErrNotYetImplemented signals that an [api] method's engine-side
// implementation has not yet landed. Method signatures are stable from
// commit 1; bodies fill in progressively. Consumers should treat this error
// as transient and retry once the feature ships.
var ErrNotYetImplemented = errors.New("kensa: not yet implemented")

// ErrHostBusy signals that a non-blocking operation found a key of the
// target host's per-host lock held. Returned only when the caller passed
// [WithNonBlocking]; otherwise the engine waits for the lock.
var ErrHostBusy = errors.New("kensa: host has an in-flight transaction")

// ErrRecoverActive signals that a live mutation could not proceed because a
// `kensa recover` holds the exclusive recover lock on the same store. Like
// [ErrHostBusy] it is TRANSIENT — retry once the recovery finishes. Returned by
// the engine only when it was constructed with the recover-lock fence (the
// Default* constructors wire it); a bare engine has no store path to fence on.
// The fence stops a recover from compensating a transaction the engine is
// mid-flight on, which would roll back a change that is still being applied.
var ErrRecoverActive = errors.New("kensa: store is being recovered by another process")

// ErrSchedulerUnavailable signals that the engine refused to execute a
// control-channel-sensitive transaction because the target host has
// neither at(1) nor systemd-run(1) available to arm a deadman timer.
// Atomicity cannot be honored without one of them, so the engine
// fails closed.
var ErrSchedulerUnavailable = errors.New("kensa: no scheduler available for deadman timer")

// ErrCaptureIncomplete signals that a capture handler could not record
// sufficient pre-state to guarantee a clean rollback. The engine aborts
// the transaction before any apply step runs.
var ErrCaptureIncomplete = errors.New("kensa: capture handler could not record complete pre-state")

// ErrRefused marks a handler's decision not to change the host. A handler
// returns an error wrapping it from Apply only on a path that has made no
// change on the host in that call, written as
// fmt.Errorf("<reason>: %w", ErrRefused). The engine records <reason> as
// the step's Detail, and when the step is the transaction's first, ends the
// transaction [StatusRefused] (see there for the conditions).
var ErrRefused = errors.New("refused before any change")

// ErrNoActiveDeadman signals that [DeadmanControl.CancelDeadman] was
// invoked for a transaction with no armed timer.
var ErrNoActiveDeadman = errors.New("kensa: no active deadman timer for transaction")

// PlanStaleError is returned by [Executor.Execute] when the host's state
// has diverged from the plan's captured pre-state since planning. The
// step-level fields let UIs report which mechanism's pre-state changed
// and why a re-plan is required, rather than a generic staleness signal.
type PlanStaleError struct {
	// PlanID is the [Plan.ID] of the stale plan.
	PlanID uuid.UUID
	// StaleStepIndex is the [StepPreview.Index] whose pre-state diverged.
	StaleStepIndex int
	// Mechanism is the [Handler.Name] of the diverged step.
	Mechanism string
	// Field names the specific pre-state field that diverged
	// (for example, "content", "mode", "value").
	Field string
	// Expected is the value the plan captured at planning time.
	Expected interface{}
	// Actual is the value present on the host at execution time.
	Actual interface{}
	// Message is an optional human-readable summary; if empty,
	// [PlanStaleError.Error] composes one from the structured fields.
	Message string
}

// Error reports the staleness condition. If [PlanStaleError.Message] is
// set it is returned verbatim; otherwise a short summary is composed
// from the structured fields.
func (e *PlanStaleError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("kensa: plan stale at step %d (%s.%s): expected %v, got %v",
		e.StaleStepIndex, e.Mechanism, e.Field, e.Expected, e.Actual)
}

// ErrHostHeld is the errors.Is target of every refusal of work because the
// host is held: another transaction on it is unfinished, retained deadman
// work or a restoration gate is recorded on it, a control-channel run
// names no host to record its deadman under, or the store could not be read
// to tell. It is returned on [TransactionResult.Error] (with status
// errored) and by [Kensa.Rollback]. A refusal to roll back under a newer
// transaction is about order, not a hold, and is not one of them.
//
// Use errors.As with a *[HostHeldError] for the kind and the holders.
var ErrHostHeld = errors.New("kensa: the host is held")

// HoldKind says why a host is held. New kinds may be added.
type HoldKind string

const (
	// HoldUnfinished: another transaction on the host is unfinished. Its
	// outcome is not recorded, its completion is unknown, or it has steps
	// still to restore. A rollback of a transaction whose remote
	// quiescence is unknown is refused with this kind too, naming that
	// transaction as the holder: its recover acknowledgment releases it.
	HoldUnfinished HoldKind = "unfinished"
	// HoldRetainedDeadman: deadman legs or a restoration gate of a
	// transaction on the host are recorded and not confirmed gone.
	HoldRetainedDeadman HoldKind = "retained_deadman"
	// HoldMissingArmHost: a control-channel transaction names no host, so
	// its deadman could not be recorded under one. The caller sets the
	// host.
	HoldMissingArmHost HoldKind = "missing_arm_host"
	// HoldCheckFailed: the store could not be read to tell whether the
	// host is held, so the work is refused as if it were. Unwrapping the
	// refusal reaches the store error; retrying may succeed.
	HoldCheckFailed HoldKind = "check_failed"
)

// HostHolder is a transaction that holds the host.
type HostHolder struct {
	// TransactionID is the holding transaction.
	TransactionID uuid.UUID
	// Host is the host the holding transaction recorded.
	Host string
	// HostUUID is the [HostConfig.HostUUID] the holding transaction
	// recorded, or empty. A holder recorded under another host name holds
	// this one because it recorded the same HostUUID.
	HostUUID string
}

// HostHeldError describes a refusal because the host is held. It is reached
// with errors.As from [TransactionResult.Error] or from a rollback's error,
// and errors.Is(err, [ErrHostHeld]) holds for it.
type HostHeldError struct {
	// Kind says why the host is held.
	Kind HoldKind
	// Holders are the transactions that hold the host, newest first. It is
	// empty for [HoldMissingArmHost] and [HoldCheckFailed].
	Holders []HostHolder
	// Detail is the refusal's text, unchanged: it names each holder and
	// the command that finishes or releases it.
	Detail string
	// Cause is the store error for [HoldCheckFailed], and nil otherwise.
	Cause error
}

// Error returns [HostHeldError.Detail].
func (e *HostHeldError) Error() string { return e.Detail }

// Is reports whether target is [ErrHostHeld].
func (e *HostHeldError) Is(target error) bool { return target == ErrHostHeld }

// Unwrap returns [HostHeldError.Cause].
func (e *HostHeldError) Unwrap() error { return e.Cause }
