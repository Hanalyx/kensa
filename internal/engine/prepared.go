package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/prestatecheck"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/internal/targetid"
)

// prepare writes the PREPARE with the target identity the PREPARE probe
// observed (nil when the target cannot hold one). On a store with the
// admission gate it is refused, writing nothing, while another transaction
// is unfinished on any of keys, unless that transaction's gate clearance
// admits the identity this PREPARE records; the check and the write are one
// step under the store's write lock, so two processes on one store cannot
// both be admitted. The probe has already run by then, so every refusal from here
// says the instance marker may have been written.
//
// A pre-state holding text that is not valid UTF-8 is refused before
// anything else is written or armed: the store would keep it altered and a
// rollback from the log would write the altered bytes (C-24). Run and
// ExecutePlan refuse it before the probe; this check and the store's own
// stay as a second barrier.
func (e *Engine) prepare(ctx context.Context, txn *api.Transaction, pre []api.PreState, keys store.HostKeys, identity *api.TargetIdentity) error {
	if err := prestatecheck.PreStates(pre); err != nil {
		return fmt.Errorf("refused: %w; %s", err, afterProbe)
	}
	entry := api.JournalEntry{TxnID: txn.ID, HostID: txn.HostID, RuleID: txn.RuleID, Transactional: txn.Transactional, Phase: "prepared", Cursor: -1, Intent: txn.Steps, CreatedAt: time.Now().UTC(), TargetIdentity: identity, HostUUID: txn.HostUUID}
	if as, ok := e.store.(interface {
		PrepareAdmitted(context.Context, api.JournalEntry, []api.PreState, store.HostKeys) error
	}); ok {
		err := as.PrepareAdmitted(ctx, entry, pre, keys)
		var unfinished *store.UnfinishedError
		if errors.As(err, &unfinished) {
			return e.describeUnfinished(ctx, unfinished.Unfinished, admissionAfterProbe, identity)
		}
		// The check's read failed: refused as at admission, as a hold whose
		// check failed, unless the caller was canceled.
		var check *store.AdmissionCheckError
		if errors.As(err, &check) && ctx.Err() == nil {
			return &UnfinishedTransactionError{msg: fmt.Sprintf("could not check the host for unfinished transactions, so %s: %v%s", admissionAfterProbe, check.Err, readFault(check.Err)), cause: check.Err, kind: api.HoldCheckFailed}
		}
		return afterProbeErr(err)
	}
	if js, ok := e.store.(JournalStore); ok {
		return afterProbeErr(js.PrepareTransaction(ctx, entry, pre))
	}
	return afterProbeErr(e.store.PersistPreStates(ctx, txn.ID, pre))
}

// refuseUnstorable refuses a pre-state bundle holding text that is not valid
// UTF-8, which the transaction log cannot keep byte for byte. It checks
// nothing else: a value JSON cannot encode is refused by the store. The error
// names the step, the mechanism and the Data key path, never the bytes.
func refuseUnstorable(pre []api.PreState) error {
	if err := prestatecheck.PreStates(pre); err != nil {
		return fmt.Errorf("refused before any change: %w", err)
	}
	return nil
}

// admissionConsequence is what an unfinished transaction refuses for new
// work on its host, found by the read that runs before any command is sent.
const admissionConsequence = "no new work starts on the host until it is finished; nothing was changed"

// afterProbe is what a refusal inside PREPARE leaves on the host: the
// identity probe has run, and nothing else.
const afterProbe = "no change was applied, and only Kensa's instance marker (" + targetid.MarkerPath + ") may have been created"

// afterProbeErr adds afterProbe to a PREPARE write that failed.
func afterProbeErr(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w; %s", err, afterProbe)
}

// admissionAfterProbe is the same refusal from the check inside PREPARE,
// which runs after the PREPARE identity probe: by then the probe may have
// created the instance marker, and nothing else was changed.
const admissionAfterProbe = "no new work starts on the host until it is finished; no change was applied, and only Kensa's instance marker (" + targetid.MarkerPath + ") may have been created"

// prepareTargetIdentity runs the PREPARE identity probe over the
// transaction's own transport, after the admission reads and before the
// journal write (target-identity C-02). It returns a nil identity, without
// error, when the target answered but cannot hold one; the transaction then
// proceeds and records none, and a later compensation refuses it as
// unverified unless an operator accepts the target. A probe with no usable
// answer is an error, so the transaction ends before the journal write and
// before any change is applied.
func (e *Engine) prepareTargetIdentity(ctx context.Context, tr api.Transport) (*api.TargetIdentity, error) {
	outcome, identity, err := targetid.Probe(ctx, tr, true)
	switch outcome {
	case targetid.Observed:
		if err := e.checkBoundTarget(identity); err != nil {
			return nil, err
		}
		return identity, nil
	case targetid.CannotHold:
		if e.boundTarget != nil {
			// No identity is recorded, so the binding reads the machine
			// parts again, read-only.
			_, seen, _ := targetid.Probe(ctx, tr, false)
			if err := e.checkBoundTarget(seen); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}
	if err == nil {
		err = errors.New("no usable result")
	}
	return nil, fmt.Errorf("target identity unknown before PREPARE, so no change was applied; the probe may have created Kensa's instance marker (%s): %w", targetid.MarkerPath, err)
}

// checkBoundTarget refuses a PREPARE observation that is not the machine
// WithTargetBinding names. See WithTargetBinding.
func (e *Engine) checkBoundTarget(seen *api.TargetIdentity) error {
	b := e.boundTarget
	if b == nil {
		return nil
	}
	same := false
	if b.InstanceID != "" {
		same = targetid.SameMachine(b, seen)
	} else {
		same = seen != nil && b.MachineID != "" && b.HostKeysSHA256 != "" && !b.HostKeysUnreadable && !seen.HostKeysUnreadable &&
			seen.MachineID == b.MachineID && seen.HostKeysSHA256 == b.HostKeysSHA256
	}
	if same {
		return nil
	}
	return fmt.Errorf("the transaction connection reached a different machine from the one the agent was bound to (bound: %s; this connection: %s), so no change was applied; only Kensa's instance marker (%s) may have been created; the name or address reaches more than one machine (DNS, NAT, a load balancer or a reassigned address); make it reach one machine, then rerun", targetid.Describe(b), targetid.Describe(seen), targetid.MarkerPath)
}

// errMissingArmHost refuses an arm with no host identity: its record could
// not be matched to the host it guards.
var errMissingArmHost error = missingArmHostError{}

// missingArmHostError is the type of errMissingArmHost: a hold refusal
// ([api.HoldMissingArmHost]) the caller clears by setting the host.
type missingArmHostError struct{}

func (missingArmHostError) Error() string {
	return "control-channel transaction requires a non-empty host identity before deadman arm"
}

// Is reports that the refusal is a hold ([api.ErrHostHeld]).
func (missingArmHostError) Is(target error) bool { return target == api.ErrHostHeld }

// As sets an *[api.HostHeldError] target to a missing-arm-host hold.
func (e missingArmHostError) As(target any) bool {
	return heldAs(api.HoldMissingArmHost, nil, e.Error(), nil, target)
}

// refusesEmptyHost reports whether a transaction with no host identity is
// refused: when it arms, and also when the static mechanism set says it
// would, whatever its own arm flag says. A host-less transaction cannot be
// matched to the host it changes.
func (e *Engine) refusesEmptyHost(txn *api.Transaction, arm bool) bool {
	return arm || shouldArmDeadman(txn, e.registry)
}

// executePrepared is shared by Run and ExecutePlan after their admission and
// freshness checks and durable PREPARE. The final decision precedes recording;
// cancellation while recording cannot turn a committed host into a rollback.
func (e *Engine) executePrepared(ctx context.Context, tr api.Transport, txn *api.Transaction, start time.Time, pre []api.PreState, arm bool, identity *api.TargetIdentity) *api.TransactionResult {
	x := executionOf(ctx)
	if err := ctx.Err(); err != nil {
		return e.errored(ctx, txn, start, api.PhaseCapture, err)
	}
	clearRecordedDeadman := func() error {
		rs, ok := e.store.(retainedDeadmanStore)
		if !ok {
			return fmt.Errorf("store cannot clear a durable deadman record")
		}
		pc, done := safetyContext(ctx)
		err := rs.ClearDeadman(pc, txn.ID)
		done()
		if err == nil {
			x.clearDeadman()
		}
		return err
	}
	// clearConfirmed clears the record of a cancel that was confirmed. When
	// the clear fails, the record is kept unresolved for acknowledgment, and
	// the change is not reverted for it: no timer remains to do that.
	clearConfirmed := func() error {
		err := clearRecordedDeadman()
		if err != nil {
			x.mu.Lock()
			x.uncleared = true
			x.mu.Unlock()
		}
		return err
	}
	// clearNoTimer clears the record where no timer can fire: before any
	// arm, after a scheduler refused before scheduling, or after an arm that
	// set no timer. When the clear fails, the row is still written resolved
	// with no legs, since no leg could revert anything.
	clearNoTimer := func() error {
		err := clearRecordedDeadman()
		if err != nil {
			x.clearDeadman()
			x.mu.Lock()
			x.noTimer = true
			x.mu.Unlock()
		}
		return err
	}
	armed := false
	if e.refusesEmptyHost(txn, arm) && txn.HostID == "" {
		// The same value the callers check decides this refusal, before
		// anything is recorded or armed.
		return e.errored(ctx, txn, start, api.PhaseCapture, errMissingArmHost)
	}
	// An agent leg lives in the agent process's memory and recovery cannot
	// cancel it; only a later boot shows it can no longer fire. Its arm
	// records the target's boot id, and without one nothing is armed or
	// changed.
	bootID := ""
	if arm && e.agentClient != nil {
		id, err := targetid.ReadBootID(ctx, tr)
		if err != nil {
			return e.errored(ctx, txn, start, api.PhaseCapture, fmt.Errorf("agent mode: %w, so the agent's deadman legs could not later be shown unable to fire; nothing was armed and no change was applied", err))
		}
		bootID = id
	}
	if arm {
		// The controller can die after the remote scheduler accepts a timer but
		// before its reply is recorded. A durable arming sentinel closes that
		// gap. Successful/unconfirmed Arm replaces it with concrete leg IDs;
		// confirmed no-arm and inert Arm clear it before host mutation.
		// An agent arm's timer would live in the agent process, so its
		// sentinel is held like an agent leg, with the boot id. The kind
		// follows the armer that was handed the agent client: an armer
		// that was not arms over the shell.
		sentinel := store.DeadmanLeg{Scheduler: "arming", JobID: txn.ID.String()}
		if e.agentArms {
			sentinel = store.DeadmanLeg{Scheduler: store.AgentArmingScheduler, JobID: txn.ID.String(), BootID: bootID}
		}
		x.setDeadman(store.RetainedDeadman{
			TransactionID: txn.ID,
			Legs:          []store.DeadmanLeg{sentinel},
		})
		pc, done := safetyContext(ctx)
		preArmErr := x.persistDeadman(pc)
		done()
		if preArmErr != nil {
			clearErr := clearNoTimer()
			return e.errored(ctx, txn, start, api.PhaseCapture, errors.Join(preArmErr, clearErr))
		}
		armCtx, finishArm := ownedPhase(ctx, cancelBudget)
		_, fire, err := e.deadman.Arm(armCtx, tr, txn.ID, pre)
		armErr := armCtx.Err()
		finishArm()
		unsafe := armErr != nil
		var unsafeArm interface{ UnconfirmedDeadman() bool }
		unsafe = unsafe || (errors.As(err, &unsafeArm) && unsafeArm.UnconfirmedDeadman())
		state, known := e.armState(txn.ID, fire, unsafe || err == nil)
		for i := range state.Legs {
			if state.Legs[i].Scheduler == "agent" {
				state.Legs[i].BootID = bootID
			}
		}
		if unsafe && known && len(state.Legs) == 0 {
			// An unconfirmed arm may have set a timer its state does not
			// name. It is recorded by transaction, and never cleared as an
			// arm that set none.
			state.Legs = []store.DeadmanLeg{{Scheduler: "opaque", JobID: txn.ID.String()}}
		}
		if err != nil && !unsafe {
			clearErr := clearNoTimer()
			return e.errored(ctx, txn, start, api.PhaseCapture, errors.Join(err, clearErr))
		}
		if known && len(state.Legs) == 0 {
			if clearErr := clearNoTimer(); clearErr != nil {
				return e.errored(ctx, txn, start, api.PhaseCapture, clearErr)
			}
		} else if known {
			x.setDeadman(state)
			persistCtx, persistDone := safetyContext(ctx)
			persistErr := x.persistDeadman(persistCtx)
			persistDone()
			if persistErr != nil {
				// The host is still unmutated. Confirm cancellation before
				// returning; if that cannot be proved, retain the same record
				// through the independent safety write.
				owned, finish := ownedPhase(ctx, cancelBudget)
				cancelErr := e.deadman.Cancel(owned, tr, txn.ID)
				finish()
				if cancelErr == nil {
					cancelErr = clearConfirmed()
				} else {
					x.retainTimer(pre, cancelErr)
				}
				return e.errored(ctx, txn, start, api.PhaseCapture, errors.Join(persistErr, cancelErr))
			}
			armed = true
		}
		if err != nil {
			x.retainTimer(pre, fmt.Errorf("timer arm cleanup not confirmed: %w", err))
			return e.errored(ctx, txn, start, api.PhaseCapture, err)
		}
		// A real inert armer has no durable legs, but its in-memory job still
		// needs the normal confirmed-cancel cleanup on the commit path.
		armed = true
	}
	// cancelDeadman reports whether the host-side cancel was confirmed, and
	// any error, including a failed clear of the record after a confirmed
	// cancel.
	cancelDeadman := func() (bool, error) {
		if !armed {
			return true, nil
		}
		owned, done := ownedPhase(ctx, cancelBudget)
		defer done()
		err := e.deadman.Cancel(owned, tr, txn.ID)
		x.issue(err)
		if err != nil {
			x.retainTimer(pre, err)
			return false, err
		}
		// The host-side cancel is confirmed even if clearing the local durable
		// record fails. Do not issue a second cancel against a finished leg;
		// keep the record fail-closed for explicit acknowledgment instead.
		armed = false
		err = clearConfirmed()
		x.issue(err)
		return true, err
	}
	if armed {
		// With a store that implements PrepareAdmitted (every shipped path:
		// the CLI and pkg/kensa both use *store.SQLite), every PREPARE, armed
		// or not, was admitted under the store's write lock, so no other
		// transaction on these host names is unfinished here, except one
		// whose gate clearance admitted this run on a replacement machine;
		// that one stays unfinished, and this check passes it too, for the
		// identity the clearance admits. This check after the arm remains
		// as a defense for a store written without the rule: a contender
		// that sees another live record refuses before its first Apply, and
		// two such contenders may both refuse.
		if err := e.retainedDeadmanRefusal(ctx, gateKeys(tr, txn.HostID, txn.HostUUID), txn.ID, identity); err != nil {
			_, cancelErr := cancelDeadman()
			return e.errored(ctx, txn, start, api.PhaseCapture, errors.Join(err, cancelErr))
		}
	}
	steps, ok := e.apply(ctx, tr, txn, pre)
	faultExitAfterApply()
	e.publishPhaseCompleted(ctx, txn, api.PhaseApply, ok, time.Since(start))
	e.emitter.EmitPhase(txn.ID.String(), "apply", ok)
	var validators []api.ValidatorResult
	rechecked := recheckNotRun
	staged := ok && anyStaged(steps)
	if ok && !staged {
		var lost error
		validators, ok, rechecked, lost = e.validate(ctx, tr, txn)
		if lost != nil && armed {
			// The re-check got no answer: nothing shows the change left the
			// host reachable and correct. Record completion unknown, so a
			// deadman with a durable leg stays armed whatever the inline
			// rollback below achieves. An inert arm has no leg to keep; the
			// retain block below cancels it.
			x.retainTimer(pre, fmt.Errorf("post-apply re-check got no answer: %w", lost))
		}
		e.publishPhaseCompleted(ctx, txn, api.PhaseValidate, ok, time.Since(start))
		e.emitter.EmitPhase(txn.ID.String(), "validate", ok)
	}
	// Stop admission/commit on cancellation; an in-flight step has already
	// completed or become unknown. Do not return ctx.Err on the runner lane.
	ok = ok && ctx.Err() == nil && !x.unknown()
	if ok {
		// A confirmed cancel keeps the change even when its record cannot be
		// cleared: the error is reported and the record stays unresolved.
		if confirmed, _ := cancelDeadman(); confirmed {
			status := api.StatusCommitted
			if staged {
				status = api.StatusStaged
			}
			return e.finalize(ctx, tr, txn, start, status, steps, pre, validators, rechecked, nil)
		}
		rb := e.rollback(ctx, tr, steps, pre, "deadman")
		return e.finalize(ctx, tr, txn, start, rollbackStatus(rb, txn, steps), steps, pre, validators, rechecked, rb)
	}
	rb := e.rollback(ctx, tr, steps, pre, "inline")
	if len(rb) > 0 {
		// Hold each restoration to a read-back before the timer is decided:
		// a step whose state does not read back as its pre-state is not
		// restored, so the timer stays armed for it (spec C-23). finalize
		// records this same read-back.
		post := e.recapture(ctx, tr, txn)
		x.mu.Lock()
		x.readBack = post
		x.mu.Unlock()
		x.verifyRestoration(pre, post)
	}
	refused := e.confirmRefusal(ctx, tr, txn, steps, pre, rb)
	remaining := x.resolution()
	if armed && len(remaining.DeadmanLegs) > 0 && (remaining.QuiescenceUnknown || remaining.Unrestorable || len(remaining.Pending) > 0) {
		x.retainTimer(pre, fmt.Errorf("deadman remains armed: admitted work is unrestored or uncertain"))
	} else {
		_, _ = cancelDeadman()
	}
	status := rollbackStatus(rb, txn, steps)
	if refused {
		status = api.StatusRefused
	}
	if len(steps) == 0 {
		status = api.StatusErrored
		x.issue(ctx.Err())
	}
	return e.finalize(ctx, tr, txn, start, status, steps, pre, validators, rechecked, rb)
}
