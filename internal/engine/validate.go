package engine

import (
	"context"
	"errors"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/check"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/evidence"
)

// validate runs the post-apply checks during the VALIDATE phase and
// returns the per-check results plus an overall pass/fail. A false return
// drives the engine to roll the transaction back.
//
// Four categories run here:
//
//  1. The mandatory post-apply desired-state RE-CHECK: the rule's own
//     check (txn.Check) is re-run against the live
//     host to confirm the apply actually achieved the rule's intent. A
//     clean Passed==false drives rollback, and so does a re-check that
//     could not read the host: a change Kensa cannot verify is a failed
//     remediation, rolled back first. A re-check that read the host and
//     cannot show the result (ErrAmbiguousEvidence) commits unverified.
//     Disabled by WithPostApplyRecheck(false).
//
//  2. Injected validators, registered via [WithValidators] — service-health
//     / config-syntax verifiers wired at engine-construction time.
//
//  3. Built-in control-channel-reachability validator, auto-activated for
//     control-channel-sensitive transactions; runs `true` on the transport
//     to confirm the SSH session survived the change.
//
//  4. kensa-fuzz forced failure ([WithForceValidateFail]), which always
//     fails so the harness can drive the apply→validate-fail→rollback path.
//
// Privilege symmetry: the re-check runs over the same transport the
// pre-check used to decide the rule was non-compliant, so it reads with the
// same privilege the pre-check had. Note this is NOT necessarily the
// privilege the APPLY had: in agent mode apply runs as root via the agent
// while the check reads over the SSH transport (e.g. owadmin). If an apply
// makes a file root-only-readable, the unprivileged re-read typically
// surfaces as a denied read (ERROR) or a clean non-match (FAIL); either
// drives a rollback of an otherwise-correct change. That reversal is held
// to a read-back of the pre-apply state, but it is a real correctness/
// convergence concern handled by the corpus check/remediation audit and the
// WithPostApplyRecheck kill-switch.
//
// The third result says what the re-check established. It is decided in
// recheck, beside the signed ValidatorResult it describes, and is
// recheckNotRun whenever the re-check did not run. lost is non-nil when the
// re-check got no answer (completion.ErrConnectionLost): the caller must then
// not commit, and must keep a deadman with a durable leg armed with
// completion recorded unknown.
func (e *Engine) validate(ctx context.Context, transport api.Transport, txn *api.Transaction) (results []api.ValidatorResult, passed bool, rechecked recheckOutcome, lost error) {
	if e.forceValidateFail {
		return []api.ValidatorResult{{
			Name:   "kensa-fuzz-injected",
			Passed: false,
			Detail: "kensa-fuzz: injected validate failure",
		}}, false, recheckNotRun, nil
	}

	results = make([]api.ValidatorResult, 0, len(e.validators)+2)
	allPassed := true
	rechecked = recheckNotRun

	// 1. Mandatory post-apply desired-state re-check.
	if e.postApplyRecheck && hasCheck(txn.Check) {
		var vr api.ValidatorResult
		vr, rechecked, lost = e.recheck(ctx, transport, txn.Check)
		results = append(results, vr)
		if !vr.Passed {
			allPassed = false
		}
	}

	// 2-3. Injected validators, then the built-in CC-reachability validator.
	vs := make([]Validator, 0, len(e.validators)+1)
	vs = append(vs, e.validators...)
	if shouldArmDeadman(txn, e.registry) {
		vs = append(vs, ControlChannelValidator{})
	}
	for _, v := range vs {
		r := v.Validate(ctx, transport, txn)
		results = append(results, r)
		if !r.Passed {
			allPassed = false
		}
	}

	if len(results) == 0 {
		// Nothing to verify (no check, no validators, not CC-sensitive):
		// treat a successful apply as a successful validate.
		return nil, true, rechecked, lost
	}
	return results, allPassed, rechecked, lost
}

// recheckOutcome is what the post-apply re-check established about the
// rule's desired state. It is kept beside the signed ValidatorResult so
// that the engine can report [api.TransactionResult.Verified] without
// reading that result's Detail text.
type recheckOutcome int

const (
	// recheckNotRun: the re-check is disabled, the transaction has no
	// check, or VALIDATE did not run.
	recheckNotRun recheckOutcome = iota
	// recheckVerified: the rule's check ran after apply and passed.
	recheckVerified
	// recheckUnverified: the check could not read the host, got no
	// answer, or read it and could not show the result. The first two
	// fail VALIDATE, so the change is rolled back; the last commits
	// unverified.
	recheckUnverified
	// recheckFailed: the check ran and the rule still fails. This drives
	// a rollback.
	recheckFailed
)

// recheck re-runs the rule's own check against the live host and maps the
// outcome onto a ValidatorResult under the ERROR != FAIL rule:
//
//   - check got no answer (completion.ErrConnectionLost)
//     → Passed:false, with lost set: the engine does not commit, keeps a
//     deadman with a durable leg armed and records completion unknown,
//     because nothing shows the change left the host reachable and correct.
//     The detail says only that: it is written before the inline rollback
//     runs, so it claims no outcome of that rollback.
//   - check errored (a failed or denied read) → Passed:false: the change
//     cannot be verified, so it is a failed remediation and is rolled back
//     (the deadman stays armed until the rollback is confirmed). Only a
//     re-check with no answer sets lost.
//   - check read the host and cannot show the result (ErrAmbiguousEvidence)
//     → Passed:true, committed-but-unverified.
//   - check Passed                            → Passed:true, verified.
//   - check cleanly returned not-passing      → Passed:false, drives rollback.
func (e *Engine) recheck(ctx context.Context, transport api.Transport, chk api.Check) (api.ValidatorResult, recheckOutcome, error) {
	res, err := check.Run(ctx, transport, chk)
	vr := api.ValidatorResult{Name: evidence.RecheckValidatorName, Evidence: res.Detail}
	switch {
	case errors.Is(err, completion.ErrConnectionLost):
		vr.Passed = false
		vr.Detail = "unverified: the post-apply re-check got no answer, so whether it ran, and what it returned, is unknown; the change is not committed (" + err.Error() + ")"
		return vr, recheckUnverified, err
	case errors.Is(err, check.ErrAmbiguousEvidence):
		// Not a failed read: the host was read and may hold the setting.
		// An arch-less audit watch always lists this way, so a rollback
		// here would undo every such remediation.
		vr.Passed = true
		vr.Detail = "unverified: post-apply re-check read the host but cannot show the result (change left applied): " + err.Error()
		return vr, recheckUnverified, nil
	case err != nil:
		vr.Passed = false
		vr.Detail = "unverified: post-apply re-check could not read host state, so the change is rolled back: " + err.Error()
		return vr, recheckUnverified, nil
	case res.Passed:
		vr.Passed = true
		vr.Detail = evidence.RecheckVerifiedDetail
		return vr, recheckVerified, nil
	default:
		vr.Passed = false
		vr.Detail = "rule check still fails after apply: " + res.Detail
		return vr, recheckFailed, nil
	}
}

// hasCheck reports whether a check is actually specified (a method or at
// least one sub-check). An empty check means no post-apply verification.
func hasCheck(chk api.Check) bool {
	return chk.Method != "" || len(chk.Checks) > 0
}
