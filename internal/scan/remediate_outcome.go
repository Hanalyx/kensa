package scan

import (
	"context"
	"errors"
	"fmt"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/check"
	"github.com/Hanalyx/kensa/internal/evidence"
	"github.com/Hanalyx/kensa/internal/progress"
)

// errUnverified is the Err of a remediation outcome whose change committed
// but whose rule check did not show, after the apply, that it took effect.
var errUnverified = errors.New("remediation applied but not verified by the rule's check")

// skippedOutcome is a remediation outcome for a rule that was not run.
func skippedOutcome(base api.RuleOutcome, detail string, reason api.SkipReason, evidence []api.CheckEvidence) api.RuleOutcome {
	o := base
	o.Status = api.ComplianceSkipped
	o.Detail = detail
	o.SkipReason = reason
	o.Evidence = evidence
	return o
}

// errorOutcome is a remediation outcome whose verdict is not known.
func errorOutcome(base api.RuleOutcome, detail string, err error) api.RuleOutcome {
	o := base
	o.Status = api.ComplianceError
	o.Detail = detail
	o.Err = err
	return o
}

// transactionOutcome is the verdict for a rule the engine ran. preFailed
// says the rule's check ran before the transaction and found the rule
// failing; detail is the text the progress line shows; preEvidence is the
// evidence of that check.
//
// A pass needs proof that the host is correct now: a commit the engine
// reports as Verified. A fail needs proof that it is not: a failing check
// before the transaction, and a host the transaction left unchanged
// (rolled back, refused before any change, or stopped before any apply)
// or only staged. Everything else is an error, because the verdict is not
// known.
func transactionOutcome(base api.RuleOutcome, txr *api.TransactionResult, preFailed bool, detail string, preEvidence []api.CheckEvidence) api.RuleOutcome {
	switch {
	case txr.Status == api.StatusCommitted && txr.Verified:
		o := base
		o.Status = api.CompliancePass
		o.Detail = "remediated; the rule's check passes after apply"
		return o
	case txr.Status == api.StatusCommitted:
		why := unverifiedReason(txr)
		return errorOutcome(base, why, fmt.Errorf("%w: %s", errUnverified, why))
	case preFailed && txr.Status == api.StatusStaged,
		preFailed && txr.HostUnchanged && (txr.Status == api.StatusRolledBack || txr.Status == api.StatusRefused || txr.Status == api.StatusErrored):
		o := base
		o.Status = api.ComplianceFail
		o.Detail = detail
		o.Evidence = preEvidence
		return o
	}
	err := txr.Error
	switch {
	case err != nil:
	case txr.Status == api.StatusRefused:
		// The host is unchanged, but no check stands behind a fail. The
		// detail says so beside the refusal, so a row shows why it is an
		// error.
		err = errRefusedUnchecked
		detail = refusedUncheckedDetail(detail)
	default:
		err = fmt.Errorf("remediation ended %s without proof of the host's state", txr.Status)
	}
	return errorOutcome(base, detail, err)
}

// unverifiedReason says why a committed transaction is not verified, from
// the signed re-check result when there is one.
func unverifiedReason(txr *api.TransactionResult) string {
	if txr.Envelope != nil {
		for _, v := range txr.Envelope.ValidatorResults {
			if v.Name == evidence.RecheckValidatorName && v.Detail != "" {
				return v.Detail
			}
		}
	}
	return "the rule's check did not run after apply"
}

// errRefusedUnchecked is the error of a refusal whose rule check could not
// run before it.
var errRefusedUnchecked = errors.New("the remediation was refused before any change, but the rule's check could not run before it, so the verdict is not known")

// refusedUncheckedDetail is the Detail of a refusal whose rule check could
// not run before it: the refusal, then why the verdict is an error.
func refusedUncheckedDetail(reason string) string {
	const why = "verdict not known: the rule's check could not run before the change"
	if reason == "" {
		return why
	}
	return reason + "; " + why
}

// progressOf is the progress update for a rule's verdict, so the live rows
// and their tally say what the outcome says: FIXED only for a verified
// commit, STAGED for a staged change, REFUSED for a change refused before
// it was made, FAIL for another fail, ERROR for an error and SKIP for a
// skip. index is the rule's 0-based position. txr is the
// rule's transaction, or nil when the engine did not run.
func progressOf(ruleID string, index, total int, o api.RuleOutcome, txr *api.TransactionResult) progress.Update {
	u := progress.Update{Kind: progress.RuleChecked, RuleID: ruleID, Index: index + 1, Total: total, Detail: o.Detail}
	switch o.Status {
	case api.CompliancePass:
		u.OK = true
		u.Fixed = txr != nil && !txr.AlreadyCompliant
	case api.ComplianceFail:
		u.Staged = txr != nil && txr.Status == api.StatusStaged
	case api.ComplianceSkipped:
		u.Skipped = true
	default:
		u.Errored = true
	}
	u.Refused = o.Status != api.CompliancePass && o.Status != api.ComplianceSkipped && txr != nil && txr.Status == api.StatusRefused
	return u
}

// passRecheck is a pass whose rule check must run again if a later rule
// may have changed the host.
type passRecheck struct {
	index int // position in Outcomes, which is the rule's position
	chk   api.Check
}

// laterChangeDetail opens the Detail of a pass revised after the run.
const laterChangeDetail = "passed when its own rule was done, but a later rule in this run may have changed the host: "

// recheckPasses runs the check of every pass decided before lastChange,
// the last rule whose transaction may have changed the host, and revises a
// pass that no longer holds. Each revision is streamed as a second row for
// the rule, and the stream's tally counts the rule once, by its latest
// outcome.
//
// A check that now runs cleanly and fails makes the outcome fail, even
// when the later change was Kensa's own: the check observed the host
// failing the rule, which is what fail means, and the transactions record
// which rule changed what. A check that cannot run makes the outcome an
// error, because a pass needs proof and there is none. That includes every
// such pass when ctx has ended, before or while its check runs.
func (r *Runner) recheckPasses(ctx context.Context, transport api.Transport, result *api.RemediationResult, rechecks []passRecheck, lastChange, total int) {
	for _, pr := range rechecks {
		if pr.index >= lastChange {
			continue
		}
		// On an ended context the check is not run: nothing more is sent to
		// the host. A check the context ends while it runs proves nothing
		// either way, so its answer is dropped.
		var res check.Result
		err := ctx.Err()
		if err == nil {
			res, err = check.Run(ctx, transport, pr.chk)
			if ctxErr := ctx.Err(); ctxErr != nil {
				res, err = check.Result{}, ctxErr
			}
		}
		if err == nil && res.Passed {
			continue
		}
		o := result.Outcomes[pr.index]
		revised := o
		revised.Err = nil
		revised.SkipReason = api.SkipUnspecified
		revised.Evidence = res.Evidence
		if err == nil {
			revised.Status = api.ComplianceFail
			revised.Detail = laterChangeDetail + res.Detail
		} else {
			revised.Status = api.ComplianceError
			revised.Detail = laterChangeDetail + "its check could not run again: " + err.Error()
			revised.Err = fmt.Errorf("re-check after the run: %w", err)
		}
		result.Outcomes[pr.index] = revised
		r.emit(progressOf(revised.RuleID, pr.index, total, revised, nil))
	}
}
