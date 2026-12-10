package scan

import (
	"errors"
	"fmt"

	"github.com/Hanalyx/kensa/api"
)

// errUnverified is the Err of a remediation outcome whose change committed
// but whose rule check did not show, after the apply, that it took effect.
var errUnverified = errors.New("remediation applied but not verified by the rule's check")

// recheckValidatorName is the name the engine gives the post-apply re-check
// in the signed evidence.
const recheckValidatorName = "post-apply-recheck"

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
// before the transaction, and a host the transaction left unchanged or
// only staged. Everything else is an error, because the verdict is not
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
		preFailed && txr.HostUnchanged && (txr.Status == api.StatusRolledBack || txr.Status == api.StatusErrored):
		o := base
		o.Status = api.ComplianceFail
		o.Detail = detail
		o.Evidence = preEvidence
		return o
	}
	err := txr.Error
	if err == nil {
		err = fmt.Errorf("remediation ended %s without proof of the host's state", txr.Status)
	}
	return errorOutcome(base, detail, err)
}

// unverifiedReason says why a committed transaction is not verified, from
// the signed re-check result when there is one.
func unverifiedReason(txr *api.TransactionResult) string {
	if txr.Envelope != nil {
		for _, v := range txr.Envelope.ValidatorResults {
			if v.Name == recheckValidatorName && v.Detail != "" {
				return v.Detail
			}
		}
	}
	return "the rule's check did not run after apply"
}
