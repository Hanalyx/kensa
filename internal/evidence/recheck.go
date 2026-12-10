package evidence

import "github.com/Hanalyx/kensa/api"

// RecheckValidatorName is the name the engine gives the post-apply re-check
// in an envelope's ValidatorResults: the rule's own check, run again after
// the apply.
const RecheckValidatorName = "post-apply-recheck"

// RecheckVerifiedDetail is the Detail the engine writes, and only writes,
// when that re-check ran and passed.
const RecheckVerifiedDetail = "verified: rule check passes after apply"

// RecheckVerified reports whether envelope records a committed transaction
// whose post-apply re-check ran and passed. It reads only fields the
// envelope's signature covers, so it gives the same answer for a record
// read back from the transaction log as for a fresh result, but it does
// not verify the signature: a caller that needs integrity verifies the
// envelope first. A commit whose re-check could not read the host, could
// not show the result, or did not run is not verified.
func RecheckVerified(envelope *api.EvidenceEnvelope) bool {
	if envelope == nil || envelope.Decision != api.StatusCommitted {
		return false
	}
	for _, v := range envelope.ValidatorResults {
		if v.Name == RecheckValidatorName {
			return v.Passed && v.Detail == RecheckVerifiedDetail
		}
	}
	return false
}
