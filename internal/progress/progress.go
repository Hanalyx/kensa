// Package progress defines the source-agnostic display model for the kensa
// CLI's live-progress streaming. Every progress source — the synchronous
// scan/detect path and the engine-backed remediate path that drains the api
// event bus — adapts into a single internal type, [Update], delivered to a
// [Sink]. The CLI renderer consumes only [Update], so it is decoupled from
// where the progress came from.
//
// This package is pure types: it defines the [Kind] enumeration, the [Update]
// struct, and the [Sink] interface. It has no behavior of its own (emission
// lives in the scan/detect/engine adapters; rendering lives in the renderer)
// and depends only on api for the reused [api.Phase] vocabulary — never on the
// lossy event bus.
package progress

import "github.com/Hanalyx/kensa/api"

// Kind classifies a progress [Update] by the milestone it reports. It is a
// display-only taxonomy distinct from api.EventKind: it spans the non-engine
// scan/detect milestones (ScanStart, RuleChecked, ProbeDone, ScanEnd) as well
// as the engine-backed transaction milestones (TxnStarted, TxnPhase, TxnDone).
type Kind int

// The progress milestones. The zero value is intentionally not a valid
// milestone so an unset Update.Kind is detectable.
const (
	// KindUnset is the zero value; not a valid milestone.
	KindUnset Kind = iota
	// ScanStart reports that a multi-rule scan is beginning.
	ScanStart
	// RuleChecked reports that one rule's check completed (Index/Total
	// give progress within the scan; OK is the check outcome).
	RuleChecked
	// ProbeDone reports that one capability probe completed.
	ProbeDone
	// TxnStarted reports that a transaction entered its capture phase.
	TxnStarted
	// TxnPhase reports that a transaction phase completed (Phase names it;
	// OK is the phase success flag).
	TxnPhase
	// TxnDone reports that a transaction reached a terminal status.
	TxnDone
	// ScanEnd reports that a multi-rule scan has finished.
	ScanEnd
)

// Update is the single source-agnostic unit the CLI renderer consumes. Each
// progress source fills the fields relevant to its [Kind]; unused fields stay
// at their zero value.
type Update struct {
	// Host is the host the update concerns (the SSH addr the CLI knows).
	Host string
	// Kind classifies the milestone; see [Kind].
	Kind Kind
	// RuleID is the canonical rule id when the update is per-rule
	// (RuleChecked, TxnStarted, TxnPhase, TxnDone); empty otherwise.
	RuleID string
	// Index is the 1-based position of this item within Total (e.g. the
	// nth rule of a scan, or the nth probe).
	Index int
	// Total is the total count the Index runs within.
	Total int
	// OK is the boolean outcome for milestones that have one (a passing
	// check, a successful phase).
	OK bool
	// Errored distinguishes an ERRORED check (the check could not run,
	// such as a transport error, or on the remediate path a verdict that is
	// not known) from a clean FAIL (the rule ran and is not in desired
	// state). Both have OK=false;
	// Errored separates them so a renderer can show ERROR vs FAIL. Only
	// meaningful for RuleChecked updates.
	Errored bool
	// Skipped marks a rule that was NOT evaluated because it does not apply
	// to the host — the rule's platforms don't cover the detected OS, or it
	// has no applicable implementation. OK=false && Skipped renders as SKIP
	// (distinct from a FAIL or an ERROR). Only meaningful for RuleChecked
	// updates.
	Skipped bool
	// Fixed marks a remediation whose change committed and was verified by
	// the rule's own check after the apply, so its verdict is pass.
	// OK=true && Fixed renders as FIXED; OK=true && !Fixed renders as PASS
	// (already compliant). A commit the check did not verify is Errored,
	// not Fixed. Only meaningful for the remediate path.
	//
	// On the remediate path every RuleChecked update follows the rule's
	// verdict in RemediationResult.Outcomes, and a second update for a
	// RuleID already reported revises the first: the runner checks its
	// passes again after the last rule and reports any that no longer hold.
	Fixed bool
	// Staged marks a remediation that wrote a reboot-deferred change it could
	// not converge at runtime (audit_rule_set on an immutable audit config).
	// The persist layer is written but the host is NOT yet in desired state, so
	// OK=false; Staged renders as STAGED (distinct from FAIL — a reboot loads
	// the change). Only meaningful for the remediate path.
	Staged bool
	// Refused marks a remediation whose handler refused before changing
	// anything (status refused); the host is unchanged. It is set beside
	// the verdict, not instead of it: a refusal after a failing check is a
	// fail and renders as REFUSED, and one after a check that could not run
	// is Errored and renders as ERROR. Either way the tally counts it in its
	// verdict's bucket and names it as a refusal, and Detail gives the
	// reason. Only meaningful for the remediate path.
	Refused bool
	// Detail is an optional human-readable note (a refusal reason, a probe
	// name, an error summary).
	Detail string
	// Phase identifies the transaction phase for TxnPhase updates; the
	// zero value otherwise. Reuses the api phase vocabulary.
	Phase api.Phase
}

// Sink receives progress [Update]s. The non-engine scan/detect path calls
// Update synchronously per rule/probe (lossless); the engine adapter drains
// the api event bus and translates each event into an Update.
//
// A nil Sink is valid by convention and means "no progress wanted": callers
// route delivery through [Emit], which treats a nil Sink as a no-op.
type Sink interface {
	// Update delivers one progress update. Implementations MUST NOT block
	// the caller for long — progress is cosmetic and on the hot path.
	Update(Update)
}

// Emit delivers u to sink, treating a nil sink as a no-op. It is the
// nil-safe-by-convention path every source uses so each call site need not
// nil-check the Sink.
func Emit(sink Sink, u Update) {
	if sink == nil {
		return
	}
	sink.Update(u)
}
