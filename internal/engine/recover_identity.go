package engine

import (
	"fmt"
	"sort"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
)

// RecoveryFindingCode names why recovery could not establish which handler
// restores which step of an interrupted transaction.
type RecoveryFindingCode string

// The identity findings. Each one means recovery refuses the whole entry
// before any restoration is dispatched.
const (
	// FindingQuiescenceUnknown refuses automatic restoration while remote work may run.
	FindingQuiescenceUnknown RecoveryFindingCode = "quiescence_unknown"
	// FindingTargetMismatch: the connected target is, or may be, a
	// different machine from the one the entry changed.
	FindingTargetMismatch RecoveryFindingCode = RecoveryFindingCode(api.TargetMismatch)
	// FindingTargetUnverified: the entry recorded no identity, or a recorded
	// part cannot be read now.
	FindingTargetUnverified RecoveryFindingCode = RecoveryFindingCode(api.TargetUnverified)
	// FindingTargetProbeUnknown: the target's identity could not be read
	// reliably.
	FindingTargetProbeUnknown RecoveryFindingCode = RecoveryFindingCode(api.TargetProbeUnknown)
	// FindingAgentNotStarted: agent mode was asked for and the agent did not
	// start, so the entry is not restored through the shell handlers.
	FindingAgentNotStarted RecoveryFindingCode = "agent_not_started"
	// FindingResolutionInvalid refuses malformed private recovery metadata.
	FindingResolutionInvalid RecoveryFindingCode = "resolution_invalid"
	// FindingPreStatesUnloadable: the pre-state bundle could not be read.
	FindingPreStatesUnloadable RecoveryFindingCode = "prestates_unloadable"
	// FindingDuplicateIntentIndex: the journal's intent names one step index twice.
	FindingDuplicateIntentIndex RecoveryFindingCode = "duplicate_intent_index"
	// FindingDuplicatePreStateIndex: the bundle holds two pre-states for one index.
	FindingDuplicatePreStateIndex RecoveryFindingCode = "duplicate_prestate_index"
	// FindingUnmatchedPreState: a pre-state has no intent step with its index.
	FindingUnmatchedPreState RecoveryFindingCode = "unmatched_prestate"
	// FindingMissingPreState: an intent step has no pre-state.
	FindingMissingPreState RecoveryFindingCode = "missing_prestate"
	// FindingMechanismMismatch: a pre-state's mechanism differs from its intent step's.
	FindingMechanismMismatch RecoveryFindingCode = "mechanism_mismatch"
	// FindingUnknownMechanism: the running binary registers no handler for the mechanism.
	FindingUnknownMechanism RecoveryFindingCode = "unknown_mechanism"
	// FindingCapturabilityDisagreement: the pre-state's Capturable flag
	// differs from what the registered handler reports.
	FindingCapturabilityDisagreement RecoveryFindingCode = "capturability_disagreement"
	// FindingNewerRestorationPending: an entry on the same host that was
	// prepared after this one still has a restoration pending, and entries
	// on one host restore newest first.
	FindingNewerRestorationPending RecoveryFindingCode = "newer_restoration_pending"
)

// RecoveryFinding is one reason an entry was refused. StepIndex is -1 for a
// finding about the whole bundle.
type RecoveryFinding struct {
	Code      RecoveryFindingCode
	StepIndex int
	Mechanism string
	Detail    string
	// Undecodable says a stored value the finding read cannot be decoded,
	// so running recovery again meets the same finding.
	Undecodable bool
}

// RecoveryRefusal is an open journal entry that recovery declined to
// compensate. Nothing was dispatched for it, no terminal record was written,
// and its journal entry and pre-states are left intact.
type RecoveryRefusal struct {
	TransactionID uuid.UUID
	HostID        string
	RuleID        string
	Findings      []RecoveryFinding
	// Target is set when the refusal is a target-identity refusal.
	Target *api.TargetIdentityError
	// Acknowledgeable reports, for a target-identity refusal, whether the
	// entry is flagged (unknown quiescence or recorded deadman legs), so an
	// acknowledgment applies to it.
	Acknowledgeable bool
	// NeedsAcknowledgment reports, for a target-identity refusal, whether
	// recovery refuses the entry without an acknowledgment: its quiescence
	// is unknown, or it has recorded deadman legs and is not restored. An
	// entry restored now whose recorded legs are its only flag cancels them
	// first and needs no acknowledgment.
	NeedsAcknowledgment bool
}

// agentNotStartedDetail is the refusal when agent mode was asked for and no
// agent client was given.
const agentNotStartedDetail = "agent mode was requested and the kensa agent was not started, so nothing was restored through the shell handlers, which are not the agent's exact inverse for every mechanism, and nothing was canceled, acknowledged or recorded; run the command again once the agent can start"

// AgentLegsReboot names an acknowledged transaction whose agent-held legs
// can no longer fire: the target's boot id differs from the one recorded
// when they were armed.
type AgentLegsReboot struct {
	TransactionID uuid.UUID
	ArmedBootID   string
	BootIDNow     string
}

// RecoveryReport is everything one recovery run did: the transactions it
// compensated, and the ones it refused.
type RecoveryReport struct {
	Acknowledged []uuid.UUID
	Results      []*api.TransactionResult
	Refusals     []RecoveryRefusal
	// LegsCanceled are transactions whose recorded deadman legs this run
	// confirmed gone on the host its connection reached.
	LegsCanceled []uuid.UUID
	// Fired are transactions whose deadman rollback ran on the host: the
	// fired marker is present. Whether it restored the host is not recorded.
	Fired []uuid.UUID
	// AgentLegsAfterReboot are acknowledged transactions whose legs were
	// held by the kensa agent process. Recovery cannot cancel such a leg;
	// it acknowledges one only when the target's boot id differs from the
	// one recorded at the arm, so the leg can no longer fire. It may have
	// run before the boot id changed.
	AgentLegsAfterReboot []AgentLegsReboot
	// Unconfirmed names, per transaction, the steps whose restoration
	// completion was lost: whether they restored is not known, so they are
	// not reported as unrestored. The cut text names them.
	Unconfirmed map[uuid.UUID][]int
	// StepOutcomes says, per transaction, what became of each step whose
	// restoration ran, in the order the steps ran. It is text only.
	StepOutcomes map[uuid.UUID][]rollbackoutcome.Step `json:"-"`
	// ClearedWithoutRestore are transactions whose explicit acknowledgment
	// on a machine their identity check told apart recorded a gate
	// clearance for that machine: work there is admitted beside them, and
	// nothing of theirs was restored, canceled or resolved. Each is also
	// in Refusals.
	ClearedWithoutRestore []uuid.UUID
}

// validateRecoveryIdentity decides whether recovery can establish, one to
// one, which handler restores which step. It returns every finding; an
// empty result means the bundle may be dispatched.
//
// It uses the controller's own registry, never the agent-mode lookup:
// in agent mode that lookup reports an unregistered mechanism as present
// and capturable, which is exactly the assumption this check exists to
// refuse. The agent is the same binary, so a mechanism unknown here is
// unknown there too.
//
// The journal and its pre-states were written in one atomic commit. That
// establishes all-or-nothing persistence. It does not establish that the
// writer was correct, or that the registry matches the version that wrote
// them, so a disagreement is refused rather than explained.
func (e *Engine) validateRecoveryIdentity(intent []api.Step, preStates []api.PreState) []RecoveryFinding {
	return e.validateIdentity(intent, preStates, "the journal's intent")
}

// validateIdentity is validateRecoveryIdentity with source naming, in its
// findings, where intent came from.
func (e *Engine) validateIdentity(intent []api.Step, preStates []api.PreState, source string) []RecoveryFinding {
	var findings []RecoveryFinding

	intentCount := map[int]int{}
	intentByIndex := map[int]api.Step{}
	for _, s := range intent {
		intentCount[s.Index]++
		intentByIndex[s.Index] = s
	}
	preCount := map[int]int{}
	preByIndex := map[int]api.PreState{}
	for _, p := range preStates {
		preCount[p.StepIndex]++
		preByIndex[p.StepIndex] = p
	}

	for idx, n := range intentCount {
		if n > 1 {
			findings = append(findings, RecoveryFinding{Code: FindingDuplicateIntentIndex, StepIndex: idx,
				Detail: fmt.Sprintf("%s names step %d %d times", source, idx, n)})
		}
	}
	for idx, n := range preCount {
		if n > 1 {
			findings = append(findings, RecoveryFinding{Code: FindingDuplicatePreStateIndex, StepIndex: idx,
				Mechanism: preByIndex[idx].Mechanism,
				Detail:    fmt.Sprintf("the bundle holds %d pre-states for step %d", n, idx)})
		}
	}
	for idx, p := range preByIndex {
		if intentCount[idx] == 0 {
			findings = append(findings, RecoveryFinding{Code: FindingUnmatchedPreState, StepIndex: idx,
				Mechanism: p.Mechanism, Detail: "no intent step has this index"})
		}
	}
	for idx, s := range intentByIndex {
		if preCount[idx] == 0 {
			findings = append(findings, RecoveryFinding{Code: FindingMissingPreState, StepIndex: idx,
				Mechanism: s.Mechanism, Detail: "no pre-state was recorded for this step"})
		}
	}

	// Facts about a single record are checked on every record, paired or
	// not: whether its mechanism is registered, and for a pre-state whether
	// its capturable flag matches the handler. They do not depend on which
	// intent step a pre-state belongs to, so an ambiguous pairing does not
	// hide them.
	for _, p := range preStates {
		h, ok := e.registry.Get(p.Mechanism)
		if !ok {
			findings = append(findings, RecoveryFinding{Code: FindingUnknownMechanism, StepIndex: p.StepIndex,
				Mechanism: p.Mechanism, Detail: "no handler is registered for this mechanism"})
			continue
		}
		if h.Capturable() != p.Capturable {
			findings = append(findings, RecoveryFinding{Code: FindingCapturabilityDisagreement, StepIndex: p.StepIndex,
				Mechanism: p.Mechanism,
				Detail:    fmt.Sprintf("pre-state records capturable=%v, handler reports %v", p.Capturable, h.Capturable())})
		}
	}
	for _, st := range intent {
		if _, ok := e.registry.Get(st.Mechanism); !ok {
			findings = append(findings, RecoveryFinding{Code: FindingUnknownMechanism, StepIndex: st.Index,
				Mechanism: st.Mechanism, Detail: "no handler is registered for this mechanism"})
		}
	}

	// Comparing a pre-state with its intent step only makes sense when each
	// index is unique on both sides; otherwise which pair to compare is the
	// ambiguity already reported above.
	for idx, st := range intentByIndex {
		if intentCount[idx] != 1 || preCount[idx] != 1 {
			continue
		}
		if p := preByIndex[idx]; p.Mechanism != st.Mechanism {
			findings = append(findings, RecoveryFinding{Code: FindingMechanismMismatch, StepIndex: idx,
				Mechanism: p.Mechanism,
				Detail:    fmt.Sprintf("pre-state mechanism %q, intent mechanism %q", p.Mechanism, st.Mechanism)})
		}
	}

	findings = dedupFindings(findings)
	sortFindings(findings)
	return findings
}

// dedupFindings drops repeats of the same code, step and mechanism. The
// same fact can be seen twice, for example an unregistered mechanism named
// by both a pre-state and its intent step, and it is reported once.
func dedupFindings(f []RecoveryFinding) []RecoveryFinding {
	type key struct {
		code RecoveryFindingCode
		step int
		mech string
	}
	seen := map[key]bool{}
	out := f[:0]
	for _, x := range f {
		k := key{x.Code, x.StepIndex, x.Mechanism}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, x)
	}
	return out
}

// findingOrder fixes the report order so a refusal reads the same on every
// run: bundle-wide findings first, then by step, then by code.
var findingOrder = map[RecoveryFindingCode]int{
	FindingPreStatesUnloadable:       0,
	FindingDuplicateIntentIndex:      1,
	FindingDuplicatePreStateIndex:    2,
	FindingUnmatchedPreState:         3,
	FindingMissingPreState:           4,
	FindingMechanismMismatch:         5,
	FindingUnknownMechanism:          6,
	FindingCapturabilityDisagreement: 7,
}

func sortFindings(f []RecoveryFinding) {
	sort.SliceStable(f, func(i, j int) bool {
		if f[i].StepIndex != f[j].StepIndex {
			return f[i].StepIndex < f[j].StepIndex
		}
		if findingOrder[f[i].Code] != findingOrder[f[j].Code] {
			return findingOrder[f[i].Code] < findingOrder[f[j].Code]
		}
		return f[i].Mechanism < f[j].Mechanism
	})
}

// stepOutcomes records what became of each step of id whose restoration ran.
func (r *RecoveryReport) stepOutcomes(id uuid.UUID, results []api.RollbackResult, classes []rollbackoutcome.Class) {
	if len(results) == 0 {
		return
	}
	if r.StepOutcomes == nil {
		r.StepOutcomes = map[uuid.UUID][]rollbackoutcome.Step{}
	}
	for i, res := range results {
		r.StepOutcomes[id] = append(r.StepOutcomes[id], rollbackoutcome.Step{Index: res.StepIndex, Mechanism: res.Mechanism, Class: classes[i], Detail: res.Detail})
	}
}

// unconfirmed records steps of id whose restoration completion was lost.
func (r *RecoveryReport) unconfirmed(id uuid.UUID, steps []int) {
	if len(steps) == 0 {
		return
	}
	if r.Unconfirmed == nil {
		r.Unconfirmed = map[uuid.UUID][]int{}
	}
	r.Unconfirmed[id] = steps
}
