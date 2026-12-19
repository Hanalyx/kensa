package api

// ComplianceStatus is the per-rule verdict of a read-only [Kensa.Scan].
//
// It is deliberately distinct from [TransactionStatus]. A
// [TransactionStatus] describes the terminal state of a *remediation
// transaction* (committed / rolled_back / partially_applied / errored) — it
// answers "what did the apply do?". A ComplianceStatus answers the orthogonal
// question "is the host in the rule's desired state?" with no apply, no
// rollback, and no signed envelope.
//
// Consumers mapping Kensa results into a compliance model (e.g. OpenWatch's
// host_rule_state) MUST read [ScanResult.Outcomes]; they should NOT reinterpret
// the [TransactionStatus] of the check-only [ScanResult.Transactions], whose
// committed/rolled_back values are reused there to mean compliant/non-compliant
// for backward compatibility and whose doc comments describe apply-path
// semantics that do not hold for a scan.
type ComplianceStatus string

// The four compliance verdicts a [Kensa.Scan] can report for a rule. Every
// [RuleOutcome] carries exactly one of these.
const (
	// CompliancePass: the rule's check confirmed the host is already in the
	// rule's desired state.
	CompliancePass ComplianceStatus = "pass"

	// ComplianceFail: the check ran successfully and the host is NOT in the
	// rule's desired state. This is the canonical "rule X is non-compliant".
	ComplianceFail ComplianceStatus = "fail"

	// ComplianceSkipped: the rule has no verdict on this host, and nothing
	// went wrong. It is an absence of verdict, NOT a failure, and is
	// distinguished from [ComplianceError] so consumers do not record it as
	// an error. [RuleOutcome.SkipReason] says why: the rule does not apply
	// to the host's platform, no implementation applies to the host, the
	// operator has not declared a value the check needs, or the evidence
	// cannot show the state either way. A read of the host that failed or
	// was denied is not a skip: it is [ComplianceError].
	// Only [SkipPlatformNotApplicable] says the rule is out of scope; every
	// other skip is in scope and not assessed.
	//
	// Note: a validated corpus rule always carries a default implementation
	// (the rule validator requires exactly one), so a capability-mismatched
	// rule normally falls through to its default and yields a verdict rather
	// than [SkipImplementationUnavailable].
	ComplianceSkipped ComplianceStatus = "skipped"

	// ComplianceError: the check could not reach a verdict — a transport
	// error, an unsupported check method, an invalid check definition, or a
	// read of the host that failed or was denied (a program that could not
	// run, a database or file the scan identity could not read). The host's
	// compliance with the rule is unknown. [RuleOutcome.Err] carries the cause.
	ComplianceError ComplianceStatus = "error"
)

// SkipReason says why a [ComplianceSkipped] outcome has no verdict. It is set
// only when [RuleOutcome.Status] is ComplianceSkipped, and is
// [SkipUnspecified] on every other outcome. [RuleOutcome.Detail] stays the
// human-readable account; SkipReason is the field to branch on.
//
// The set may grow. A consumer MUST treat [SkipUnspecified], and any value it
// does not recognize, as "in scope, not assessed": only
// [SkipPlatformNotApplicable] says the rule does not apply to the host.
type SkipReason string

// The reasons a [Kensa.Scan] gives for a skipped outcome.
const (
	// SkipUnspecified: no reason is given. It is the value on every outcome
	// that is not skipped, and on a skip whose cause is not known where it
	// is decided: a command check that exits its not_assessable_exit (one
	// exit code can stand for different causes), a rule that could not be
	// loaded because a variable it uses is undeclared, and a multi check
	// whose children were skipped for different reasons.
	SkipUnspecified SkipReason = ""

	// SkipPlatformNotApplicable: the rule's platforms do not include the
	// host's detected OS, so its check did not run. The rule is out of
	// scope for this host.
	SkipPlatformNotApplicable SkipReason = "platform_not_applicable"

	// SkipImplementationUnavailable: no implementation of the rule could be
	// selected for this host.
	SkipImplementationUnavailable SkipReason = "implementation_unavailable"

	// SkipConfigurationRequired: the check needs a value only the operator
	// can supply, such as the members of an authorized set, and none is
	// declared. Declaring it lets the check reach a verdict.
	SkipConfigurationRequired SkipReason = "configuration_required"

	// SkipEvidenceUnavailable: the host cannot be read for the fact the
	// check needs. No check gives this reason now: a read that failed or was
	// denied is [ComplianceError]. An audit_rule_exists check that cannot
	// list the loaded ruleset is an error when auditctl is installed, and a
	// fail when it is not, because no audit rule can then be loaded. The
	// value stays declared so a consumer that recorded it can still read it.
	SkipEvidenceUnavailable SkipReason = "evidence_unavailable"

	// SkipAmbiguousEvidence: the host was read and holds something that may
	// already satisfy the rule, which the check cannot prove either way.
	SkipAmbiguousEvidence SkipReason = "ambiguous_evidence"
)

// RuleOutcome is the canonical per-rule result of a [Kensa.Scan]: a single
// compliance verdict for one rule against one host. It is the result-side
// counterpart to [Check] (which is only the check *definition*).
//
// One RuleOutcome is produced per rule passed to [Kensa.Scan], in the same
// order, and surfaced on [ScanResult.Outcomes].
type RuleOutcome struct {
	// RuleID is the canonical rule this verdict is for.
	RuleID string
	// Status is the compliance verdict — exactly one [ComplianceStatus].
	Status ComplianceStatus
	// Severity is the rule severity (critical, high, medium, low), copied
	// from the rule so a consumer can weight a non-compliant result without a
	// rule join. Empty when the rule did not declare one.
	Severity string
	// Detail is human-readable context for the verdict, suitable for logs and
	// UI (for example the check's explanation of why the host failed).
	Detail string
	// FrameworkRefs are the rule's compliance-framework references (CIS, NIST
	// 800-53, STIG, …), normalised from the rule's References block. They are
	// carried on every outcome so a consumer can attribute or filter a verdict
	// by framework without re-deriving the mapping from the rule corpus. Empty
	// when the rule maps to no framework.
	FrameworkRefs []FrameworkRef
	// Evidence is the structured observation evidence the check produced —
	// one [CheckEvidence] per command it executed on the host. It is the
	// reproducible proof behind the verdict (the exact command, its output,
	// and the expected value), so a consumer can verify the finding without
	// re-running the scan. Empty when no command ran (e.g. a skipped rule).
	Evidence []CheckEvidence
	// Err is non-nil if and only if Status is [ComplianceError]. It identifies
	// why the check could not run.
	Err error
	// SkipReason says why the rule has no verdict. It is non-empty only when
	// Status is [ComplianceSkipped], and may be [SkipUnspecified] even then.
	SkipReason SkipReason
}

// CheckEvidence is the reproducible observation evidence for one command a
// rule's check executed: the exact command, its captured output and exit
// status, and the value the check required. It is the structured proof that
// distinguishes a Kensa verdict from an opaque pass/fail — an auditor can
// re-run [CheckEvidence.Command] and compare against [CheckEvidence.Stdout]
// and [CheckEvidence.Expected] without access to the original scan.
type CheckEvidence struct {
	// Method is the check method that produced this evidence (for example
	// "sysctl_value", "config_value", "kernel_module_state").
	Method string `json:"method"`
	// Command is the exact command executed on the host.
	Command string `json:"command,omitempty"`
	// Stdout is the command's captured standard output. May be truncated at
	// the per-field cap; see [CheckEvidence.Truncated].
	Stdout string `json:"stdout,omitempty"`
	// Stderr is the command's captured standard error. May be truncated.
	Stderr string `json:"stderr,omitempty"`
	// ExitCode is the command's exit status, or -1 when the transport
	// returned no result for the command (for example, its connection was
	// lost) or returned an error with it. Stderr then begins with
	// "kensa: the transport returned no result: " and holds the
	// transport's error. That prefix, not -1 alone, marks the case: a
	// command killed by a signal can also report -1.
	ExitCode int `json:"exit_code"`
	// Expected is the value/state the check required, when the check declared
	// one (from its `expected` parameter). Empty for checks that do not
	// compare against a fixed expected value.
	Expected string `json:"expected,omitempty"`
	// Actual is the observed value when the check surfaced a single one;
	// otherwise empty, in which case [CheckEvidence.Stdout] is the
	// authoritative observed state.
	Actual string `json:"actual,omitempty"`
	// Truncated is true when Stdout or Stderr was truncated at the per-field
	// byte cap. The retained content is the leading bytes.
	Truncated bool `json:"truncated,omitempty"`
}
