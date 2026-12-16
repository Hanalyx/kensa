package api

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/internal/hostident"
)

// Kensa is the top-level entry point for programmatic consumers. The
// kensa CLI wraps it; OpenWatch imports it directly; future AI-agent
// surfaces (exposed by OpenWatch, not by this package) mediate through it.
//
// The method set is organized around the OpenWatch identities:
//
//   - Execution    — [Kensa.Transact] / [Kensa.Scan] / [Kensa.Remediate] / [Kensa.Rollback]
//   - Control Plane — [Kensa.Plan] / [Kensa.Execute]
//   - Heartbeat   — [Kensa.Subscribe]
//   - Eye         — [Kensa.TransactionLog] / [Kensa.VerifyEnvelope]
//   - Deadman    — [Kensa.CancelDeadman] / [Kensa.DeadmanStatus]
//
// Every method is v1-stable from commit 1. Methods whose
// implementations land in later milestones return
// [ErrNotYetImplemented] until then; signatures do not change.
type Kensa struct {
	// unexported internals populated by [New].
	config Config
}

// Config configures [New]. The bare config (zero-value) yields a
// stub Kensa whose execution methods all return [ErrNotYetImplemented];
// useful for OpenWatch's compile-against-the-API pattern. The kensa
// factory package (github.com/Hanalyx/kensa/pkg/kensa) provides a
// Default constructor that fills the [Config.Engine],
// [Config.TransportFactory], [Config.Log], and [Config.Verifier]
// fields with the standard internal implementations.
type Config struct {
	// StorePath is the filesystem path to the SQLite transaction
	// log. The default ".kensa/results.db" is used when StorePath is
	// empty.
	StorePath string

	// SigningKeyPath is the path to the Ed25519 private key used for
	// signing evidence envelopes. The default is a per-deployment
	// path managed by kensa-keygen.
	SigningKeyPath string

	// Engine, when set, backs [Kensa.Transact], [Kensa.Rollback],
	// and [Kensa.Execute]. If nil, those methods return
	// [ErrNotYetImplemented].
	Engine Engine

	// TransportFactory, when set, lets execution methods construct
	// an SSH transport from a [HostConfig]. If nil, execution
	// methods return [ErrNotYetImplemented].
	TransportFactory TransportFactory

	// Log, when set, backs [Kensa.TransactionLog]. If nil,
	// [Kensa.TransactionLog] returns nil.
	Log LogQuery

	// Verifier, when set, backs [Kensa.VerifyEnvelope]. If nil,
	// [Kensa.VerifyEnvelope] returns [ErrNotYetImplemented].
	Verifier EnvelopeVerifier

	// Scanner, when set, backs [Kensa.Scan] and [Kensa.Remediate].
	// If nil, those methods return [ErrNotYetImplemented].
	Scanner ScannerBackend
}

// ScannerBackend is the interface backing [Kensa.Scan] and
// [Kensa.Remediate]. The production implementation lives in
// internal/scan; tests may substitute a fake.
type ScannerBackend interface {
	// Scan checks every rule against the host reachable via transport.
	Scan(ctx context.Context, transport Transport, rules []*Rule) (*ScanResult, error)
	// Remediate evaluates selected rules and reports per-rule outcomes.
	Remediate(ctx context.Context, transport Transport, rules []*Rule) (*RemediationResult, error)
}

// ScannerWithOverrides is the optional capability-override surface
// for a [ScannerBackend]. Implementations that support this
// interface honor [HostConfig.Capabilities] passed via [Kensa.Scan]
// / [Kensa.Remediate]: detected capabilities are merged with
// `overrides` (operator-supplied keys override probed values)
// before rule selection.
//
// Added in C-028 of the CLI migration. Provided as an
// optional extension rather than amending [ScannerBackend] so
// existing in-tree and out-of-tree backends continue to satisfy
// the original contract; type-assert to this surface to opt in.
type ScannerWithOverrides interface {
	ScanWithOverrides(ctx context.Context, transport Transport, rules []*Rule, overrides CapabilitySet) (*ScanResult, error)
	RemediateWithOverrides(ctx context.Context, transport Transport, rules []*Rule, overrides CapabilitySet) (*RemediationResult, error)
}

// RemediationTarget is what [Kensa.Remediate] tells a [ScannerWithTarget]
// about the host it is remediating. It holds only the identity a scanner
// needs to label and select the transactions it runs. It deliberately holds
// no credential: the transport is already connected when the scanner is
// called, and a scanner builds records, events and error text, where a
// credential must never appear. A new field is a reviewed addition.
type RemediationTarget struct {
	// HostID is stamped on every transaction the scanner runs.
	// [Kensa.Remediate] sets it from [HostConfig.Hostname].
	HostID string

	// FleetID is stamped on every transaction the scanner runs.
	// [Kensa.Remediate] sets it from [HostConfig.FleetID].
	FleetID string

	// HostUUID is set on each transaction the scanner runs that carries
	// none, and recorded by each one that reaches PREPARE (see
	// [HostConfig.HostUUID]).
	// [Kensa.Remediate] sets it from [HostConfig.HostUUID].
	HostUUID string

	// Capabilities are operator overrides, merged over the detected
	// capabilities before implementation selection exactly as
	// [ScannerWithOverrides] merges them. Empty or nil means the detected
	// capabilities are used as they are. [Kensa.Remediate] sets it from
	// [HostConfig.Capabilities].
	Capabilities CapabilitySet
}

// ScannerWithTarget is the optional surface through which [Kensa.Remediate]
// tells a [ScannerBackend] which host and fleet it is remediating. The frozen
// [ScannerBackend.Remediate] carries no host, and a transport does not expose
// one, so without this surface a scanner cannot label its transactions.
//
// When the configured Scanner implements ScannerWithTarget, [Kensa.Remediate]
// calls RemediateForTarget for every call, with or without capability
// overrides, and calls neither [ScannerBackend.Remediate] nor
// [ScannerWithOverrides.RemediateWithOverrides]. A Scanner that does not
// implement it is dispatched exactly as before this surface existed, and its
// transactions carry whatever host and fleet the Scanner sets itself, unless
// [HostConfig.HostUUID] is set: then Remediate refuses before connecting.
//
// Provided as an optional extension rather than amending [ScannerBackend],
// so existing in-tree and out-of-tree backends continue to satisfy the
// original contract.
type ScannerWithTarget interface {
	// RemediateForTarget checks every rule against the host reachable via
	// transport and runs a transaction for each rule whose check fails. It
	// stamps target.HostID, target.FleetID and target.HostUUID on each
	// transaction before running it. The host reaches the transaction
	// record, the signed envelope, the crash-recovery journal entry, the
	// events and the per-host lock. The fleet reaches the transaction record
	// and the signed envelope, the only surfaces with a fleet field. The
	// HostUUID reaches the crash-recovery journal entry and the transaction
	// record of a transaction that reaches PREPARE, and, as a key, the
	// per-host lock and the hold checks. Apart from that it
	// behaves like [ScannerBackend.Remediate] when target.Capabilities is empty, and
	// like [ScannerWithOverrides.RemediateWithOverrides] with
	// target.Capabilities otherwise.
	//
	// An implementation built for a host of its own may use that host only
	// when target.HostID is empty.
	//
	// An implementation may refuse a target that contradicts its own
	// configuration, for example a host it was built for. It must refuse
	// before running any transaction, and return a nil result with the error.
	RemediateForTarget(ctx context.Context, transport Transport, target RemediationTarget, rules []*Rule) (*RemediationResult, error)
}

// Engine is the interface [Kensa] delegates execution methods to. The
// production implementation lives in internal/engine; tests may
// substitute a fake by implementing this interface directly.
//
// Engine is satisfied implicitly by *internal/engine.Engine because
// Go interface satisfaction is structural — api/ does not import the
// internal package.
type Engine interface {
	// Run executes txn against transport and returns the result. The
	// nonBlocking flag selects [ErrHostBusy]-vs-wait behavior on
	// per-host lock contention.
	Run(ctx context.Context, transport Transport, txn *Transaction, nonBlocking bool) (*TransactionResult, error)

	// RollbackTransaction performs a manual rollback of a past
	// transaction from its persisted [TransactionRecord]. Satisfies
	// the rollback path for [Kensa.Rollback].
	RollbackTransaction(ctx context.Context, transport Transport, record *TransactionRecord) (*RollbackResult, error)

	// PlanTransaction performs capability-selection and the read-only
	// capture phase for rule and returns a [Plan] without mutating the
	// host. Satisfies [Planner].
	PlanTransaction(ctx context.Context, transport Transport, rule *Rule) (*Plan, error)

	// ExecutePlan runs a previously-produced [Plan] against transport.
	// Returns [PlanStaleError] when host state has diverged since
	// planning. Satisfies [Executor].
	// ExecutePlan returns [ErrRecoverActive] before mutation while recovery
	// owns the store; retry after recovery finishes.
	ExecutePlan(ctx context.Context, transport Transport, plan *Plan) (*TransactionResult, error)
}

// TransportFactory constructs a [Transport] from a [HostConfig].
// [Kensa] uses this to translate the consumer-facing host description
// into a connected SSH session before invoking [Engine.Run].
type TransportFactory interface {
	Connect(ctx context.Context, host HostConfig) (Transport, error)
}

// HostConfig identifies a target host for execution methods.
type HostConfig struct {
	Hostname string
	User     string
	Port     int
	// Sudo, when true, wraps remote commands in `sudo -n sh -c`.
	Sudo bool
	// FleetID is the optional fleet membership; populated into
	// [Event.HostID] context and into the transaction log's
	// FleetID column.
	FleetID string
	// HostUUID is an optional id unique to this host, such as the id the
	// caller's inventory gives it. Empty means the hold checks match the
	// host by name alone, as they did before this field existed.
	//
	// When set, it is set on each transaction or plan run against the host
	// that carries none; one that carries its own keeps it. A transaction
	// that reaches PREPARE records it on its crash-recovery
	// journal entry and its transaction record; a run refused or failed
	// before PREPARE is recorded without it. [Kensa.Remediate] passes it to
	// a Scanner that implements [ScannerWithTarget]. When it is set and the
	// Scanner does not implement that surface, Remediate refuses before
	// connecting and runs nothing, because that Scanner's transactions
	// could not carry it.
	//
	// The hold checks for new work treat names with one HostUUID as one
	// host: an unfinished transaction, or retained deadman work, recorded
	// with the same HostUUID refuses new work on this host whatever host
	// name it recorded, so a host reached under a new address stays held.
	// With Kensa's own engine (the one pkg/kensa wires), [Kensa.Rollback]
	// and [Kensa.RollbackCheckedTarget] match on the HostUUID recorded on
	// the transaction they roll back and on this one, and on Hostname as
	// well as the host name the transaction recorded; a custom
	// [Config.Engine] receives only the record. Recovery matches on the
	// HostUUID recorded on the entry it acts on. Unlike FleetID, it
	// names one host: a value shared by several hosts makes work on any one
	// of them refuse new work on all of them.
	HostUUID string
	// KeyPath is the SSH key path. Empty means use ssh-agent and
	// ~/.ssh/config.
	KeyPath string
	// Password is the SSH password for password-auth hosts. Wired
	// in C-026 of the CLI migration. Empty defers to
	// key-based auth (KeyPath, ssh-agent, ~/.ssh/config). When
	// non-empty, the SSH transport requires `sshpass` on the host
	// running kensa.
	Password string
	// SudoPassword is the password supplied to `sudo -S` for hosts
	// whose sudoers policy is NOT NOPASSWD. Empty (the default) keeps
	// the non-interactive `sudo -n` path: the host must allow
	// passwordless sudo or the connect-time probe fails fast. When
	// non-empty AND Sudo is true, the transport runs
	// `sudo -S -p '' sh -c '<cmd>'` and feeds this value over the SSH
	// session's stdin — it is held in memory only and never appears in
	// argv, logs, or captured evidence (stdout/stderr). Ignored unless
	// Sudo is true.
	SudoPassword string
	// StrictHostKeys controls SSH host-key verification policy.
	// When true, the transport sets StrictHostKeyChecking=yes:
	// unknown host keys cause connect failure rather than silent
	// trust-on-first-use. When false (default), the transport sets
	// StrictHostKeyChecking=accept-new, matching Python kensa's
	// default. Wired in C-027 of the CLI migration.
	StrictHostKeys bool
	// Capabilities is an optional capability override map. Keys
	// present here override the values produced by the host's
	// capability probes — they're applied AFTER detection and
	// before rule selection. Wired in C-028 of the CLI
	// migration. Empty means "no overrides; use detected
	// capabilities verbatim". Used by Scan and Remediate; Plan
	// does not currently capability-gate selection.
	Capabilities CapabilitySet
}

// ScanResult is the outcome of [Kensa.Scan].
//
// [ScanResult.Outcomes] is the canonical compliance result: one [RuleOutcome]
// per scanned rule, in input order, each with a [ComplianceStatus] of
// pass/fail/skipped/error. Consumers mapping into a compliance model should
// read Outcomes.
//
// [ScanResult.Transactions] is retained for backward compatibility. Each entry
// is a check-only [TransactionResult] — no apply, no rollback, no signed
// envelope — in which the [TransactionStatus] is reused to carry the verdict:
// StatusCommitted means compliant and StatusRolledBack means non-compliant.
// That reuse predates Outcomes and overloads a vocabulary whose doc comments
// describe apply-path semantics (StatusRolledBack documents a reversal that
// never happens in a scan); prefer Outcomes for an unambiguous verdict.
type ScanResult struct {
	HostID       string
	Transactions []TransactionResult
	Outcomes     []RuleOutcome
	// Capabilities is the detected capability set the scan evaluated the
	// rules against (after any [HostConfig.Capabilities] overrides). Surfaced
	// so a consumer records the exact host context the verdicts were computed
	// under — and so a native-evidence document can report it without
	// re-probing.
	Capabilities CapabilitySet
	// Platform is the host's detected OS (family + version from
	// /etc/os-release), the basis for platform gating. An empty Family means
	// the os-release is absent or has no ID.
	Platform DetectedPlatform
}

// DetectedPlatform is a host's operating system family and version as
// detected from /etc/os-release at scan time.
type DetectedPlatform struct {
	// Family is the lowercase os-release ID (e.g. "rhel", "ubuntu"). Empty
	// when the os-release is absent or has no ID.
	Family string
	// Version is the os-release VERSION_ID (e.g. "9.6", "22.04"). Empty when
	// the host does not expose it.
	Version string
}

// RemediationResult is the outcome of [Kensa.Remediate]. Each entry in
// [RemediationResult.Transactions] records what Kensa did for one rule: a
// full transaction for a rule whose check failed, or a record that the
// rule was already compliant, skipped, or could not be run.
//
// Every non-nil result returned by [Kensa.Remediate] carries the requested
// HostID, including a partial result returned with an error. The error is
// authoritative. Partial results record progress, not success, and give no
// permission to replay the operation.
//
// When the caller's context ends before every requested rule reaches its own
// outcome, the call returns ctx.Err() itself, unwrapped: context.Canceled or
// context.DeadlineExceeded. A context that has already ended or ends during
// Connect gives a nil result and the exact context error before any Scanner
// dispatch. After dispatch, the shipped runner follows this rule; a custom
// Scanner's returned error is unchanged. A context that ends during host
// detection gives a nil result. After that, the result keeps each transaction
// the engine returned, with its Status and evidence. There is no entry
// for a rule that never started. An initial rule check interrupted by the
// context gives no verdict or entry, whatever it read. A canceled post-run
// recheck keeps its earlier entry and revises its pass outcome.
// Cancellation adds no error if the last rule committed or staged, or its
// check found it compliant before the context ended. In these cases, the
// call error is nil unless the engine returned a separate error with the
// final transaction. The runner returns that error unchanged. A nil error
// does not prove the context stayed live.
//
// Retry policy follows the error. For example, an [ErrRecoverActive] refusal
// may be retried after recovery finishes. The partial result itself grants
// no permission.
//
// A nil call error does not establish completion or restoration. Inspect each
// transaction's Status, HostUnchanged, and Error: each transaction's Status is
// authoritative for that transaction, with or without an error.
//
// Transactions says what Kensa did for each rule; Outcomes says whether the
// host is correct for it. Read Outcomes for the verdict. A transaction's
// Status is not one: an already-compliant entry reuses StatusCommitted with
// a synthetic "check" step, and a commit whose post-apply check could not
// verify it is also StatusCommitted.
type RemediationResult struct {
	HostID       string
	Transactions []TransactionResult
	// Outcomes is the compliance verdict for each rule processed, in input
	// order and index-aligned with Transactions, also on a partial result
	// returned with an error. The shipped runner sets one for every
	// transaction; a backend that does not set it leaves it nil.
	//
	// Only a pass is checked again. When a later rule may have changed the
	// host, the runner re-runs the check of each pass decided before that
	// rule, after the last rule, and revises a pass that no longer holds. A
	// fail, error or skip reflects the host when its own rule ran. A run
	// the context stops settles its passes the same way before it returns.
	// Once the context has ended, no check runs again, and each such pass
	// becomes an error that wraps ctx.Err(). So does a pass whose check the
	// context ends while it runs again.
	//
	//   - pass: the rule's check passed before any change (the transaction
	//     is AlreadyCompliant), or the remediation committed and
	//     [TransactionResult.Verified] is true; and, when a later rule may
	//     have changed the host, the check passed again after the last rule.
	//   - fail: the rule's check failed before any change, and the host was
	//     left unchanged (the transaction rolled back, was refused before any
	//     change, or stopped before any apply, including a rollback recorded as errored because its
	//     evidence could not be signed or stored) or the change is staged
	//     until a reboot; or a pass whose check, run again after the last
	//     rule, now fails.
	//   - error: the result is not known. This includes a commit that is
	//     not Verified, a host left changed without that proof, any outcome
	//     other than a Verified commit after a check that could not run
	//     before the change, a pass whose check cannot run again, a rule
	//     with an invalid `when`, and an engine that could not run the rule.
	//   - skipped: the rule was not run. [RuleOutcome.SkipReason] says why
	//     when there is one reason: the rule does not apply to the host's
	//     platform, no implementation of it could be selected, or its
	//     evidence is ambiguous. A check whose parts are not assessable for
	//     different reasons gives SkipUnspecified.
	//
	// Evidence is set only where it supports the verdict: the check's
	// evidence from before any change for an already-compliant pass, a fail,
	// an ambiguous skip, and the error given for an ambiguous check that is
	// not wholly not-assessable; and the evidence of the check run after
	// the last rule for a revised pass. Outcomes is not persisted.
	Outcomes []RuleOutcome
}

// New returns a [Kensa] configured by cfg.
func New(cfg Config) (*Kensa, error) {
	return &Kensa{config: cfg}, nil
}

// ─── Execution ─────────────────────────────────────────────────────────

// Transact runs txn against host end-to-end and returns the resulting
// [TransactionResult]. The result's [TransactionResult.Status] is
// always one of the four [TransactionStatus] values.
//
// Returns [ErrNotYetImplemented] when the engine is not wired (zero-
// value [Config]). Use the Default constructor in pkg/kensa to wire up
// the standard engine + SSH transport.
func (k *Kensa) Transact(ctx context.Context, host HostConfig, txn *Transaction, opts ...RunOption) (*TransactionResult, error) {
	if k.config.Engine == nil || k.config.TransportFactory == nil {
		return nil, ErrNotYetImplemented
	}
	transport, err := k.config.TransportFactory.Connect(ctx, host)
	if err != nil {
		return nil, err
	}
	defer func() { _ = transport.Close() }()

	nonBlocking := optsToNonBlocking(opts)
	if txn != nil && txn.HostID == "" {
		txn.HostID = host.Hostname
	}
	if txn != nil && txn.FleetID == "" {
		txn.FleetID = host.FleetID
	}
	if txn != nil && txn.HostUUID == "" {
		txn.HostUUID = host.HostUUID
	}
	return k.config.Engine.Run(ctx, transport, txn, nonBlocking)
}

// Scan runs the read-only check phase of every rule in rules against
// host and returns a [ScanResult]. No apply runs and no signed
// envelopes are produced.
//
// Returns [ErrNotYetImplemented] when [Config.Scanner] is nil. Use
// the Default constructor in pkg/kensa to wire up the standard scanner.
func (k *Kensa) Scan(ctx context.Context, host HostConfig, rules []*Rule, opts ...RunOption) (*ScanResult, error) {
	if k.config.Scanner == nil || k.config.TransportFactory == nil {
		return nil, ErrNotYetImplemented
	}
	transport, err := k.config.TransportFactory.Connect(ctx, host)
	if err != nil {
		return nil, err
	}
	defer func() { _ = transport.Close() }()

	result, err := scanWithOptionalOverrides(ctx, k.config.Scanner, transport, rules, host.Capabilities)
	if err != nil {
		return nil, err
	}
	result.HostID = host.Hostname
	return result, nil
}

// scanWithOptionalOverrides dispatches to the override-capable
// scanner method when host.Capabilities is non-empty AND the
// configured Scanner implements [ScannerWithOverrides]; otherwise
// falls back to the legacy Scan method. When overrides are
// requested but the Scanner does not support them, returns an
// error so the operator sees the configuration mismatch instead
// of silently scanning with detected-only caps.
func scanWithOptionalOverrides(ctx context.Context, scanner ScannerBackend, transport Transport, rules []*Rule, overrides CapabilitySet) (*ScanResult, error) {
	if len(overrides) == 0 {
		return scanner.Scan(ctx, transport, rules)
	}
	sw, ok := scanner.(ScannerWithOverrides)
	if !ok {
		return nil, fmt.Errorf("scan: capability overrides requested but configured Scanner does not implement ScannerWithOverrides")
	}
	return sw.ScanWithOverrides(ctx, transport, rules, overrides)
}

// Remediate returns a [RemediationResult] in caller order. With the shipped
// scanner, put selected prerequisites before their dependents. Only earlier
// rules in this request count toward DependsOn. The scanner rechecks stale
// passes along the dependency chain after possible host changes.
// Platform filtering comes first. An ineligible dependent is skipped.
// For an eligible dependent, a failed prerequisite gate produces an
// error outcome and an unchanged errored transaction without running
// the dependent check or remediation. Cancellation stops the batch.
//
// When [Config.Scanner] implements [ScannerWithTarget], every transaction
// carries host.Hostname as its HostID, host.FleetID as its FleetID and
// host.HostUUID as its HostUUID before anything is persisted, so
// `kensa recover --host` finds an interrupted one and transactions on
// different hosts take different per-host locks. The recovery journal has
// no fleet field, so a transaction that recovery restores is recorded
// without its fleet, and a transaction stored before PREPARE is recorded
// without its HostUUID. A Scanner that does not implement it is dispatched
// as before, and receives neither the host nor the HostUUID; when
// host.HostUUID is set, Remediate refuses instead (see below).
//
// An error may accompany a partial result. The error is authoritative;
// the result records progress, not success, and gives no permission to replay
// the operation. Every non-nil result carries host.Hostname as its HostID.
// Backend errors are returned unchanged. A backend that returns neither a
// result nor an error produces a nil result and a non-nil error.
//
// When the caller's context ends before every requested rule reaches its own
// outcome, the call returns ctx.Err() itself, unwrapped: context.Canceled or
// context.DeadlineExceeded. A context that has already ended or ends during
// Connect gives a nil result and the exact context error before any Scanner
// dispatch. After dispatch, the shipped runner follows this rule; a custom
// Scanner's returned error is unchanged. A context that ends during host
// detection gives a nil result. After that, the result keeps each transaction
// the engine returned, with its Status and evidence. There is no entry
// for a rule that never started. An initial rule check interrupted by the
// context gives no verdict or entry, whatever it read. A canceled post-run
// recheck keeps its earlier entry and revises its pass outcome.
// Cancellation adds no error if the last rule committed or staged, or its
// check found it compliant before the context ended. In these cases, the
// call error is nil unless the engine returned a separate error with the
// final transaction. The runner returns that error unchanged. A nil error
// does not prove the context stayed live.
//
// Retry policy follows the error. For example, an [ErrRecoverActive] refusal
// may be retried after recovery finishes. The partial result itself grants
// no permission.
//
// A host with retained deadman work from an earlier transaction refuses
// new work before any host change: each refused transaction has Status
// errored, HostUnchanged true, and an Error naming the retained timers. The
// check covers the host named here, under exactly that name, and, on the
// bundled SSH transport, the name that transport dials. It never asks the
// machine which host it is, so another name or address for the same
// machine is not matched. An empty host name is checked against the
// retained work of every host.
// A host name holds one unfinished transaction at a time, except on a
// replacement machine that a gate clearance admits beside it: while another
// transaction on it is interrupted, has steps still to restore, or has an
// unknown completion, new work is refused the same way, with an Error
// naming that transaction and the command that finishes it.
// There is no library call that acknowledges retained work; run
// kensa --db STORE recover --host H --txn UUID --acknowledge-quiescence
// against the same store.
//
// Returns [ErrNotYetImplemented] when [Config.Scanner] is nil. When
// host.HostUUID is set and the Scanner does not implement
// [ScannerWithTarget], it returns an error saying so before connecting,
// and runs nothing: such a Scanner's transactions could not record the
// HostUUID, so their holds would match by host name alone.
func (k *Kensa) Remediate(ctx context.Context, host HostConfig, rules []*Rule, opts ...RunOption) (*RemediationResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if k.config.Scanner == nil || k.config.TransportFactory == nil {
		return nil, ErrNotYetImplemented
	}
	if _, ok := k.config.Scanner.(ScannerWithTarget); !ok && host.HostUUID != "" {
		return nil, errHostUUIDNeedsTarget
	}
	transport, err := k.config.TransportFactory.Connect(ctx, host)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	defer func() { _ = transport.Close() }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	result, err := remediateDispatch(ctx, k.config.Scanner, transport, host, rules)
	if result == nil {
		if err == nil {
			err = fmt.Errorf("remediate: backend returned neither a result nor an error")
		}
		return nil, err
	}
	result.HostID = host.Hostname
	return result, err
}

// planForHost returns plan with an empty HostID, FleetID or HostUUID filled
// from host.
// It fills a shallow copy, so the caller's plan is not changed, and returns
// plan itself when nothing needs filling. The copy shares the plan's slices
// and pointers; the engine only reads them.
func planForHost(plan *Plan, host HostConfig) *Plan {
	if plan == nil || (plan.HostID != "" && plan.FleetID != "" && plan.HostUUID != "") {
		return plan
	}
	stamped := *plan
	if stamped.HostID == "" {
		stamped.HostID = host.Hostname
	}
	if stamped.FleetID == "" {
		stamped.FleetID = host.FleetID
	}
	if stamped.HostUUID == "" {
		stamped.HostUUID = host.HostUUID
	}
	return &stamped
}

// errHostUUIDNeedsTarget refuses a remediation that names a HostUUID the
// configured Scanner cannot carry.
var errHostUUIDNeedsTarget = errors.New("remediate refused before connecting, nothing was run: HostConfig.HostUUID is set, but the configured Scanner does not implement ScannerWithTarget, so its transactions could not record this HostUUID and their holds would match by host name alone; implement ScannerWithTarget, or leave HostUUID empty")

// remediateDispatch prefers [ScannerWithTarget], giving it only the
// non-secret identity in a [RemediationTarget]. Any other scanner goes
// through [remediateWithOptionalOverrides] exactly as before.
func remediateDispatch(ctx context.Context, scanner ScannerBackend, transport Transport, host HostConfig, rules []*Rule) (*RemediationResult, error) {
	if st, ok := scanner.(ScannerWithTarget); ok {
		target := RemediationTarget{HostID: host.Hostname, FleetID: host.FleetID, HostUUID: host.HostUUID, Capabilities: host.Capabilities}
		return st.RemediateForTarget(ctx, transport, target, rules)
	}
	return remediateWithOptionalOverrides(ctx, scanner, transport, rules, host.Capabilities)
}

// remediateWithOptionalOverrides mirrors [scanWithOptionalOverrides]
// for the Remediate path.
func remediateWithOptionalOverrides(ctx context.Context, scanner ScannerBackend, transport Transport, rules []*Rule, overrides CapabilitySet) (*RemediationResult, error) {
	if len(overrides) == 0 {
		return scanner.Remediate(ctx, transport, rules)
	}
	sw, ok := scanner.(ScannerWithOverrides)
	if !ok {
		return nil, fmt.Errorf("remediate: capability overrides requested but configured Scanner does not implement ScannerWithOverrides")
	}
	return sw.RemediateWithOverrides(ctx, transport, rules, overrides)
}

// Rollback executes rollback for the past transaction identified by
// txnID, using pre-state loaded from the transaction log. Returns
// the [RollbackResult] for the operation.
// Recorded unknown quiescence and a retained deadman are refused, and so is
// a running restoration gate. While another transaction on the host is
// unfinished, the rollback is refused before any change, naming that
// transaction and the command that finishes it; txnID's own idle gate
// names the plain kensa recover that finishes it. For a run's own outcome
// whose record lists steps still to restore, the rollback also restores
// those steps from their captured pre-states with each mechanism's own
// rollback, whether the run's deadman covered them or their completion was
// lost and then acknowledged, including a step whose Apply failed, and the
// record resolves once every recorded step is restored; a
// pending step that cannot be restored refuses before any change. Kensa first
// lists each retained scheduler identity; the operator confirms on that host
// that remote work stopped and every listed timer completed its rollback or is
// gone without running, then uses
// kensa recover --host H --txn UUID --acknowledge-quiescence,
// which cancels the recorded timers on the host first and is refused unless
// the host confirms each one gone; only a root session (--sudo) can confirm
// one. A timer held by the kensa agent process cannot be canceled: the
// acknowledgment releases it only when the machine the identity check
// accepted reports a boot id other than the one recorded at the arm, and the
// release records no restoration.
// The rollback is also refused before any step is undone when another
// transaction recorded under the same host name holds a change Kensa can
// restore and started after txnID, or cannot be ordered against it, as read
// once before the first step; the error names those transactions and a
// --txn rollback for each, newest first when every order is known. A step
// already restored, by the run's own rollback or an earlier manual one, is
// not undone again. The rollback is refused before any handler call when no
// step is left (unless an earlier rollback recorded a step of txnID that no
// rollback restores: the result is then partial again, as below), when
// txnID is rolled_back or recovered with nothing pending
// on its safety record, or when an earlier rollback of txnID recorded a
// runtime-residue outcome: rollbacks of older transactions may have run
// since. A rollback whose partial steps all belong to
// audit_rule_set, sysctl_set, mount_option_set or kernel_module_disable, on
// a transaction whose safety record is otherwise clear, records that
// outcome: it returns a result with PartialRestore set, the transaction keeps
// its status, the files it wrote stay restored, and its running state is
// left for the remedy the result names. A rollback of an older
// transaction then no longer waits for it.
// After those checks, the rollback is refused before any step is undone
// when another transaction recorded under the same host name, started
// after txnID or not ordered against it, holds a change no rollback
// restores that may reach what this rollback restores: a command_exec,
// grub or crypto subpolicy step, whatever its recorded success, also one
// named by a pre-state marker of a transaction that records no step (one
// kensa recover finished, or one that stopped before its first step); or a
// capturable step recorded as failed that no rollback restored. A manual
// step and a stored check do not count. The error names each such
// transaction and the command with --accept-unrestorable. Under a context
// from [WithAcceptedUnrestorable] naming exactly those transactions, the
// rollback proceeds: the result has Success false and PartialRestore set,
// its detail names them, and the acceptance is recorded in the same write
// as the rollback's outcome. An acceptance that names any other
// transaction, or one given when none is needed, is refused before any
// change. This refusal can return an error even when no inverse ran.
// No rollback restores txnID's own command_exec, grub or crypto subpolicy
// step. When txnID has one, its status is not rolled_back or recovered
// (with a clear safety record, those are refused as already restored),
// its safety record is clear and no other step fails or is partial, the
// rollback restores the other steps and returns Success false and
// PartialRestore set, its detail naming each such step as "step N
// (mechanism) was not restored: no rollback restores it"; txnID keeps its
// status, and the restored steps and the steps left in place are recorded
// in one write. A later rollback restores nothing again and is partial
// again, its detail saying the other steps were restored earlier. When
// that write fails, the detail says so, nothing is recorded, and a later
// rollback restores the other steps again. Otherwise the result is the one
// the other step or the safety record gives.
//
// Rollback does not check that host reaches the machine the transaction
// changed: a hostname or IP reused by another machine receives this
// transaction's pre-state. Use [Kensa.RollbackCheckedTarget], which refuses
// before any inverse when the connected target is not shown to be that
// machine. Rollback waits for the per-host locks that a remediation run by
// the same engine holds when the run shares a host name or HostUUID with
// the transaction's record or with host; the wait ends with ctx. With
// Kensa's own engine (the one pkg/kensa wires), its hold checks match the
// host name and HostUUID the transaction recorded and also host.Hostname
// and host.HostUUID, so other work recorded on the machine that host names
// refuses the rollback as work on the recorded host does. A custom
// [Config.Engine] receives only the record.
//
// Returns [ErrNotYetImplemented] when [Config.Log] is nil or
// [Config.Engine] is nil.
func (k *Kensa) Rollback(ctx context.Context, host HostConfig, txnID uuid.UUID) (*RollbackResult, error) {
	if k.config.Engine == nil || k.config.Log == nil || k.config.TransportFactory == nil {
		return nil, ErrNotYetImplemented
	}

	record, err := k.config.Log.Get(ctx, txnID)
	if err != nil {
		return nil, err
	}

	transport, err := k.config.TransportFactory.Connect(ctx, host)
	if err != nil {
		return nil, err
	}
	defer func() { _ = transport.Close() }()

	return k.config.Engine.RollbackTransaction(hostident.WithCaller(ctx, hostident.Caller{Hostname: host.Hostname, HostUUID: host.HostUUID}), transport, record)
}

// RollbackCheckedTarget is [Kensa.Rollback] with a target-identity check.
// Before any inverse it reads the connected target's identity and compares
// it with the identity recorded for the transaction. It refuses with a
// [*TargetIdentityError] when the target is a different machine, when it
// cannot be verified, or when the probe result cannot be trusted; the
// refusal happens before any host mutation or store write. The zero
// [RollbackTargetOptions] is strict.
//
// It refuses with [ErrTargetUnverified] when the configured engine does not
// implement [TargetCheckedRollbacker]; it never falls back to an unchecked
// rollback. Every refusal of [Kensa.Rollback] still applies after the
// identity check, and an accepted token overrides none of them.
//
// Returns [ErrNotYetImplemented] when [Config.Log], [Config.Engine] or
// [Config.TransportFactory] is nil.
func (k *Kensa) RollbackCheckedTarget(ctx context.Context, host HostConfig, txnID uuid.UUID, opts RollbackTargetOptions) (*RollbackResult, error) {
	if k.config.Engine == nil || k.config.Log == nil || k.config.TransportFactory == nil {
		return nil, ErrNotYetImplemented
	}
	checked, ok := k.config.Engine.(TargetCheckedRollbacker)
	if !ok {
		return nil, fmt.Errorf("rollback %s: configured engine cannot verify target identity: %w", txnID, ErrTargetUnverified)
	}

	record, err := k.config.Log.Get(ctx, txnID)
	if err != nil {
		return nil, err
	}

	transport, err := k.config.TransportFactory.Connect(ctx, host)
	if err != nil {
		return nil, err
	}
	defer func() { _ = transport.Close() }()

	return checked.RollbackTransactionChecked(hostident.WithCaller(ctx, hostident.Caller{Hostname: host.Hostname, HostUUID: host.HostUUID}), transport, record, opts)
}

// optsToNonBlocking inspects opts for [WithNonBlocking].
func optsToNonBlocking(opts []RunOption) bool {
	o := &runOptions{}
	for _, opt := range opts {
		opt(o)
	}
	return o.nonBlocking
}

// ─── Control Plane: preview-then-execute ───────────────────────────────

// Plan produces a full [Plan] for rule against host without mutating
// the host. The plan includes captured pre-state, apply steps,
// validators, and the rollback plan.
//
// Returns [ErrNotYetImplemented] when [Config.Engine] or
// [Config.TransportFactory] is nil.
func (k *Kensa) Plan(ctx context.Context, host HostConfig, rule *Rule) (*Plan, error) {
	if k.config.Engine == nil || k.config.TransportFactory == nil {
		return nil, ErrNotYetImplemented
	}
	transport, err := k.config.TransportFactory.Connect(ctx, host)
	if err != nil {
		return nil, err
	}
	defer func() { _ = transport.Close() }()
	return k.config.Engine.PlanTransaction(ctx, transport, rule)
}

// Execute runs a previously-produced plan against host. Returns
// [PlanStaleError] if host state has diverged since planning; the
// caller must re-plan and seek fresh approval before retrying.
//
// The transaction carries the plan's HostID, FleetID and HostUUID. When one
// is empty, Execute fills it from host.Hostname, host.FleetID or
// host.HostUUID on its own shallow copy of the plan, so the caller's plan is
// not changed. A value
// the caller set is kept, even when it differs from host, so a plan with a
// caller-set HostID and no FleetID is recorded with the caller's host and
// host.FleetID.
//
// A host with retained deadman work from an earlier transaction refuses
// new work before any host change: each refused transaction has Status
// errored, HostUnchanged true, and an Error naming the retained timers. The
// check covers the host named here, under exactly that name, and, on the
// bundled SSH transport, the name that transport dials. It never asks the
// machine which host it is, so another name or address for the same
// machine is not matched. An empty host name is checked against the
// retained work of every host.
// A host name holds one unfinished transaction at a time, except on a
// replacement machine that a gate clearance admits beside it: while another
// transaction on it is interrupted, has steps still to restore, or has an
// unknown completion, new work is refused the same way, with an Error
// naming that transaction and the command that finishes it.
// There is no library call that acknowledges retained work; run
// kensa --db STORE recover --host H --txn UUID --acknowledge-quiescence
// against the same store.
//
// Returns [ErrNotYetImplemented] when [Config.Engine] or
// [Config.TransportFactory] is nil.
// Returns [ErrRecoverActive] before mutation when recovery owns the store; retry after it finishes.
func (k *Kensa) Execute(ctx context.Context, host HostConfig, plan *Plan, opts ...RunOption) (*TransactionResult, error) {
	if k.config.Engine == nil || k.config.TransportFactory == nil {
		return nil, ErrNotYetImplemented
	}
	transport, err := k.config.TransportFactory.Connect(ctx, host)
	if err != nil {
		return nil, err
	}
	defer func() { _ = transport.Close() }()
	plan = planForHost(plan, host)
	// nonBlocking is accepted for API consistency but ExecutePlan does
	// not currently expose the flag (the staleness check provides its
	// own fast-fail path).
	_ = optsToNonBlocking(opts)
	return k.config.Engine.ExecutePlan(ctx, transport, plan)
}

// ─── Heartbeat: event subscription ─────────────────────────────────────

// Subscribe returns a channel of events matching filter. The channel
// closes when ctx is done. See [EventSubscriber] for back-pressure
// semantics.
func (k *Kensa) Subscribe(ctx context.Context, filter EventFilter) (<-chan Event, error) {
	return nil, ErrNotYetImplemented
}

// ─── Eye: historical query and envelope verification ───────────────────

// TransactionLog returns the [LogQuery] interface over the persisted
// transaction log. Returns nil when [Config.Log] is unset; the
// Default constructor in pkg/kensa wires up a SQLite-backed
// implementation.
func (k *Kensa) TransactionLog() LogQuery {
	return k.config.Log
}

// VerifyEnvelope checks the signature on envelope against the
// deployment's registered keys and returns the [VerifyResult]. See
// [EnvelopeVerifier.VerifyEnvelope] for the contract.
//
// Returns [ErrNotYetImplemented] when [Config.Verifier] is unset.
func (k *Kensa) VerifyEnvelope(envelope *EvidenceEnvelope) (*VerifyResult, error) {
	if k.config.Verifier == nil {
		return nil, ErrNotYetImplemented
	}
	return k.config.Verifier.VerifyEnvelope(envelope)
}

// ─── Deadman control ───────────────────────────────────────────────────

// CancelDeadman performs an in-band rollback of the transaction
// identified by txnID and cancels the scheduled deadman script on
// host. See [DeadmanControl.CancelDeadman] for the full contract.
func (k *Kensa) CancelDeadman(ctx context.Context, host HostConfig, txnID uuid.UUID) (*RollbackResult, error) {
	return nil, ErrNotYetImplemented
}

// DeadmanStatus returns the armed-timer state for the transaction
// identified by txnID on host, or [ErrNoActiveDeadman] if no timer
// is armed.
func (k *Kensa) DeadmanStatus(ctx context.Context, host HostConfig, txnID uuid.UUID) (*DeadmanState, error) {
	return nil, ErrNotYetImplemented
}
