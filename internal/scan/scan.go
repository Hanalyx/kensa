// Package scan implements the read-only compliance scan and multi-rule
// remediation pipeline that back [api.Kensa.Scan] and
// [api.Kensa.Remediate].
//
// The pipeline for each rule is:
//
//  1. Select the best implementation from the rule using the host's
//     detected [api.CapabilitySet] (via [internal/rule.Select]).
//  2. Run the implementation's check via [internal/check.Run].
//  3. For [Remediate]: if the check fails, build an [api.Transaction]
//     from the selected implementation's remediation block and run it
//     through the engine.
package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/check"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/detect"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/mappings"
	"github.com/Hanalyx/kensa/internal/progress"
	"github.com/Hanalyx/kensa/internal/rule"
)

// Runner executes compliance scans and remediations over an SSH transport.
type Runner struct {
	// engine backs remediations. When nil, Remediate returns an error.
	engine api.Engine
	// progress is the optional display sink. When nil, no progress is
	// emitted and behavior is byte-identical to a Runner with no sink.
	progress progress.Sink
	// hostID stamps each remediation transaction (and its crash-recovery
	// journal entry) with the target host, so host-scoped recovery can find
	// it. Empty leaves Transaction.HostID empty (the prior behavior).
	hostID string
}

// Option configures a [Runner] at construction time.
type Option func(*Runner)

// WithProgress wires a progress [progress.Sink] into the Runner so that
// ScanWithOverrides emits a per-rule RuleChecked Update. Passing a nil sink
// (or omitting the option entirely) leaves the Runner's behavior
// byte-identical to today — the sink is the only added effect, and delivery
// is nil-safe via [progress.Emit].
func WithProgress(sink progress.Sink) Option {
	return func(r *Runner) { r.progress = sink }
}

// WithHostID stamps every remediation transaction (and thus its
// crash-recovery journal entry) with hostID, so `kensa recover -H host` finds
// the right entries. Omitting it leaves Transaction.HostID empty.
func WithHostID(hostID string) Option {
	return func(r *Runner) { r.hostID = hostID }
}

// New returns a Runner. Pass a non-nil engine to enable Remediate, and
// optionally one or more [Option]s (e.g. [WithProgress]). With no options the
// Runner emits no progress and behaves exactly as before this seam was added.
func New(eng api.Engine, opts ...Option) *Runner {
	r := &Runner{engine: eng}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// Scan checks every rule against the host reachable via transport and
// returns per-rule check results. No mutation of the host occurs.
func (r *Runner) Scan(ctx context.Context, transport api.Transport, rules []*api.Rule) (*api.ScanResult, error) {
	return r.ScanWithOverrides(ctx, transport, rules, nil)
}

// ScanWithOverrides is the C-028 capability-override variant of
// [Scan]. After capability probes run, every key in `overrides`
// replaces the detected value before rule selection. Pass nil
// (or an empty map) for the legacy "use detected verbatim"
// behavior — Scan above does exactly that.
func (r *Runner) ScanWithOverrides(ctx context.Context, transport api.Transport, rules []*api.Rule, overrides api.CapabilitySet) (*api.ScanResult, error) {
	// Detection must answer before any rule is judged. A probe or OS read the
	// transport could not run is not an answer: reading it as "capability
	// absent" or "no platform" would skip rules that apply and judge rules
	// for another OS, so every rule reports ERROR instead. A host whose
	// /etc/os-release is absent (the read's exit-0 marker) or has no ID line
	// still gates nothing.
	detected, err := detect.Detect(ctx, transport)
	if err != nil {
		return r.allErrored(rules, fmt.Errorf("scan: detect capabilities: %w", err)), nil
	}
	caps := detect.ApplyOverrides(detected, overrides)

	osInfo, osErr := detect.DetectOS(ctx, transport)
	if osErr != nil {
		return r.allErrored(rules, fmt.Errorf("scan: detect the OS: %w", osErr)), nil
	}

	hostID := "" // transport does not expose hostname; populated by caller
	result := &api.ScanResult{
		HostID:       hostID,
		Capabilities: caps,
		Platform:     api.DetectedPlatform{Family: osInfo.Family, Version: osInfo.Version},
	}

	total := len(rules)
	for i, rl := range rules {
		// FrameworkRefs is normalised from the rule's References block via the
		// internal mappings package (unreachable from external api consumers),
		// so every outcome carries its compliance-framework mapping and a
		// consumer never has to re-join the corpus to learn it.
		frameworkRefs := mappings.RefsFromReferences(rl.References)

		// Platform applicability: a rule scoped to an OS the host is not (e.g.
		// rhel >= 9 evaluated on rhel 8) is skipped, not evaluated — so a CLI
		// user gets a SKIP rather than a misleading pass/fail. Undetectable
		// hosts are never gated (AppliesTo returns true).
		if !detect.AppliesTo(rl.Platforms, osInfo) {
			detail := platformSkipDetail(rl, osInfo)
			result.Transactions = append(result.Transactions, erroredResult(rl, errors.New(detail), true))
			result.Outcomes = append(result.Outcomes, api.RuleOutcome{
				RuleID:        rl.ID,
				Status:        api.ComplianceSkipped,
				Severity:      rl.Severity,
				Detail:        detail,
				FrameworkRefs: frameworkRefs,
				SkipReason:    api.SkipPlatformNotApplicable,
			})
			r.emit(progress.Update{
				Kind: progress.RuleChecked, RuleID: rl.ID,
				Index: i + 1, Total: total, OK: false, Skipped: true, Detail: detail,
			})
			continue
		}

		impl, err := rule.Select(rl, caps)
		if err != nil {
			result.Transactions = append(result.Transactions, erroredResult(rl, err, true))
			// A rule with no applicable implementation (no gate matched AND no
			// default) is not-applicable to this host (skipped), not an error;
			// a structurally invalid `when` IS a genuine error. The Transactions
			// entry stays StatusErrored for backward compatibility, but Outcomes
			// carries the precise verdict so a consumer never records a
			// not-applicable rule as an error.
			skipped := errors.Is(err, rule.ErrNoImplementation)
			outcome := api.RuleOutcome{RuleID: rl.ID, Severity: rl.Severity, FrameworkRefs: frameworkRefs}
			if skipped {
				outcome.Status = api.ComplianceSkipped
				outcome.Detail = "no applicable implementation for this host"
				outcome.SkipReason = api.SkipImplementationUnavailable
			} else {
				outcome.Status = api.ComplianceError
				outcome.Detail = err.Error()
				outcome.Err = err
			}
			result.Outcomes = append(result.Outcomes, outcome)
			// Progress mirrors the verdict: a no-default rule is SKIP, a
			// structurally invalid `when` is ERROR.
			r.emit(progress.Update{
				Kind: progress.RuleChecked, RuleID: rl.ID,
				Index: i + 1, Total: total, OK: false, Skipped: skipped, Errored: !skipped, Detail: outcome.Detail,
			})
			continue
		}

		checkRes, checkErr := check.Run(ctx, transport, impl.Check)
		passed, detail := checkRes.Passed, checkRes.Detail
		if checkErr != nil {
			// A check that reports itself not assessable has not failed and has
			// not broken; it has established that no verdict is the honest
			// answer, normally because only the operator can supply what is
			// missing. That is a skip with a reason, not an error, and calling
			// it an error would put a permanent red row on every host in a
			// fleet that has simply not been configured yet.
			notAssessable := check.OnlyNotAssessable(checkErr)
			status := api.ComplianceError
			if notAssessable {
				status = api.ComplianceSkipped
			}
			result.Transactions = append(result.Transactions, erroredResult(rl, checkErr, true))
			outcome := api.RuleOutcome{
				RuleID:        rl.ID,
				Status:        status,
				Severity:      rl.Severity,
				Detail:        checkErr.Error(),
				FrameworkRefs: frameworkRefs,
				Evidence:      checkRes.Evidence,
			}
			// Err is left nil on a skip. A consumer treats a non-nil Err as
			// something that went wrong, and nothing did.
			if notAssessable {
				outcome.SkipReason = check.SkipReasonOf(checkErr)
			} else {
				outcome.Err = checkErr
			}
			result.Outcomes = append(result.Outcomes, outcome)
			r.emit(progress.Update{
				Kind: progress.RuleChecked, RuleID: rl.ID,
				Index: i + 1, Total: total, OK: false, Skipped: notAssessable, Errored: !notAssessable,
				Detail: checkErr.Error(),
			})
			continue
		}

		r.emit(progress.Update{
			Kind: progress.RuleChecked, RuleID: rl.ID,
			Index: i + 1, Total: total, OK: passed, Detail: detail,
		})

		// committed/rolled_back overload kept on Transactions for back-compat;
		// Outcomes carries the canonical pass/fail verdict.
		status := api.StatusRolledBack // "not compliant"
		complianceStatus := api.ComplianceFail
		if passed {
			status = api.StatusCommitted // "compliant"
			complianceStatus = api.CompliancePass
		}
		result.Outcomes = append(result.Outcomes, api.RuleOutcome{
			RuleID:        rl.ID,
			Status:        complianceStatus,
			Severity:      rl.Severity,
			Detail:        detail,
			FrameworkRefs: frameworkRefs,
			Evidence:      checkRes.Evidence,
		})
		result.Transactions = append(result.Transactions, api.TransactionResult{
			TransactionID: uuid.New(),
			Status:        status,
			StartedAt:     time.Now().UTC(),
			FinishedAt:    time.Now().UTC(),
			Steps: []api.StepResult{{
				StepIndex:  0,
				Mechanism:  "check",
				Capturable: false,
				Success:    passed,
				Detail:     detail,
			}},
		})
	}
	return result, nil
}

// Remediate checks every rule and runs full transactions for each that
// fails the check. Rules that already pass are skipped. Returns the
// combined check+remediation results.
func (r *Runner) Remediate(ctx context.Context, transport api.Transport, rules []*api.Rule) (*api.RemediationResult, error) {
	return r.RemediateWithOverrides(ctx, transport, rules, nil)
}

// RemediateWithOverrides is the C-028 capability-override variant
// of [Remediate]. See [ScanWithOverrides] for semantics.
func (r *Runner) RemediateWithOverrides(ctx context.Context, transport api.Transport, rules []*api.Rule, overrides api.CapabilitySet) (*api.RemediationResult, error) {
	return r.remediate(ctx, transport, rules, overrides, r.hostID, "", "")
}

// errTargetHostMismatch is the refusal [Runner.RemediateForTarget] returns
// when the runner was built for one host and is asked to remediate another.
var errTargetHostMismatch = errors.New("scan: remediation target host does not match the runner's host")

// RemediateForTarget implements [api.ScannerWithTarget]. It behaves exactly
// like [Runner.RemediateWithOverrides] with target.Capabilities, except that
// every transaction it builds carries the target's host, fleet and HostUUID
// before the engine runs it. The HostUUID reaches the crash-recovery journal
// entry, the record of a transaction that reaches PREPARE, and the lock and
// hold keys. The host reaches the transaction record, the signed
// envelope, the crash-recovery journal entry, the events and the engine's
// per-host lock. The fleet reaches the transaction record and the signed
// envelope, the only surfaces with a fleet field.
//
// The stamped host is target.HostID when the runner was built without
// [WithHostID] or with the same host, and the runner's host when
// target.HostID is empty. When both are empty the transactions carry no host,
// as [Runner.Remediate] does.
//
// When the runner was built with [WithHostID] and target.HostID names a
// different host, RemediateForTarget returns an error naming both, before it
// sends any command or runs any transaction. The caller connected the
// transport to one of the two hosts, and stamping the other would label one
// host's pre-state as another's, so a host-scoped recovery could restore the
// wrong host.
func (r *Runner) RemediateForTarget(ctx context.Context, transport api.Transport, target api.RemediationTarget, rules []*api.Rule) (*api.RemediationResult, error) {
	hostID := r.hostID
	if target.HostID != "" {
		if hostID != "" && hostID != target.HostID {
			return nil, fmt.Errorf("%w: target %q, runner %q", errTargetHostMismatch, target.HostID, hostID)
		}
		hostID = target.HostID
	}
	return r.remediate(ctx, transport, rules, target.Capabilities, hostID, target.FleetID, target.HostUUID)
}

// prerequisite records the selected check for a pass and the last host
// change through which its entire dependency chain was known to pass.
type prerequisite struct {
	parents        []int
	chk            api.Check
	checkedThrough int
}

// checkParents validates only the selected ancestors needed for this rule.
// Even a verified commit can invalidate its own parents. Cache successful
// walks until another possible change. Final outcome settling stays separate
// because subsequent transactions may change the host again.
func (p *prerequisite) checkParents(ctx context.Context, transport api.Transport, nodes []prerequisite, outcomes []api.RuleOutcome, lastChange int) error {
	for _, idx := range p.parents {
		if err := ctx.Err(); err != nil {
			return err
		}
		outcome := outcomes[idx]
		if outcome.Status != api.CompliancePass {
			return fmt.Errorf("prerequisite %s did not pass", outcome.RuleID)
		}
		parent := &nodes[idx]
		if parent.checkedThrough >= lastChange {
			continue
		}
		if err := parent.checkParents(ctx, transport, nodes, outcomes, lastChange); err != nil {
			return err
		}
		if idx < lastChange {
			res, err := check.Run(ctx, transport, parent.chk)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				return fmt.Errorf("prerequisite %s recheck: %w", outcome.RuleID, err)
			}
			if !res.Passed {
				return fmt.Errorf("prerequisite %s did not pass recheck", outcome.RuleID)
			}
		}
		parent.checkedThrough = lastChange
	}
	return nil
}

// remediate is the shared body of every remediation entry point. hostID,
// fleetID and hostUUID are stamped on each transaction before the engine
// runs it.
//
// When ctx ends before every requested rule reaches its own outcome, remediate
// returns ctx.Err() itself, unwrapped. Before detection completes the result
// is nil: capabilities read on a dead context are not a detection. After that,
// the result keeps each transaction the engine returned, with its Status and
// evidence. There is no entry for a rule that never started. An initial check
// interrupted by the context gives no verdict or entry, whatever it read. A
// canceled post-run recheck keeps its earlier entry and revises its pass
// outcome. Cancellation adds no error if the last rule committed or staged,
// or its check found it compliant before the context ended. In these cases,
// the call error is nil unless the engine returned a separate error with the
// final transaction. The runner returns that error unchanged. A nil error
// does not prove the context stayed live.
func (r *Runner) remediate(ctx context.Context, transport api.Transport, rules []*api.Rule, overrides api.CapabilitySet, hostID, fleetID, hostUUID string) (*api.RemediationResult, error) {
	if r.engine == nil {
		return nil, fmt.Errorf("scan: engine not wired, cannot remediate")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Platform-gate remediation exactly like Scan — and more importantly so:
	// an ungated remediate would APPLY a non-applicable rule's remediation to
	// the host (e.g. a rhel>=9 change on rhel 8), not just misreport a verdict.
	// So a probe or OS read the transport could not run refuses the whole
	// run before any rule is checked or prepared. Only a host whose
	// /etc/os-release is absent (the read's exit-0 marker) or has no ID line
	// gates nothing. A read that failed because the context ended returns
	// the context's error instead.
	detected, err := detect.Detect(ctx, transport)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("scan: detect capabilities: %w; no rule was checked or changed", err)
	}
	caps := detect.ApplyOverrides(detected, overrides)

	osInfo, osErr := detect.DetectOS(ctx, transport)
	if osErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("scan: detect the OS: %w; no rule was checked or changed", osErr)
	}
	// A transport can report a probe the context killed as an ordinary
	// nonzero exit, which Detect reads as a missing capability. So a
	// detection the context ended is discarded rather than used to select
	// implementations.
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	result := &api.RemediationResult{HostID: hostID}

	total := len(rules)
	// A pass is decided when its own rule is done, and a later rule may
	// change the host under it. rechecks lists the passes, and lastChange
	// is the index of the last rule whose transaction may have changed the
	// host; recheckPasses re-runs every pass decided before that.
	var rechecks []passRecheck
	lastChange := -1
	// stop ends the run early with err. The passes are settled first, as
	// at the end of a run, so a pass a later rule may have broken is not
	// returned as a pass.
	stop := func(err error) (*api.RemediationResult, error) {
		r.recheckPasses(ctx, transport, result, rechecks, lastChange, total)
		return result, err
	}
	// Keep earlier results aligned with the selected inputs. A dependency
	// outside this request does not cause Kensa to select additional rules.
	previous := make(map[string]int, len(rules))
	prerequisites := make([]prerequisite, total)
	for i, rl := range rules {
		if err := ctx.Err(); err != nil {
			return stop(err)
		}
		if i > 0 {
			previous[rules[i-1].ID] = i - 1
		}
		base := api.RuleOutcome{RuleID: rl.ID, Severity: rl.Severity, FrameworkRefs: mappings.RefsFromReferences(rl.References)}

		// A rule whose platforms don't cover this host is skipped BEFORE any
		// check or apply — the engine must never run a non-applicable rule's
		// remediation. Transactions records StatusErrored (the legacy seam,
		// same as Scan); progress reports SKIP.
		if !detect.AppliesTo(rl.Platforms, osInfo) {
			detail := platformSkipDetail(rl, osInfo)
			result.Transactions = append(result.Transactions, erroredResult(rl, errors.New(detail), true))
			result.Outcomes = append(result.Outcomes, skippedOutcome(base, detail, api.SkipPlatformNotApplicable, nil))
			r.emit(progress.Update{
				Kind: progress.RuleChecked, RuleID: rl.ID,
				Index: i + 1, Total: total, OK: false, Skipped: true, Detail: detail,
			})
			continue
		}

		// Resolve only earlier selections. Saving indices here also keeps
		// later occurrences of an ID from changing an earlier rule's parents.
		node := &prerequisites[i]
		node.checkedThrough = lastChange
		for _, dep := range rl.DependsOn {
			if idx, ok := previous[dep]; ok {
				node.parents = append(node.parents, idx)
			}
		}
		err := node.checkParents(ctx, transport, prerequisites, result.Outcomes, lastChange)
		if ctx.Err() != nil {
			return stop(ctx.Err())
		}
		if err != nil {
			result.Transactions = append(result.Transactions, erroredResult(rl, err, true))
			outcome := errorOutcome(base, err.Error(), err)
			result.Outcomes = append(result.Outcomes, outcome)
			r.emit(progressOf(rl.ID, i, total, outcome, nil))
			continue
		}

		impl, err := rule.Select(rl, caps)
		if err != nil {
			result.Transactions = append(result.Transactions, erroredResult(rl, err, true))
			// As in Scan: no implementation for this host is a skip, and an
			// invalid `when` is an error. Progress says the same.
			skipped := errors.Is(err, rule.ErrNoImplementation)
			outcome := errorOutcome(base, err.Error(), err)
			if skipped {
				outcome = skippedOutcome(base, "no applicable implementation for this host", api.SkipImplementationUnavailable, nil)
			}
			result.Outcomes = append(result.Outcomes, outcome)
			r.emit(progress.Update{
				Kind: progress.RuleChecked, RuleID: rl.ID,
				Index: i + 1, Total: total, OK: false, Skipped: skipped, Errored: !skipped, Detail: err.Error(),
			})
			continue
		}

		// Check first: skip rules already in desired state.
		checkRes, checkErr := check.Run(ctx, transport, impl.Check)
		// A read the context may have cut short is no evidence either way.
		// A transport can report a command the context killed as an ordinary
		// nonzero exit, which a check that passes on a nonzero exit would
		// read as compliant. So no verdict is taken from it, whatever it
		// says.
		if err := ctx.Err(); err != nil {
			return stop(err)
		}
		passed := checkRes.Passed
		if errors.Is(checkErr, completion.ErrConnectionLost) {
			// The pre-check got no answer (completion.ErrConnectionLost), so
			// the rule's state was never read. A command that
			// could not run is never an answer, and applying would change a
			// host that may already be compliant. Report ERROR, as a scan
			// does: StatusErrored, HostUnchanged, and the engine is never run.
			// This is tested before ambiguous evidence, as the re-check does:
			// a multi check joins its children's errors, so one child's
			// ambiguity must not hide another's lack of an answer.
			result.Transactions = append(result.Transactions, erroredResult(rl, checkErr, true))
			outcome := errorOutcome(base, checkErr.Error(), checkErr)
			outcome.Evidence = checkRes.Evidence
			result.Outcomes = append(result.Outcomes, outcome)
			r.emit(progressOf(rl.ID, i, total, outcome, nil))
			continue
		}
		if errors.Is(checkErr, check.ErrAmbiguousEvidence) {
			// The host was read and holds something that may already satisfy
			// the rule, which the check cannot prove either way. Applying
			// would change a host that may be compliant, and the check after
			// it could not verify the result. Skip it exactly as the platform
			// gate does: StatusErrored, HostUnchanged, nothing committed, and
			// the engine is never run.
			//
			// The verdict follows Scan: a skip only when every part of the
			// error is a not-assessable one. A multi check whose other part
			// failed to run is an error, still without running the engine.
			result.Transactions = append(result.Transactions, erroredResult(rl, checkErr, true))
			outcome := errorOutcome(base, checkErr.Error(), checkErr)
			outcome.Evidence = checkRes.Evidence
			if check.OnlyNotAssessable(checkErr) {
				outcome = skippedOutcome(base, checkErr.Error(), check.SkipReasonOf(checkErr), checkRes.Evidence)
			}
			result.Outcomes = append(result.Outcomes, outcome)
			r.emit(progressOf(rl.ID, i, total, outcome, nil))
			continue
		}
		if checkErr == nil && passed {
			// The host was already in the desired state; nothing was
			// applied. Three fields have to agree about that, and this
			// record previously contradicted itself on two of them:
			//
			//   AlreadyCompliant  nothing was applied
			//   HostUnchanged     "true if and only if the host is provably
			//                     in its pre-transaction state" — it is, so
			//                     leaving this false published a mutation
			//                     that never happened. This case is NEW to
			//                     the enumeration in api/: engine.finalize
			//                     computes RolledBack || Recovered, and the
			//                     only pre-existing no-apply true is
			//                     errored(), which is StatusErrored. The
			//                     api/ doc was amended to admit it rather
			//                     than the field being set against its
			//                     stated contract.
			//   CommittedAt       "non-nil if and only if Status is
			//                     StatusCommitted" — which it is.
			//
			// A change whose whole purpose is to remove an ambiguity from the
			// contract must not leave the same record contradicting it.
			now := time.Now().UTC()
			result.Transactions = append(result.Transactions, api.TransactionResult{
				TransactionID:    uuid.New(),
				Status:           api.StatusCommitted,
				AlreadyCompliant: true,
				HostUnchanged:    true,
				StartedAt:        now,
				FinishedAt:       now,
				CommittedAt:      &now,
				Steps: []api.StepResult{{
					StepIndex: 0, Mechanism: "check", Success: true,
					Detail: "already in desired state — skipped",
				}},
			})
			pass := base
			pass.Status = api.CompliancePass
			pass.Detail = "already in desired state"
			pass.Evidence = checkRes.Evidence
			node.chk = impl.Check
			rechecks = append(rechecks, passRecheck{index: i, chk: impl.Check})
			result.Outcomes = append(result.Outcomes, pass)
			r.emit(progress.Update{
				Kind: progress.RuleChecked, RuleID: rl.ID,
				Index: i + 1, Total: total, OK: true, Detail: "already in desired state",
			})
			continue
		}

		// Build and run transaction.
		txn := implToTransaction(rl, impl, caps, hostID, fleetID, hostUUID)
		txr, runErr := r.engine.Run(ctx, transport, txn, false)
		if runErr != nil {
			// The shipped engine returns a Go error only before capture.
			// An injected api.Engine can also return a transaction. Keep
			// its evidence and settle any earlier passes before stopping.
			if txr != nil {
				result.Transactions = append(result.Transactions, *txr)
				if !txr.HostUnchanged {
					lastChange = len(result.Outcomes)
				}
				outcome := errorOutcome(base, runErr.Error(), runErr)
				result.Outcomes = append(result.Outcomes, outcome)
				r.emit(progressOf(rl.ID, i, total, outcome, txr))
				// If the final transaction completed the requested work,
				// keep the independent engine error even on cancellation.
				complete := txr.Status == api.StatusCommitted || txr.Status == api.StatusStaged
				if err := ctx.Err(); err != nil && (i < total-1 || !complete) {
					return stop(err)
				}
				return stop(runErr)
			}
			if err := ctx.Err(); err != nil {
				// The shipped engine returns nil with an error only before
				// capture. An injected engine may have mutated the host
				// unless it reports a recovery hold. There is no new entry,
				// so every prior pass precedes that possible change.
				if _, shipped := r.engine.(*engine.Engine); !shipped && !errors.Is(runErr, api.ErrRecoverActive) {
					lastChange = len(result.Outcomes)
				}
				return stop(err)
			}
			// A recover holds the store's exclusive lock — every remaining Run
			// would fail identically, so abort the whole remediate with the
			// transient error rather than erroring each rule in turn. Return the
			// partial result so the caller can still see the rules that committed
			// before the abort (they are durably persisted regardless).
			if errors.Is(runErr, api.ErrRecoverActive) {
				return stop(runErr)
			}
			rec := erroredResult(rl, runErr, false)
			if _, shipped := r.engine.(*engine.Engine); shipped {
				rec.Error = beforeHostError{rec.Error}
			}
			result.Transactions = append(result.Transactions, rec)
			result.Outcomes = append(result.Outcomes, errorOutcome(base, runErr.Error(), runErr))
			r.emit(progress.Update{
				Kind: progress.RuleChecked, RuleID: rl.ID,
				Index: i + 1, Total: total, OK: false, Errored: true, Detail: runErr.Error(),
			})
			// An injected engine may fail after changing the host.
			lastChange = len(result.Outcomes) - 1
			continue
		}
		result.Transactions = append(result.Transactions, *txr)
		if !txr.HostUnchanged {
			lastChange = len(result.Outcomes)
		}
		detail := ""
		if txr.Status == api.StatusStaged {
			detail = "reboot required to load"
		} else if txr.Status != api.StatusCommitted {
			detail = string(txr.Status)
			if txr.Error != nil {
				detail = txr.Error.Error()
			}
			// Surface a handler's refusal reason (e.g. an audit_rule_set
			// cross-file conflict) so the operator sees WHY, not just the bare
			// terminal status.
			for _, s := range txr.Steps {
				if !s.Success && s.Detail != "" {
					detail = s.Detail
					break
				}
			}
		}
		// Only a pre-check that ran and found the rule failing can stand
		// behind a fail verdict for a host the transaction left unchanged.
		preFailed := checkErr == nil && !passed
		outcome := transactionOutcome(base, txr, preFailed, detail, checkRes.Evidence)
		if outcome.Status == api.CompliancePass {
			node.chk = impl.Check
			rechecks = append(rechecks, passRecheck{index: i, chk: impl.Check})
		}
		result.Outcomes = append(result.Outcomes, outcome)
		r.emit(progressOf(rl.ID, i, total, outcome, txr))
		// The transaction's own Status stays authoritative; the error says
		// only that the run stopped. A last rule that committed or staged
		// stopped nothing.
		ended := txr.Status == api.StatusCommitted || txr.Status == api.StatusStaged
		if err := ctx.Err(); err != nil && (i < total-1 || !ended) {
			return stop(err)
		}
	}
	r.recheckPasses(ctx, transport, result, rechecks, lastChange, total)
	return result, nil
}

// emit delivers a progress Update to the Runner's sink, treating a nil sink
// as a no-op and swallowing any panic the sink raises. Progress is cosmetic
// and strictly subordinate to the scan path: a misbehaving sink MUST NEVER
// break or abort a scan (spec progress-emission C-05), mirroring the engine's
// deliberate event-publish error-swallow.
func (r *Runner) emit(u progress.Update) {
	if r.progress == nil {
		return
	}
	defer func() { _ = recover() }()
	progress.Emit(r.progress, u)
}

// implToTransaction converts a selected rule implementation into an
// [api.Transaction] ready for the engine.
func implToTransaction(rl *api.Rule, impl *api.Implementation, _ api.CapabilitySet, hostID, fleetID, hostUUID string) *api.Transaction {
	txn := &api.Transaction{
		ID:            uuid.New(),
		RuleID:        rl.ID,
		HostID:        hostID,
		FleetID:       fleetID,
		HostUUID:      hostUUID,
		Transactional: rl.Transactional,
		Severity:      rl.Severity,
		FrameworkRefs: mappings.RefsFromReferences(rl.References),
		// Carry the selected impl's check so the VALIDATE phase re-verifies
		// desired state post-apply.
		Check: impl.Check,
	}

	rem := impl.Remediation
	if len(rem.Steps) > 0 {
		for i, s := range rem.Steps {
			params := make(api.Params, len(s.Params))
			for k, v := range s.Params {
				params[k] = v
			}
			txn.Steps = append(txn.Steps, api.Step{
				Index:     i,
				Mechanism: s.Mechanism,
				Params:    params,
			})
		}
	} else {
		params := make(api.Params, len(rem.Params))
		for k, v := range rem.Params {
			params[k] = v
		}
		txn.Steps = []api.Step{{
			Index:     0,
			Mechanism: rem.Mechanism,
			Params:    params,
		}}
	}
	return txn
}

// platformSkipDetail explains why a rule was skipped as not-applicable to the
// host's detected OS, e.g. "not applicable: host RHEL 8.10, rule targets rhel >=9".
func platformSkipDetail(rl *api.Rule, os detect.OSInfo) string {
	host := os.Label()
	if host == "" {
		host = "unknown host OS"
	}
	return fmt.Sprintf("not applicable: host %s, rule targets %s", host, platformsSummary(rl.Platforms))
}

// platformsSummary renders a rule's platform constraints compactly, e.g.
// "rhel >=9", "rhel 8-9", "rhel <=8", or "rhel" when unversioned.
func platformsSummary(platforms []api.Platform) string {
	if len(platforms) == 0 {
		return "any platform"
	}
	parts := make([]string, 0, len(platforms))
	for _, p := range platforms {
		switch {
		case p.MinVersion != 0 && p.MaxVersion != 0:
			parts = append(parts, fmt.Sprintf("%s %d-%d", p.Family, p.MinVersion, p.MaxVersion))
		case p.MinVersion != 0:
			parts = append(parts, fmt.Sprintf("%s >=%d", p.Family, p.MinVersion))
		case p.MaxVersion != 0:
			parts = append(parts, fmt.Sprintf("%s <=%d", p.Family, p.MaxVersion))
		default:
			parts = append(parts, p.Family)
		}
	}
	return strings.Join(parts, ", ")
}

// allErrored reports every rule ERROR with err, for a scan whose detection
// could not run: no rule can be judged without knowing the host's
// capabilities and OS.
func (r *Runner) allErrored(rules []*api.Rule, err error) *api.ScanResult {
	result := &api.ScanResult{}
	for i, rl := range rules {
		result.Transactions = append(result.Transactions, erroredResult(rl, err, true))
		result.Outcomes = append(result.Outcomes, api.RuleOutcome{
			RuleID:        rl.ID,
			Status:        api.ComplianceError,
			Severity:      rl.Severity,
			Detail:        err.Error(),
			FrameworkRefs: mappings.RefsFromReferences(rl.References),
			Err:           err,
		})
		r.emit(progress.Update{
			Kind: progress.RuleChecked, RuleID: rl.ID,
			Index: i + 1, Total: len(rules), OK: false, Errored: true, Detail: err.Error(),
		})
	}
	return result
}

// erroredResult builds the synthetic errored record for a rule the runner
// could not carry through.
//
// hostUnchanged is an explicit parameter rather than a default because the
// answer differs per call site and getting it wrong is not symmetric. Every
// pre-execution failure — platform gate, implementation selection, a read-only
// check error — leaves the host provably untouched, and reporting false there
// tells a consumer a mutation happened when none did. A synthetic engine error
// has no result to prove the host stayed unchanged. The shipped engine
// returns Go errors before capture, but api.Engine does not require that.
//
// Every hostUnchanged call site is a refusal before the engine ran, so the
// record's Error also matches [ErrNotRun]: nothing persisted its
// TransactionID.
func erroredResult(rl *api.Rule, err error, hostUnchanged bool) api.TransactionResult {
	recErr := fmt.Errorf("%s: %w", rl.ID, err)
	if hostUnchanged {
		recErr = notRunError{recErr}
	}
	return api.TransactionResult{
		TransactionID: uuid.New(),
		Status:        api.StatusErrored,
		HostUnchanged: hostUnchanged,
		StartedAt:     time.Now().UTC(),
		FinishedAt:    time.Now().UTC(),
		Error:         recErr,
	}
}

// ErrNotRun marks the Error of a record for a rule the runner refused before
// the engine ran (the platform gate, implementation selection, a pre-check
// error, ambiguous evidence, failed detection). No transaction was persisted
// under that record's TransactionID, so there is nothing to attach to a
// session or roll back. errors.Is matches it; the record's error text is
// unchanged.
var ErrNotRun = errors.New("scan: the rule was refused before the engine ran")

// ErrEngineBeforeHost marks the Error of a record for a rule whose run the
// shipped engine ended with an error and no result. The shipped engine does
// that only before it sends anything to the host: a nil transaction, or a
// host or recover lock it could not take. The record keeps HostUnchanged
// false, because an injected engine can fail that way after a change; a record
// from an injected engine is never marked. errors.Is matches it; the record's
// error text is unchanged.
var ErrEngineBeforeHost = errors.New("scan: the engine stopped before it reached the host")

// beforeHostError carries [ErrEngineBeforeHost] beside a record's own error.
type beforeHostError struct{ err error }

func (e beforeHostError) Error() string        { return e.err.Error() }
func (e beforeHostError) Unwrap() error        { return e.err }
func (e beforeHostError) Is(target error) bool { return target == ErrEngineBeforeHost }

// HostUnconfirmed reports whether a remediation record leaves the host in a
// state Kensa could not confirm: changed when it should not be, or not known
// to be restored. A rollback_failed or partially_applied record always does.
// A committed or staged record is a change Kensa made on purpose and never
// does. Any other record does unless HostUnchanged is true or the shipped
// engine stopped before it reached the host ([ErrEngineBeforeHost]). A
// record with a status this list does not name falls to that last rule.
func HostUnconfirmed(t api.TransactionResult) bool {
	switch t.Status {
	case api.StatusCommitted, api.StatusStaged:
		return false
	case api.StatusRollbackFailed, api.StatusPartiallyApplied:
		return true
	}
	return !t.HostUnchanged && !errors.Is(t.Error, ErrEngineBeforeHost)
}

// notRunError carries [ErrNotRun] beside a record's own error.
type notRunError struct{ err error }

func (e notRunError) Error() string        { return e.err.Error() }
func (e notRunError) Unwrap() error        { return e.err }
func (e notRunError) Is(target error) bool { return target == ErrNotRun }

// The shipped runner backs [api.Kensa.Remediate] through this surface.
var _ api.ScannerWithTarget = (*Runner)(nil)
