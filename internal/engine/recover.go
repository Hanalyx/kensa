package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/internal/targetid"

	"github.com/Hanalyx/kensa/api"
)

// Recover compensates only interrupted entries with no terminal row.
// Detected unknown quiescence refuses default replay. A terminal outcome is
// never selected, even when private pending metadata remains.
// Recover returns compensated results and a *RecoveryRefusedError when an
// open entry is refused; see RecoverReport.
//
// // hostID scopes recovery to one host (empty = every open entry). The caller
// supplies the transport — recovery runs in a separate process (kensa
// recover) that reconnects to the host. Recover returns one result per
// recovered transaction.
//
// Concurrency: the recover CLI takes the recover.lock EXCLUSIVE, which fences
// concurrent recover runs AND a live engine on the same store — the live
// remediate/rollback path holds the lock SHARED (via engine.WithRecoverLock,
// wired by the Default* constructors), so an exclusive recover fails fast with
// ErrRecoverLocked rather than racing an in-flight transaction. Recover
// itself never calls Run/RollbackTransaction (it drives each
// handler's Rollback directly), so it does not self-fence against its own
// exclusive lock.
func (e *Engine) Recover(ctx context.Context, transport api.Transport, hostID string) ([]*api.TransactionResult, error) {
	report, err := e.RecoverReport(ctx, transport, hostID)
	if err != nil {
		return nil, err
	}
	if len(report.Refusals) > 0 {
		return report.Results, &RecoveryRefusedError{Refusals: report.Refusals}
	}
	return report.Results, nil
}

// RecoveryRefusedError reports that Recover declined one or more entries.
// Recover returns it alongside the results of the entries it did
// compensate, so a caller that only checks the error still learns that
// the run was incomplete. RecoverReport returns the same information as
// data instead.
type RecoveryRefusedError struct {
	Refusals []RecoveryRefusal
}

func (e *RecoveryRefusedError) Error() string {
	return fmt.Sprintf("refused %d interrupted transaction(s); inspect the reported identity or quiescence findings", len(e.Refusals))
}

// RecoverReport compensates open journal entries like Recover, and returns
// both the compensated results and the refused entries.
//
// Before anything is dispatched for an entry, recovery checks that the
// journal's intent and the loaded pre-states agree one to one: every step
// index appears once on each side, mechanisms match, each mechanism is
// registered, and each pre-state's capturable flag matches its handler.
// An entry that fails any check is refused whole. No handler runs for it,
// no terminal record is written, and its journal entry and pre-states stay
// intact, so a later run can recover it once the cause is fixed. Keeping
// that evidence preserves the opportunity to recover; it does not
// guarantee it, since a missing or ambiguous pre-state cannot be rebuilt.
//
// Refusing the whole entry, rather than restoring the steps that do check
// out, is deliberate. Steps can depend on each other, so restoring some
// and not others can leave a combination the host was never in.
func (e *Engine) RecoverReport(ctx context.Context, transport api.Transport, hostID string) (*RecoveryReport, error) {
	return e.recoverReport(ctx, transport, hostID, uuid.Nil, RecoverOptions{})
}

// RecoverAcknowledged clears detected uncertainty for exactly one host-bound
// transaction after validating its identity. The operator, not Kensa, asserts
// quiescence. This does not waive any identity or restoration check.
func (e *Engine) RecoverAcknowledged(ctx context.Context, transport api.Transport, hostID string, id uuid.UUID) (*RecoveryReport, error) {
	if id == uuid.Nil {
		return nil, fmt.Errorf("acknowledgment requires one transaction")
	}
	return e.recoverReport(ctx, transport, hostID, id, RecoverOptions{AcknowledgeQuiescence: true})
}

// RecoverOptions selects how [Engine.RecoverSelected] treats its one
// transaction.
type RecoverOptions struct {
	// AcknowledgeQuiescence is the operator's assertion that remote work
	// stopped. It clears a quiescence-unknown marker, as
	// [Engine.RecoverAcknowledged] does.
	AcknowledgeQuiescence bool
	// AcceptTarget is a token from this transaction's target-identity
	// refusal. It overrides the target-identity check only, and only for
	// the observation it names (target-identity C-07).
	AcceptTarget string
}

// RecoverSelected recovers exactly one transaction. Without
// AcknowledgeQuiescence it treats the entry as default recovery does, and a
// finished transaction with nothing to restore is refused; with it, it
// behaves as [Engine.RecoverAcknowledged]. Every use of the connection for
// the entry is preceded by the target-identity check.
func (e *Engine) RecoverSelected(ctx context.Context, transport api.Transport, hostID string, id uuid.UUID, opts RecoverOptions) (*RecoveryReport, error) {
	if id == uuid.Nil {
		return nil, fmt.Errorf("selected recovery requires one transaction")
	}
	return e.recoverReport(ctx, transport, hostID, id, opts)
}

// identityRefusalTail is what a target-identity refusal in recovery leaves
// untouched: only the read-only identity probe ran for the entry.
const identityRefusalTail = "; nothing was canceled, restored or recorded for this transaction"

func (e *Engine) recoverReport(ctx context.Context, transport api.Transport, hostID string, selected uuid.UUID, opts RecoverOptions) (*RecoveryReport, error) {
	acknowledging := opts.AcknowledgeQuiescence
	report := &RecoveryReport{}
	js, ok := e.store.(JournalStore)
	if !ok {
		// No journaling capability: nothing to recover.
		return report, nil
	}
	// Entries on one host restore newest first, so a file two entries
	// changed ends at its bytes from before both; an entry is refused while
	// a newer transaction on its host still carries its change.
	var entries []api.JournalEntry
	var err error
	if rs, ok := e.store.(interface {
		LoadRecoverableJournalEntries(context.Context) ([]api.JournalEntry, error)
	}); ok && selected == uuid.Nil {
		entries, err = rs.LoadRecoverableJournalEntries(ctx)
	} else {
		entries, err = js.LoadOpenJournalEntries(ctx)
		if rs, ok := e.store.(interface {
			LoadResumableJournalEntries(context.Context) ([]api.JournalEntry, error)
		}); ok && err == nil && selected == uuid.Nil {
			var resumable []api.JournalEntry
			resumable, err = rs.LoadResumableJournalEntries(ctx)
			entries = append(entries, resumable...)
		}
	}
	if selected != uuid.Nil {
		lookup, ok := e.store.(interface {
			LoadJournalEntry(context.Context, uuid.UUID) (api.JournalEntry, error)
		})
		if !ok {
			return nil, fmt.Errorf("store cannot resolve transaction-ID acknowledgment")
		}
		entry, readErr := lookup.LoadJournalEntry(ctx, selected)
		if readErr != nil {
			return nil, fmt.Errorf("load selected transaction: %w", readErr)
		}
		entries = []api.JournalEntry{entry}
		err = nil
	}
	if err != nil {
		return nil, fmt.Errorf("load open journal entries: %w", err)
	}

	report.Results = make([]*api.TransactionResult, 0, len(entries))
	found := false
	for _, entry := range entries {
		if hostID != "" && entry.HostID != hostID && (selected == uuid.Nil || entry.HostID != "") {
			continue
		}
		if selected != uuid.Nil && entry.TxnID != selected {
			continue
		}
		found = true
		refuse := func(findings []RecoveryFinding) {
			report.Refusals = append(report.Refusals, RecoveryRefusal{
				TransactionID: entry.TxnID, HostID: entry.HostID, RuleID: entry.RuleID, Findings: findings,
			})
		}
		preStates, err := e.store.LoadPreStates(ctx, entry.TxnID)
		if err != nil {
			// The bundle cannot be read, so nothing can be compensated
			// safely. Leave the entry open for a later attempt.
			refuse([]RecoveryFinding{{Code: FindingPreStatesUnloadable, StepIndex: -1, Detail: err.Error(), Undecodable: errors.Is(err, store.ErrUndecodable)}})
			continue
		}
		if findings := e.validateRecoveryIdentity(entry.Intent, preStates); len(findings) > 0 {
			refuse(findings)
			continue
		}
		var marker *store.Resolution
		if rs, ok := e.store.(resolutionStore); ok {
			marker, err = rs.LoadResolution(ctx, entry.TxnID)
			if err != nil {
				refuse([]RecoveryFinding{{Code: FindingResolutionInvalid, StepIndex: -1, Detail: err.Error(), Undecodable: errors.Is(err, store.ErrUndecodable)}})
				continue
			}
		}
		terminal := false
		var record *api.TransactionRecord
		if reader, ok := e.store.(interface {
			Get(context.Context, uuid.UUID, ...api.GetOption) (*api.TransactionRecord, error)
		}); ok {
			var readErr error
			record, readErr = reader.Get(ctx, entry.TxnID)
			if readErr == nil {
				terminal = true
			} else if !errors.Is(readErr, sql.ErrNoRows) {
				refuse([]RecoveryFinding{{Code: FindingResolutionInvalid, StepIndex: -1, Detail: readErr.Error(), Undecodable: errors.Is(readErr, store.ErrUndecodable)}})
				continue
			}
		}
		// A terminal entry is never replayed, with one exception: a
		// restoration that did not finish. Its pending steps resume, and
		// only those.
		resumable := terminal && ResumableRestoration(record, marker)
		if terminal && !resumable && !acknowledging {
			if selected == uuid.Nil {
				continue
			}
			return nil, fmt.Errorf("transaction %s has finished and has nothing to restore", entry.TxnID)
		}
		// Validate private pending indices before an explicit clearance, too.
		pending := map[int]bool{}
		if marker != nil && marker.Pending != nil {
			var valid bool
			pending, valid = pendingSet(marker.Pending, preStates)
			if !valid {
				refuse([]RecoveryFinding{{Code: FindingResolutionInvalid, StepIndex: -1, Detail: "pending restoration indices do not match the captured bundle"}})
				continue
			}
		}
		if (!terminal || resumable) && entry.HostID == "" {
			refuse([]RecoveryFinding{{Code: FindingResolutionInvalid, StepIndex: -1, Detail: "interrupted transaction has no stored host identity; an operator-supplied target cannot establish it"}})
			continue
		}
		if (!terminal || resumable) && transport == nil {
			return nil, fmt.Errorf("interrupted transaction needs a transport before restoration")
		}
		// restoring: this entry is restored now (an interrupted entry, or a
		// recovery that did not finish), not only acknowledged.
		restoring := !terminal || resumable
		// Before the connection is used for this entry, to cancel its
		// recorded legs, to restore it or to resume its restoration, and
		// before any store write for it: establish that the connected
		// target is the machine the entry changed (target-identity C-05,
		// C-06). Legs a check cannot place on that machine are never
		// reported gone.
		// observed is the identity the check established; another
		// transaction's gate clearance for this machine passes it.
		var observed *api.TargetIdentity
		if restoring || (acknowledging && marker != nil && len(marker.DeadmanLegs) > 0) {
			if transport == nil {
				return nil, fmt.Errorf("transaction %s needs a transport before its target is checked", entry.TxnID)
			}
			accept := ""
			if selected == entry.TxnID {
				accept = opts.AcceptTarget
			}
			var err error
			if observed, err = targetid.CheckObserved(ctx, transport, entry.TxnID, entry.TargetIdentity, accept); err != nil {
				var tie *api.TargetIdentityError
				if !errors.As(err, &tie) {
					return nil, err
				}
				// A different machine, told apart from the recorded one: no
				// override applies, and the entry cannot be restored here.
				clearable := tie.Class == api.TargetMismatch && tie.Token == "" && !targetid.CannotTellApart(entry.TargetIdentity, tie.Observed)
				switch {
				case clearable && acknowledging && selected == entry.TxnID && opts.AcceptTarget != "":
					// A token accepts an observation; it never asks for a
					// clearance, and this refusal offers none to accept.
					tie.Reason += "; no gate clearance was recorded: --accept-target was given, and a clearance is recorded only by an acknowledgment without it" + identityRefusalTail
				case clearable && acknowledging && selected == entry.TxnID:
					// The operator's explicit acknowledgment of this one
					// entry on that machine records a gate clearance for it,
					// and nothing else.
					tail, cleared, cerr := e.clearGate(ctx, transport, entry, tie)
					if cerr != nil {
						return nil, cerr
					}
					if cleared {
						report.ClearedWithoutRestore = append(report.ClearedWithoutRestore, entry.TxnID)
					}
					tie.Reason += tail
				default:
					tie.Reason += identityRefusalTail
				}
				if tie.Class == api.TargetMismatch && tie.Token == "" && !terminal {
					// The entry cannot be restored anywhere else
					// (target-identity AC-23).
					tie.Reason += "; this interrupted entry stays open, and kensa recover --host exits nonzero while it remains; this release has no command that restores it on another machine or resolves it without restoring"
				}
				if clearable && !(acknowledging && selected == entry.TxnID) {
					tie.Reason += fmt.Sprintf("; to start new work on this machine beside it, run kensa recover --host %s --txn %s --acknowledge-quiescence against this machine: that records a gate clearance for this machine only, and restores, cancels and resolves nothing", entry.HostID, entry.TxnID)
				}
				report.Refusals = append(report.Refusals, RecoveryRefusal{
					TransactionID: entry.TxnID, HostID: entry.HostID, RuleID: entry.RuleID,
					Findings: []RecoveryFinding{{Code: RecoveryFindingCode(tie.Class), StepIndex: -1, Detail: tie.Reason}},
					Target:   tie,
				})
				continue
			}
		}
		// The host stays gated from the first restoring command until a
		// write records the restoration's outcome with nothing pending: the
		// gate is marked running before that command, in the write that
		// clears confirmed legs or on its own. An acknowledgment, and a
		// restoration that waits its turn, leave it idle in place of the
		// legs they confirmed gone.
		gs, gating := e.store.(restorationGateStore)
		gated, checked := false, false
		// otherWork reports, and refuses, a newer entry on the host whose
		// restoration is pending, and another transaction's retained work
		// on the host. It runs once, before any restoring command, and
		// after this entry's own legs are confirmed gone, so two entries on
		// one host do not refuse each other forever. parked: this entry's
		// legs are confirmed gone and its record is not yet gated, so its
		// own gate replaces them and keeps new work out.
		otherWork := func(parked bool) bool {
			checked = true
			keys := hostKeys(transport, entry.HostID)
			code := FindingNewerRestorationPending
			refusal := e.newerRestorationRefusal(ctx, keys, entry.TxnID)
			if refusal == nil {
				code = FindingQuiescenceUnknown
				refusal = e.restorationRefusal(ctx, keys, entry.TxnID, observed)
			}
			if refusal == nil {
				return false
			}
			detail := refusal.Error()
			if parked && gating {
				pc, done := safetyContext(ctx)
				if parkErr := gs.ParkRestoration(pc, entry.TxnID); parkErr != nil {
					detail += "; this transaction's legs were confirmed gone but their record could not be replaced by its gate, so they stay recorded: " + parkErr.Error()
				}
				done()
			}
			refuse([]RecoveryFinding{{Code: code, StepIndex: -1, Detail: detail}})
			return true
		}
		if marker != nil && !marker.QuiescenceUnknown && len(marker.DeadmanLegs) > 0 && !acknowledging && restoring {
			// The entry's own recorded legs are its only obstacle. Cancel
			// them over this connection; restoration goes on only when every
			// one is confirmed gone.
			if detail := e.cancelRecordedLegs(ctx, transport, entry, marker, report, false); detail != "" {
				refuse([]RecoveryFinding{{Code: FindingQuiescenceUnknown, StepIndex: -1, Detail: detail}})
				continue
			}
			if otherWork(true) {
				continue
			}
			var clearErr error
			pc, done := safetyContext(ctx)
			if gating {
				clearErr = gs.BeginRestoration(pc, entry.TxnID)
			} else if rs, ok := e.store.(retainedDeadmanStore); ok {
				clearErr = rs.ClearDeadman(pc, entry.TxnID)
			}
			done()
			if clearErr != nil {
				refuse([]RecoveryFinding{{Code: FindingQuiescenceUnknown, StepIndex: -1, Detail: "the retained deadman legs were confirmed gone but their record could not be cleared; the gate stays: " + clearErr.Error()}})
				continue
			}
			marker.DeadmanLegs = nil
			gated = gating
		}
		if marker != nil && (marker.QuiescenceUnknown || len(marker.DeadmanLegs) > 0) {
			if !acknowledging {
				detail := "remote completion is unknown; " + store.QuiescenceAcknowledgmentPrecondition + ", then use --txn with --acknowledge-quiescence for this transaction only"
				if len(marker.DeadmanLegs) > 0 {
					detail += "; retained deadman work: " + describeRetained(store.RetainedDeadman{
						TransactionID: entry.TxnID, HostID: entry.HostID, FiresAt: marker.DeadmanFiresAt, Legs: marker.DeadmanLegs,
					})
				}
				refuse([]RecoveryFinding{{Code: FindingQuiescenceUnknown, StepIndex: -1, Detail: detail}})
				continue
			}
			if len(marker.DeadmanLegs) > 0 {
				// The legs are canceled, and confirmed gone, before the
				// acknowledgment drops them from the record.
				if detail := e.cancelRecordedLegs(ctx, transport, entry, marker, report, true); detail != "" {
					refuse([]RecoveryFinding{{Code: FindingQuiescenceUnknown, StepIndex: -1, Detail: detail}})
					continue
				}
			}
			// The acknowledgment lands before other work is checked: its
			// legs, confirmed gone, are replaced by the entry's idle
			// restoration gate, which keeps new work out while the
			// restoration waits its turn.
			pc, done := ownedPhase(ctx, persistBudget)
			if restoring && gating {
				err = gs.AcknowledgeQuiescenceForRestoration(pc, entry.TxnID, hostID)
			} else {
				err = e.store.(resolutionStore).AcknowledgeQuiescence(pc, entry.TxnID, hostID)
			}
			done()
			if err != nil {
				return nil, err
			}
			marker.QuiescenceUnknown = false
			marker.DeadmanLegs = nil
			report.Acknowledged = append(report.Acknowledged, entry.TxnID)
		} else if acknowledging {
			return nil, fmt.Errorf("%s is not marked quiescence unknown", selected)
		}
		if !restoring {
			continue
		}
		if !checked && otherWork(false) {
			continue
		}
		if gating && !gated {
			pc, done := safetyContext(ctx)
			gateErr := gs.BeginRestoration(pc, entry.TxnID)
			done()
			if gateErr != nil {
				refuse([]RecoveryFinding{{Code: FindingResolutionInvalid, StepIndex: -1, Detail: "the host could not be gated for the restoration, so nothing was restored: " + gateErr.Error()}})
				continue
			}
		}
		sort.SliceStable(preStates, func(i, j int) bool { return preStates[i].StepIndex < preStates[j].StepIndex })
		txn := &api.Transaction{ID: entry.TxnID, RuleID: entry.RuleID, HostID: entry.HostID, Transactional: entry.Transactional, Steps: entry.Intent, StartedAt: entry.CreatedAt}
		rc := e.withExecution(ctx, txn)
		x := executionOf(rc)
		x.recovery = true
		x.restoring = gating
		if marker != nil {
			x.residual = marker.Residual
		}
		var attempted []api.StepResult
		for _, ps := range preStates {
			if !ps.Capturable {
				continue
			}
			if marker != nil && marker.Pending != nil && !pending[ps.StepIndex] {
				continue
			}
			s := api.StepResult{StepIndex: ps.StepIndex, Mechanism: ps.Mechanism, Capturable: true, Success: true}
			attempted = append(attempted, s)
			x.steps[ps.StepIndex] = &attemptedStep{result: s, classified: e.completionSource(transport) != nil, ack: true}
		}
		rb := e.rollback(rc, transport, attempted, preStates, "recovery")
		if terminal {
			report.Results = append(report.Results, e.resumeOutcome(rc, entry, record, rb))
			report.unconfirmed(entry.TxnID, x.unknownSteps())
			continue
		}
		status := api.StatusRecovered
		if !rollbackClean(rb) {
			status = api.StatusRollbackFailed
		}
		result := e.finalize(rc, transport, txn, entry.CreatedAt, status, nil, preStates, nil, rb)
		if x.unknown() {
			result.Error = errors.Join(result.Error, errors.New(x.cutText(entry)))
		}
		report.Results = append(report.Results, result)
		report.unconfirmed(entry.TxnID, x.unknownSteps())
	}
	if selected != uuid.Nil && !found {
		return nil, fmt.Errorf("no unknown unresolved transaction %s for host %q", selected, hostID)
	}
	return report, nil
}

// pendingSet validates a safety record's pending step indices against the
// captured bundle: each names a distinct step with a capturable pre-state.
// It returns them as a set, and false when any does not.
func pendingSet(indices []int, preStates []api.PreState) (map[int]bool, bool) {
	set := map[int]bool{}
	for _, index := range indices {
		ps := findState(preStates, index)
		if set[index] || ps == nil || !ps.Capturable {
			return set, false
		}
		set[index] = true
	}
	return set, true
}

// ResumableRestoration reports whether a terminal record is a recovery
// that did not finish: an outcome recovery wrote, rollback_failed or
// demoted to errored, whose safety record is unresolved and still names
// pending steps. An outcome from a run is not resumed here; kensa rollback
// --txn restores it from its recorded steps.
func ResumableRestoration(record *api.TransactionRecord, marker *store.Resolution) bool {
	if record == nil || (record.Status != api.StatusRollbackFailed && record.Status != api.StatusErrored) ||
		marker == nil || marker.Resolved || len(marker.Pending) == 0 || record.Envelope == nil {
		return false
	}
	for _, r := range record.Envelope.RollbackResults {
		if r.Source == "recovery" {
			return true
		}
	}
	return false
}

// resumeOutcome records a resumed restoration. The transaction already has
// its terminal record, so the outcome is written the way a manual rollback
// writes one: restored steps leave the pending list, and the record becomes
// rolled_back only when nothing is left. A step whose completion is unknown
// stays pending and the record is marked unknown again.
func (e *Engine) resumeOutcome(ctx context.Context, entry api.JournalEntry, record *api.TransactionRecord, rb []api.RollbackResult) *api.TransactionResult {
	x := executionOf(ctx)
	now := time.Now().UTC()
	result := &api.TransactionResult{
		TransactionID: entry.TxnID, Status: api.StatusRollbackFailed, RollbackResults: rb,
		StartedAt: entry.CreatedAt, FinishedAt: now,
		Envelope: &api.EvidenceEnvelope{TransactionID: entry.TxnID, HostID: entry.HostID, RuleID: entry.RuleID, Decision: api.StatusRollbackFailed},
	}
	x.mu.Lock()
	result.Error = x.issues
	x.mu.Unlock()
	if x.unknown() {
		if rs, ok := e.store.(resolutionStore); ok {
			pc, done := safetyContext(ctx)
			result.Error = errors.Join(result.Error, rs.MarkQuiescenceUnknown(pc, entry.TxnID, x.resolution()))
			done()
		}
		result.Error = errors.Join(result.Error, errors.New(x.cutText(entry)))
		return result
	}
	var restored []api.RollbackResult
	for _, r := range rb {
		if r.Success && !r.PartialRestore {
			restored = append(restored, r)
		}
	}
	rs, ok := e.store.(restorationGateStore)
	if !ok {
		result.Error = errors.Join(result.Error, errors.New("the store cannot record a resumed restoration"))
		return result
	}
	// The outcome is known, so it is written even when nothing was
	// restored: the write clears the completion-unknown mark set before
	// restoring, and keeps the gate while a step is pending.
	pc, done := ownedPhase(ctx, persistBudget)
	err := rs.PersistResumedRestoration(pc, entry.TxnID, restored, now)
	done()
	if err != nil {
		result.Error = errors.Join(result.Error, fmt.Errorf("record the resumed restoration: %w", err))
		return result
	}
	marker, err := e.store.(resolutionStore).LoadResolution(ctx, entry.TxnID)
	switch {
	case err != nil:
		result.Error = errors.Join(result.Error, fmt.Errorf("reload the resumed restoration: %w", err))
	case marker == nil || marker.Resolved:
		result.Status = api.StatusRolledBack
		result.HostUnchanged = true
		result.RolledBackAt = &now
		result.Envelope.Decision = api.StatusRolledBack
	default:
		result.Error = errors.Join(result.Error, fmt.Errorf("restoration resumed but is not finished: %s", unresolvedReason(marker)))
	}
	return result
}

// gateClearanceStore records a gate clearance (store.SQLite).
type gateClearanceStore interface {
	RecordGateClearance(context.Context, uuid.UUID, string, *api.TargetIdentity) error
}

// clearGate records a gate clearance of entry for the connected machine,
// which tie refused as told apart from the machine entry changed, and
// returns the text that says what it did and what it left. Nothing on the
// recorded machine, in entry's flags, legs or pending steps, or in its
// restoration changes. A machine with no instance marker gets one first,
// from the PREPARE probe, which never rewrites a marker; it must read back
// as the same machine, still told apart. When no clearance can be
// recorded, the text says why and nothing was written.
func (e *Engine) clearGate(ctx context.Context, tr api.Transport, entry api.JournalEntry, tie *api.TargetIdentityError) (string, bool, error) {
	cs, ok := e.store.(gateClearanceStore)
	if !ok {
		return identityRefusalTail + "; this store cannot record a gate clearance", false, nil
	}
	observed := tie.Observed
	created := ""
	if observed == nil || observed.InstanceID == "" {
		outcome, marked, err := targetid.Probe(ctx, tr, true)
		if outcome != targetid.Observed || marked == nil || observed == nil ||
			marked.MachineID != observed.MachineID || marked.HostKeysSHA256 != observed.HostKeysSHA256 ||
			targetid.CannotTellApart(entry.TargetIdentity, marked) {
			why := outcome.String()
			if err != nil {
				why += ": " + err.Error()
			}
			return fmt.Sprintf("; no gate clearance was recorded: this machine has no instance marker, and writing one did not leave it identified as the same, distinct machine (%s); the probe may have created %s; nothing was canceled, restored or recorded for this transaction", why, targetid.MarkerPath), false, nil
		}
		observed = marked
		created = fmt.Sprintf("; this machine had no instance marker, so the acknowledgment created Kensa's instance marker %s on it", targetid.MarkerPath)
	}
	if err := cs.RecordGateClearance(ctx, entry.TxnID, entry.HostID, observed); err != nil {
		if ctx.Err() != nil {
			return "", false, err
		}
		return fmt.Sprintf("%s; no gate clearance was recorded: %v; nothing was canceled, restored or recorded for this transaction", created, err), false, nil
	}
	return fmt.Sprintf("%s; the acknowledgment recorded a gate clearance for this machine (%s): work under host %q is now admitted on this machine only, beside this transaction, which recorded %s; nothing was canceled, restored or resolved for it, its flags, timers and pending steps are unchanged, and it is still refused here; an acknowledgment on the machine it recorded drops the clearance",
		created, targetid.Describe(observed), entry.HostID, targetid.Describe(entry.TargetIdentity)), true, nil
}
