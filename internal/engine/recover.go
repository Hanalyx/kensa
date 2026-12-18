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
		c, findings, err := e.recoveryStoreChecks(ctx, entry, selected, acknowledging)
		if err != nil {
			return nil, err
		}
		if len(findings) > 0 {
			refuse(findings)
			continue
		}
		if c.skip {
			continue
		}
		preStates, marker, record, terminal, pending := c.preStates, c.marker, c.record, c.terminal, c.pending
		restoring := c.restoring
		if restoring && transport == nil {
			return nil, fmt.Errorf("interrupted transaction needs a transport before restoration")
		}
		// Before the connection is used for this entry, to cancel its
		// recorded legs, to restore it or to resume its restoration, and,
		// for an entry it restores or an acknowledged entry with recorded
		// legs, before any store write for it: establish that the connected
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
					tie.Reason += "; this interrupted entry stays open, and " + e.kensaCommand("recover") + " --host exits nonzero while it remains; this release has no command that restores it on another machine or resolves it without restoring"
				}
				if clearable && !(acknowledging && selected == entry.TxnID) && marker != nil && marker.GateClearance != nil && marker.GateClearance.Admits(entry.TargetIdentity, tie.Observed) {
					tie.Reason += "; a gate clearance already admits new work on this machine beside it"
				} else if clearable && !(acknowledging && selected == entry.TxnID) {
					tie.Reason += fmt.Sprintf("; to start new work on this machine beside it, run %s --host %s --txn %s --acknowledge-quiescence against this machine, with the same connection flags and store (--db) as this run: that records a gate clearance for this machine only, and restores, cancels and resolves nothing", e.kensaCommand("recover"), entry.HostID, entry.TxnID)
				}
				report.Refusals = append(report.Refusals, RecoveryRefusal{
					TransactionID: entry.TxnID, HostID: entry.HostID, RuleID: entry.RuleID,
					Findings: []RecoveryFinding{{Code: RecoveryFindingCode(tie.Class), StepIndex: -1, Detail: tie.Reason}},
					Target:   tie, Acknowledgeable: recoveryFlagged(marker), NeedsAcknowledgment: needsAcknowledgment(marker, restoring),
				})
				continue
			}
		}
		// Agent mode was asked for and no agent started: restoring through
		// the shell handlers is not the agent's exact inverse for every
		// mechanism. Nothing is gated, canceled, acknowledged or restored.
		if restoring && e.agentRequired && e.agentClient == nil {
			refuse([]RecoveryFinding{{Code: FindingAgentNotStarted, StepIndex: -1, Detail: agentNotStartedDetail}})
			continue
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
			code, refusal := e.otherWorkRefusal(ctx, transport, entry, observed)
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
		if cancelsOwnLegsFirst(marker, acknowledging, restoring) {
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
		if recoveryFlagged(marker) {
			if !acknowledging {
				refuse([]RecoveryFinding{quiescenceFinding(e.kensaCommand("recover"), entry, marker)})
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
			// Agent-held legs are released only with their reason recorded
			// in the same write.
			note := agentLegsNote(report, entry.TxnID)
			noted, canNote := e.store.(notedAcknowledger)
			if note != "" && !canNote {
				refuse([]RecoveryFinding{{Code: FindingQuiescenceUnknown, StepIndex: -1, Detail: "the deadman legs held by the kensa agent process can no longer fire, but this store cannot record why they were released, so nothing was acknowledged and the gate stays"}})
				continue
			}
			pc, done := ownedPhase(ctx, persistBudget)
			switch {
			case note != "":
				err = noted.AcknowledgeQuiescenceNoted(pc, entry.TxnID, hostID, restoring && gating, note)
			case restoring && gating:
				err = gs.AcknowledgeQuiescenceForRestoration(pc, entry.TxnID, hostID)
			default:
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
			return nil, notFlaggedError(selected)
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
		rb, _, _, classes := e.rollbackSteps(rc, transport, attempted, preStates, "recovery")
		report.stepOutcomes(entry.TxnID, rb, classes)
		if terminal {
			report.Results = append(report.Results, e.resumeOutcome(rc, transport, txn, entry, record, preStates, rb))
			report.unconfirmed(entry.TxnID, x.unknownSteps())
			continue
		}
		status := api.StatusRecovered
		if !rollbackClean(rb) {
			status = api.StatusRollbackFailed
		}
		result := e.finalize(rc, transport, txn, entry.CreatedAt, status, nil, preStates, nil, recheckNotRun, rb)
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

// recoveryChecked is what recovery's store-only checks read for one entry.
type recoveryChecked struct {
	preStates []api.PreState
	marker    *store.Resolution
	record    *api.TransactionRecord
	terminal  bool
	// resumable: a terminal entry whose restoration did not finish.
	resumable bool
	// restoring: the entry is restored now (an interrupted entry, or a
	// recovery that did not finish), not only acknowledged.
	restoring bool
	pending   map[int]bool
	// skip: a recovery of every entry passes over this finished one.
	skip bool
}

// recoveryStoreChecks makes recovery's checks of one entry that need only
// the store, in the order recovery makes them: the pre-state bundle loads
// and matches the journal's intent and the registry, the safety record and
// the terminal row read, a finished entry is restored only when its
// restoration did not finish (or is acknowledged), pending indices name
// capturable steps, and an entry to restore carries its host. A refusal is
// returned as findings; err ends the run. Recovery and its pre-write check
// ([Engine.RecoverPreWriteCheck]) both call it, so they refuse alike.
func (e *Engine) recoveryStoreChecks(ctx context.Context, entry api.JournalEntry, selected uuid.UUID, acknowledging bool) (recoveryChecked, []RecoveryFinding, error) {
	var c recoveryChecked
	preStates, err := e.store.LoadPreStates(ctx, entry.TxnID)
	if err != nil {
		// The bundle cannot be read, so nothing can be compensated
		// safely. Leave the entry open for a later attempt.
		return c, []RecoveryFinding{{Code: FindingPreStatesUnloadable, StepIndex: -1, Detail: err.Error(), Undecodable: errors.Is(err, store.ErrUndecodable)}}, nil
	}
	c.preStates = preStates
	if findings := e.validateRecoveryIdentity(entry.Intent, preStates); len(findings) > 0 {
		return c, findings, nil
	}
	if rs, ok := e.store.(resolutionStore); ok {
		c.marker, err = rs.LoadResolution(ctx, entry.TxnID)
		if err != nil {
			return c, []RecoveryFinding{{Code: FindingResolutionInvalid, StepIndex: -1, Detail: err.Error(), Undecodable: errors.Is(err, store.ErrUndecodable)}}, nil
		}
	}
	if reader, ok := e.store.(interface {
		Get(context.Context, uuid.UUID, ...api.GetOption) (*api.TransactionRecord, error)
	}); ok {
		var readErr error
		c.record, readErr = reader.Get(ctx, entry.TxnID)
		if readErr == nil {
			c.terminal = true
		} else if !errors.Is(readErr, sql.ErrNoRows) {
			return c, []RecoveryFinding{{Code: FindingResolutionInvalid, StepIndex: -1, Detail: readErr.Error(), Undecodable: errors.Is(readErr, store.ErrUndecodable)}}, nil
		}
	}
	// A terminal entry is never replayed, with one exception: a
	// restoration that did not finish. Its pending steps resume, and
	// only those.
	c.resumable = c.terminal && ResumableRestoration(c.record, c.marker)
	if c.terminal && !c.resumable && !acknowledging {
		if selected == uuid.Nil {
			c.skip = true
			return c, nil, nil
		}
		return c, nil, fmt.Errorf("transaction %s has finished and has nothing to restore", entry.TxnID)
	}
	// Validate private pending indices before an explicit clearance, too.
	c.pending = map[int]bool{}
	if c.marker != nil && c.marker.Pending != nil {
		var valid bool
		c.pending, valid = pendingSet(c.marker.Pending, preStates)
		if !valid {
			return c, []RecoveryFinding{{Code: FindingResolutionInvalid, StepIndex: -1, Detail: "pending restoration indices do not match the captured bundle"}}, nil
		}
	}
	c.restoring = !c.terminal || c.resumable
	if c.restoring && entry.HostID == "" {
		return c, []RecoveryFinding{{Code: FindingResolutionInvalid, StepIndex: -1, Detail: "interrupted transaction has no stored host identity; an operator-supplied target cannot establish it"}}, nil
	}
	return c, nil, nil
}

// cancelsOwnLegsFirst reports whether recovery cancels an entry's own
// recorded legs before anything else: they are its only obstacle, it is
// restored now, and it is not acknowledged. Once they are confirmed gone
// the entry is no longer flagged.
func cancelsOwnLegsFirst(marker *store.Resolution, acknowledging, restoring bool) bool {
	return marker != nil && !marker.QuiescenceUnknown && len(marker.DeadmanLegs) > 0 && !acknowledging && restoring
}

// notedAcknowledger records an acknowledgment together with its reason, in
// one write (store.SQLite).
type notedAcknowledger interface {
	AcknowledgeQuiescenceNoted(ctx context.Context, id uuid.UUID, host string, forRestoration bool, note string) error
}

// agentLegsNote is the recorded reason an acknowledgment of txnID releases
// legs held by the kensa agent process, or empty when it releases none.
func agentLegsNote(report *RecoveryReport, txnID uuid.UUID) string {
	for _, r := range report.AgentLegsAfterReboot {
		if r.TransactionID == txnID {
			return fmt.Sprintf("the deadman legs held by the kensa agent process were released by an acknowledgment because they can no longer fire: the target's boot id was %s when they were armed and %s at the acknowledgment; they may have run before the boot id changed, so this records no restoration", r.ArmedBootID, r.BootIDNow)
		}
	}
	return ""
}

// recoveryFlagged reports whether an entry needs an acknowledgment before
// it is recovered: unknown quiescence or retained deadman legs.
func recoveryFlagged(marker *store.Resolution) bool {
	return marker != nil && (marker.QuiescenceUnknown || len(marker.DeadmanLegs) > 0)
}

// needsAcknowledgment reports whether recovery without an acknowledgment
// refuses the entry for its flag: every flagged entry except one that
// cancels its own legs first.
func needsAcknowledgment(marker *store.Resolution, restoring bool) bool {
	return recoveryFlagged(marker) && !cancelsOwnLegsFirst(marker, false, restoring)
}

// quiescenceFinding refuses a flagged entry recovered without the
// acknowledgment.
func quiescenceFinding(recover string, entry api.JournalEntry, marker *store.Resolution) RecoveryFinding {
	detail := "remote completion is unknown; " + store.QuiescenceAcknowledgmentPrecondition + ", then use --txn with --acknowledge-quiescence for this transaction only"
	if len(marker.DeadmanLegs) > 0 {
		detail += "; retained deadman work: " + describeRetained(recover, store.RetainedDeadman{
			TransactionID: entry.TxnID, HostID: entry.HostID, FiresAt: marker.DeadmanFiresAt, Legs: marker.DeadmanLegs,
		})
	}
	return RecoveryFinding{Code: FindingQuiescenceUnknown, StepIndex: -1, Detail: detail}
}

// notFlaggedError refuses an acknowledgment of an entry that is not flagged.
func notFlaggedError(id uuid.UUID) error {
	return fmt.Errorf("%s is not marked quiescence unknown", id)
}

// otherWorkRefusal refuses the restoration of entry while a newer entry on
// its host has steps to restore, and while another transaction's retained
// work is on the host, with the finding code to report.
func (e *Engine) otherWorkRefusal(ctx context.Context, transport api.Transport, entry api.JournalEntry, observed *api.TargetIdentity) (RecoveryFindingCode, error) {
	keys := gateKeys(transport, entry.HostID, entry.HostUUID)
	if refusal := e.newerRestorationRefusal(ctx, keys, entry.TxnID); refusal != nil {
		return FindingNewerRestorationPending, refusal
	}
	return FindingQuiescenceUnknown, e.restorationRefusal(ctx, keys, entry.TxnID, observed)
}

// RecoverPreWriteCheck makes, writing nothing, the refusals of
// [Engine.RecoverSelected] for transaction id that the store decides,
// with observed standing for the identity its target check will
// establish: the store-only checks ([Engine.recoveryStoreChecks]), a
// newer entry with steps to restore or other retained work on the host,
// a flagged entry without the acknowledgment, and an acknowledgment of an
// entry that is not flagged. It returns a report holding the refusal, or
// the error recovery would return, or nil and nil when none applies. The
// target check itself, the cancellation of recorded legs, store writes and
// races with another process are not covered. It shares the store-only
// checks and otherWorkRefusal with recovery but sequences them itself:
// with the acknowledgment it refuses other work before the acknowledgment
// would be recorded, where recovery records the acknowledgment (or parks
// the entry) first, so with two flagged entries on one host the two can
// differ. A caller about to write the instance marker runs it first.
func (e *Engine) RecoverPreWriteCheck(ctx context.Context, transport api.Transport, hostID string, id uuid.UUID, opts RecoverOptions, observed *api.TargetIdentity) (*RecoveryReport, error) {
	if id == uuid.Nil || observed == nil {
		return nil, fmt.Errorf("recovery pre-write check: no transaction or no observation")
	}
	if _, ok := e.store.(JournalStore); !ok {
		return nil, nil
	}
	lookup, ok := e.store.(interface {
		LoadJournalEntry(context.Context, uuid.UUID) (api.JournalEntry, error)
	})
	if !ok {
		return nil, fmt.Errorf("store cannot resolve transaction-ID acknowledgment")
	}
	entry, err := lookup.LoadJournalEntry(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("load selected transaction: %w", err)
	}
	if hostID != "" && entry.HostID != hostID && entry.HostID != "" {
		return nil, fmt.Errorf("no unknown unresolved transaction %s for host %q", id, hostID)
	}
	acknowledging := opts.AcknowledgeQuiescence
	refused := func(f []RecoveryFinding) (*RecoveryReport, error) {
		return &RecoveryReport{Refusals: []RecoveryRefusal{{TransactionID: entry.TxnID, HostID: entry.HostID, RuleID: entry.RuleID, Findings: f}}}, nil
	}
	c, findings, err := e.recoveryStoreChecks(ctx, entry, id, acknowledging)
	if err != nil {
		return nil, err
	}
	if len(findings) > 0 {
		return refused(findings)
	}
	legsFirst := cancelsOwnLegsFirst(c.marker, acknowledging, c.restoring)
	if legsFirst {
		if code, refusal := e.otherWorkRefusal(ctx, transport, entry, observed); refusal != nil {
			return refused([]RecoveryFinding{{Code: code, StepIndex: -1, Detail: refusal.Error()}})
		}
	}
	// Legs canceled first are dropped from the record before the flag is
	// read again.
	flagged := c.marker != nil && (c.marker.QuiescenceUnknown || (len(c.marker.DeadmanLegs) > 0 && !legsFirst))
	switch {
	case flagged && !acknowledging:
		return refused([]RecoveryFinding{quiescenceFinding(e.kensaCommand("recover"), entry, c.marker)})
	case !flagged && acknowledging:
		return nil, notFlaggedError(id)
	}
	if c.restoring && !legsFirst {
		if code, refusal := e.otherWorkRefusal(ctx, transport, entry, observed); refusal != nil {
			return refused([]RecoveryFinding{{Code: code, StepIndex: -1, Detail: refusal.Error()}})
		}
	}
	return nil, nil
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
// stays pending and the record is marked unknown again. A step is restored
// only when its state read back after the rollback equals its captured
// pre-state (see verifyRestoration).
func (e *Engine) resumeOutcome(ctx context.Context, tr api.Transport, txn *api.Transaction, entry api.JournalEntry, record *api.TransactionRecord, preStates []api.PreState, rb []api.RollbackResult) *api.TransactionResult {
	x := executionOf(ctx)
	if len(rb) > 0 {
		// Judged before a cut is recorded too, so a step whose restoration
		// does not read back stays in the pending list the cut keeps.
		x.verifyRestoration(preStates, e.recapture(ctx, tr, txn))
	}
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
		if r.Success && !r.PartialRestore && x.restoredStep(r.StepIndex) {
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
	defer done()
	err := rs.PersistResumedRestoration(pc, entry.TxnID, restored, now)
	if err != nil {
		result.Error = errors.Join(result.Error, fmt.Errorf("record the resumed restoration: %w", err))
		return result
	}
	marker, err := e.store.(resolutionStore).LoadResolution(pc, entry.TxnID)
	switch {
	case err != nil:
		result.Error = errors.Join(result.Error, fmt.Errorf("reload the resumed restoration: %w", err))
	case marker == nil || marker.Resolved:
		result.Status = api.StatusRolledBack
		// Resuming restores the capturable steps only. A step Kensa cannot
		// restore that the cut run may have run stays, so the host is not
		// provably unchanged; the pre-states let the caller name it.
		result.PreStates = preStates
		result.HostUnchanged = !mayHaveRunUnrestorable(preStates)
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
			if errors.Is(err, targetid.ErrMarkerMalformed) {
				// The probe writes only when the marker is absent: nothing
				// was written.
				return fmt.Sprintf("; no gate clearance was recorded: this machine's instance marker %s is present but does not hold a valid instance id, and Kensa left it unchanged; nothing was canceled, restored or recorded for this transaction", targetid.MarkerPath), false, nil
			}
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
