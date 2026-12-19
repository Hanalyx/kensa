package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/hostident"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/internal/targetid"
)

type executionKey struct{}
type budgetKind uint8

const (
	graceBudget budgetKind = iota
	rollbackBudget
	recaptureBudget
	persistBudget
	cancelBudget
	cleanupBudget
)

var ownedBudgets = [...]time.Duration{
	10 * time.Second, 30 * time.Second, 30 * time.Second,
	10 * time.Second, 5 * time.Second, 5 * time.Second,
}

const deadmanMargin = 10 * time.Second

type completionSource interface {
	BeginTransactionCall(context.Context) (context.Context, func() (bool, error))
}

type resolutionStore interface {
	PersistOutcome(context.Context, *api.TransactionResult, store.Resolution) error
	LoadResolution(context.Context, uuid.UUID) (*store.Resolution, error)
	MarkQuiescenceUnknown(context.Context, uuid.UUID, store.Resolution) error
	AcknowledgeQuiescence(context.Context, uuid.UUID, string) error
}

type retainedDeadmanStore interface {
	RecordDeadman(context.Context, uuid.UUID, []store.DeadmanLeg, time.Time) error
	ClearDeadman(context.Context, uuid.UUID) error
	RetainedDeadmen(context.Context, store.HostKeys, uuid.UUID) ([]store.RetainedDeadman, error)
}

// restorationGateStore keeps a host gated while a recovery's restoration is
// pending. The gate replaces confirmed legs in the write that clears them,
// whether it records an acknowledgment or parks a restoration that waits
// its turn, and then it is idle; it is marked running before the first
// restoring command, and removed only by the write that records the
// outcome with nothing pending.
type restorationGateStore interface {
	BeginRestoration(context.Context, uuid.UUID) error
	ParkRestoration(context.Context, uuid.UUID) error
	AcknowledgeQuiescenceForRestoration(context.Context, uuid.UUID, string) error
	PersistResumedRestoration(context.Context, uuid.UUID, []api.RollbackResult, time.Time) error
}

// deadmanScriptDir is where the shell deadman writes its script and fired
// marker on the host.
const deadmanScriptDir = "/var/lib/kensa/deadman"

// describeLeg names a retained deadman leg as the host knows it, so an
// operator can find it there. Every refusal that names legs uses it.
func describeLeg(txn uuid.UUID, leg store.DeadmanLeg) string {
	unit := fmt.Sprintf("kensa-rollback-%s", txn)
	script := fmt.Sprintf("%s/kensa-rollback-%s.sh", deadmanScriptDir, txn)
	marker := leg.Marker
	if marker == "" {
		marker = fmt.Sprintf("%s/kensa-rollback-%s.fired", deadmanScriptDir, txn)
	}
	switch leg.Scheduler {
	case store.RestorationGateScheduler:
		return fmt.Sprintf("the restoration gate of transaction %s: a restoration of it is pending (no timer on the host)", txn)
	case "systemd-run":
		return fmt.Sprintf("systemd units %s.timer and %s.service", leg.JobID, leg.JobID)
	case "at":
		if leg.JobID == "" {
			return fmt.Sprintf("an at job whose number is not known: find it in atq by its script %s (marker %s)", script, marker)
		}
		// at(1) reuses job numbers, so the job is named by the marker its
		// body carries.
		return fmt.Sprintf("at job %s if its body still carries marker %s, or any queued at job that does (at reuses job numbers; script %s)", leg.JobID, marker, script)
	case "arming":
		return fmt.Sprintf("an arm that was in progress, which may have set systemd units %s.timer and %s.service or an at job running %s (marker %s)",
			unit, unit, script, marker)
	case store.AgentArmingScheduler:
		return fmt.Sprintf("an arm of the kensa agent's deadman that was in progress for transaction %s, which may have set a timer held in memory by the kensa agent process on the host; that process runs the rollback when the timer ends, when its parent process exits, or on SIGTERM; %s", txn, agentLegRelease)
	case "agent":
		return fmt.Sprintf("a timer held in memory by the kensa agent process on the host for transaction %s; that process runs the rollback when the timer ends, when its parent process exits, or on SIGTERM; %s", txn, agentLegRelease)
	default:
		return fmt.Sprintf("a leg recorded as %q, whose kind cannot be known from the record: inspect the host by transaction %s (systemd units %s.timer and %s.service, an at job running %s, marker %s, and any kensa agent process)",
			leg.Scheduler, txn, unit, unit, script, marker)
	}
}

// agentLegRelease is the condition under which an acknowledgment releases a
// leg held by the kensa agent process.
const agentLegRelease = "recovery cannot cancel it, and an acknowledgment releases it only once the machine the identity check accepted reports a boot id other than the one recorded at its arm; rebooting the host changes the boot id (for a container target that shares its host's kernel, reboot the container's physical host)"

// agentLegsCannotFire reports whether legs held by the kensa agent process
// can no longer fire: each recorded the target's boot id at its arm, and the
// target now reports a different one, so the process holding them is gone.
// That does not show the legs never ran: the agent runs them when its
// connection ends, a reboot's shutdown included. Otherwise it returns the
// refusal, which names the way out.
func agentLegsCannotFire(ctx context.Context, transport api.Transport, legs []store.DeadmanLeg, history string) (AgentLegsReboot, string) {
	const lead = "the deadman legs held by the kensa agent process cannot be canceled by recovery"
	for _, leg := range legs {
		if leg.BootID == "" {
			return AgentLegsReboot{}, lead + ", and they were recorded without the target's boot id, so recovery cannot show they can no longer fire; restore the host by hand to its state before the transaction (" + history + " --txn shows the captured pre-states of a transaction with a recorded outcome; no command in this release shows those of an interrupted entry); no command in this release clears the record, so this store keeps refusing new work on the host"
		}
	}
	now, err := targetid.ReadBootID(ctx, transport)
	if err != nil {
		return AgentLegsReboot{}, fmt.Sprintf("%s, and the target's boot id could not be read (%v), so they are not shown unable to fire; reboot the host, then acknowledge again (for a container target that shares its host's kernel, reboot the container's physical host)", lead, err)
	}
	for _, leg := range legs {
		if leg.BootID == now {
			return AgentLegsReboot{}, fmt.Sprintf("%s, and the target reports the boot id recorded when they were armed (%s), so they may still fire; reboot the host, then acknowledge again (for a container target that shares its host's kernel, reboot the container's physical host)", lead, now)
		}
	}
	return AgentLegsReboot{ArmedBootID: legs[0].BootID, BootIDNow: now}, ""
}

// describeRetained names a transaction's retained deadman work, its legs,
// and the acknowledgment that releases it. recover is the kensa recover
// command line (see [Engine.kensaCommand]).
func describeRetained(recover string, record store.RetainedDeadman) string {
	legs := make([]string, 0, len(record.Legs))
	for _, leg := range record.Legs {
		legs = append(legs, describeLeg(record.TransactionID, leg))
	}
	fire := ""
	if !record.FiresAt.IsZero() {
		fire = fmt.Sprintf("; informational fire time %s", record.FiresAt.Format(time.RFC3339Nano))
	}
	// The acknowledgment cancels the legs over a connection, so it always
	// names a host and the connection flags.
	host := record.HostID
	if host == "" {
		host = "HOST"
	}
	command := fmt.Sprintf("%s --host %s --txn %s --acknowledge-quiescence", recover, host, record.TransactionID)
	if record.HostID == "" {
		command += ", where HOST is the machine the transaction ran on"
	}
	command += ", with the --user, --key and --sudo flags you use to reach it"
	if record.RestorationIdle {
		// Only the gate is left and the restoration's completion is known:
		// a plain recover resumes it, with no acknowledgment.
		return fmt.Sprintf("transaction %s (recorded host %q%s): %s; resume it with a plain %s --host %s, with the same connection flags; the acknowledgment, %s, is not needed for it",
			record.TransactionID, record.HostID, fire, strings.Join(legs, ", "), recover, host, command)
	}
	return fmt.Sprintf("transaction %s (recorded host %q%s): %s; acknowledge with %s",
		record.TransactionID, record.HostID, fire, strings.Join(legs, ", "), command)
}

// gateKeys returns the keys a hold check uses: the caller's label or the
// record's host, kept even when empty (an empty name matches every
// record), the name the transport reports, when it reports one, and
// uniqueID, the caller's unique id for the host on the run or the record,
// which, when set, also matches every transaction that recorded it. A name that none of these gives, such as
// another alias or an address, is not matched.
func gateKeys(tr api.Transport, primary, uniqueID string) store.HostKeys {
	keys := store.HostKeys{Names: []string{primary}, UniqueIDs: store.UniqueIDs(uniqueID)}
	if identified, ok := tr.(interface{ HostID() string }); ok {
		if id := identified.HostID(); id != "" && id != primary {
			keys.Names = append(keys.Names, id)
		}
	}
	return keys
}

// rollbackKeys returns the keys a manual rollback of record holds and is
// held by: [gateKeys] for the record's host and host id, and also the host
// name and host id a library caller gave the host it connects to
// (hostident.From). The caller's name and id only add matches, so a
// rollback is refused, and waits, wherever the record's keys alone refuse
// or wait, and also where the caller's identity names other work on the
// machine it reaches.
func rollbackKeys(ctx context.Context, tr api.Transport, record *api.TransactionRecord) store.HostKeys {
	keys := gateKeys(tr, record.HostID, record.HostUUID)
	caller := hostident.From(ctx)
	if caller.Hostname != "" && !slices.Contains(keys.Names, caller.Hostname) {
		keys.Names = append(keys.Names, caller.Hostname)
	}
	keys.UniqueIDs = store.UniqueIDs(append(keys.UniqueIDs, caller.HostUUID)...)
	return keys
}

// lockKeys returns the in-process lock keys for keys: one per host name and
// one per non-empty host id, so work under two names with one host id
// shares a lock. [hostLocks] takes them in sorted order.
func lockKeys(keys store.HostKeys) []string {
	out := make([]string, 0, len(keys.Names)+len(keys.UniqueIDs))
	for _, n := range keys.Names {
		out = append(out, "name:"+n)
	}
	for _, id := range store.UniqueIDs(keys.UniqueIDs...) {
		out = append(out, "id:"+id)
	}
	return out
}

// uniqueIDNote says that a holder recorded under a host name the keys do
// not hold was found by its host id, naming the host and host id it
// recorded. It is empty for a holder a host name matched.
func uniqueIDNote(byUniqueID bool, host, uniqueID string) string {
	if !byUniqueID {
		return ""
	}
	return fmt.Sprintf(" (held by %s %q: it recorded host %q under the same %s)", store.UniqueIDLabel, uniqueID, host, store.UniqueIDLabel)
}

// RecordedCancel is the outcome of canceling a transaction's recorded
// deadman legs from their record alone.
type RecordedCancel struct {
	// Remaining are the legs not confirmed gone. They stay recorded.
	Remaining []store.DeadmanLeg
	// Fired reports that the fired marker shows the rollback script ran on
	// the host. Whether it restored the host is not recorded. A fired leg is
	// never reported as canceled.
	Fired bool
	// Problems says why each remaining leg was kept.
	Problems []string
}

// RecordedDeadmanCanceller cancels a transaction's deadman legs from their
// record, for a process that did not arm them. Only a positive answer from
// the host counts as gone.
type RecordedDeadmanCanceller interface {
	CancelRecorded(context.Context, api.Transport, uuid.UUID, []store.DeadmanLeg) (RecordedCancel, error)
}

// cancelRecordedLegs cancels an entry's recorded legs over the recovery
// connection. It returns a refusal detail when any leg is not confirmed
// gone; the legs not confirmed stay recorded and the host stays gated.
//
// An agent leg is a timer in the memory of the kensa agent process and
// cannot be canceled from the record, by the shell or by another agent.
// Without an acknowledgment it keeps the entry refused. Under one it is
// released only when the target's boot id differs from the one its arm
// recorded, so it can no longer fire; that is checked before any leg is
// canceled, and otherwise nothing is acknowledged.
func (e *Engine) cancelRecordedLegs(ctx context.Context, transport api.Transport, entry api.JournalEntry, marker *store.Resolution, report *RecoveryReport, acknowledged bool) string {
	record := func(legs []store.DeadmanLeg) store.RetainedDeadman {
		return store.RetainedDeadman{TransactionID: entry.TxnID, HostID: entry.HostID, FiresAt: marker.DeadmanFiresAt, Legs: legs}
	}
	// The restoration gate is Kensa's own record, not a timer: it is
	// released without asking the host. Only the timers are canceled.
	var legs, agentLegs []store.DeadmanLeg
	for _, leg := range marker.DeadmanLegs {
		switch {
		case store.IsRestorationGate(leg):
		case acknowledged && store.IsAgentHeld(leg):
			agentLegs = append(agentLegs, leg)
		default:
			legs = append(legs, leg)
		}
	}
	if len(agentLegs) > 0 {
		gone, refusal := agentLegsCannotFire(ctx, transport, agentLegs, e.kensaCommand("history"))
		if refusal != "" {
			return refusal + "; nothing was canceled or acknowledged, and the gate stays: " + describeRetained(e.kensaCommand("recover"), record(marker.DeadmanLegs))
		}
		report.AgentLegsAfterReboot = append(report.AgentLegsAfterReboot, AgentLegsReboot{TransactionID: entry.TxnID, ArmedBootID: gone.ArmedBootID, BootIDNow: gone.BootIDNow})
	}
	if len(legs) == 0 {
		return ""
	}
	canceller, ok := e.deadman.(RecordedDeadmanCanceller)
	if !ok || transport == nil {
		return "recovery has no connection to the host that can cancel the retained deadman legs, so nothing was acknowledged and the gate stays: " + describeRetained(e.kensaCommand("recover"), record(marker.DeadmanLegs))
	}
	owned, done := ownedPhase(ctx, cancelBudget)
	out, err := canceller.CancelRecorded(owned, transport, entry.TxnID, legs)
	done()
	if out.Fired {
		report.Fired = append(report.Fired, entry.TxnID)
	}
	if err == nil && len(out.Remaining) == 0 {
		// A fired rollback ran; its legs are gone but were not canceled.
		if !out.Fired {
			report.LegsCanceled = append(report.LegsCanceled, entry.TxnID)
		}
		return ""
	}
	remaining := out.Remaining
	if len(remaining) == 0 {
		remaining = legs
	}
	// Nothing is acknowledged, so the agent legs stay recorded too, and a
	// restoration gate stays with them.
	for _, leg := range marker.DeadmanLegs {
		if (acknowledged && store.IsAgentHeld(leg)) || store.IsRestorationGate(leg) {
			remaining = append(remaining, leg)
		}
	}
	if len(remaining) < len(marker.DeadmanLegs) {
		if rs, ok := e.store.(interface {
			RecordDeadman(context.Context, uuid.UUID, []store.DeadmanLeg, time.Time) error
		}); ok {
			pc, finish := safetyContext(ctx)
			if recErr := rs.RecordDeadman(pc, entry.TxnID, remaining, marker.DeadmanFiresAt); recErr != nil {
				remaining = marker.DeadmanLegs
			}
			finish()
		}
	}
	reason := "they are not confirmed gone"
	if err != nil {
		reason = err.Error()
	}
	return fmt.Sprintf("the host could not be reached or did not confirm that the retained deadman legs are gone (%s), so nothing was acknowledged and the gate stays: %s",
		reason, describeRetained(e.kensaCommand("recover"), record(remaining)))
}

// RetainedDeadmanError is the refusal of work on a host with retained
// deadman work. Its text names each retained leg and the acknowledgment
// that releases it. It is also the refusal when the retained records could
// not be read, other than because the caller was canceled.
type RetainedDeadmanError struct {
	msg   string
	cause error
	// kind is api.HoldCheckFailed when the gate could not be read, and
	// api.HoldRetainedDeadman otherwise.
	kind    api.HoldKind
	holders []api.HostHolder
}

func (e *RetainedDeadmanError) Error() string { return e.msg }

// Unwrap returns the store error when the gate could not be read.
func (e *RetainedDeadmanError) Unwrap() error { return e.cause }

// Is reports that the refusal is a hold ([api.ErrHostHeld]).
func (e *RetainedDeadmanError) Is(target error) bool { return target == api.ErrHostHeld }

// As sets an *[api.HostHeldError] target to the refusal's kind, holders and
// text.
func (e *RetainedDeadmanError) As(target any) bool {
	kind := e.kind
	if kind == "" {
		kind = api.HoldRetainedDeadman
	}
	return heldAs(kind, e.holders, e.msg, e.cause, target)
}

// heldAs sets target, when it is a **api.HostHeldError, to a new
// [api.HostHeldError] with its own copy of holders and the store error
// cause, and reports whether it did.
func heldAs(kind api.HoldKind, holders []api.HostHolder, msg string, cause error, target any) bool {
	p, ok := target.(**api.HostHeldError)
	if !ok {
		return false
	}
	*p = &api.HostHeldError{Kind: kind, Holders: append([]api.HostHolder(nil), holders...), Detail: msg, Cause: cause}
	return true
}

// retainedDeadmanRefusal refuses new work while any transaction other than
// exclude has retained deadman work recorded under any of the host keys.
//
// observed is the target identity already established for the work, or
// nil. A transaction whose gate clearance admits it does not refuse; with
// nil no clearance applies.
func (e *Engine) retainedDeadmanRefusal(ctx context.Context, keys store.HostKeys, exclude uuid.UUID, observed *api.TargetIdentity) error {
	return e.retainedWorkRefusal(ctx, keys, exclude, nil, observed)
}

// newerRestorationRefusal refuses the restoration of id while an entry
// recorded under one of the host keys, prepared after id, still has steps
// to restore: entries on one host restore newest first, so two entries
// that changed one file leave it at its bytes from before both. The store
// returns a newer entry with no terminal record, and a newer rollback_failed
// or errored outcome with pending steps, whoever wrote it. The refusal names
// the newer entry and how it is restored: by recovery when it has no
// terminal record or a recovery wrote its outcome. A run's own outcome
// needs its manual rollback: beside a gate clearance the newer run's
// checked rollback is admitted on the replacement machine, after which this
// entry recovers; in a store written without the admission gate this
// unfinished entry refuses that rollback, so the refusal says neither is
// restored there. The admission gate keeps a host
// name to one unfinished transaction except beside a gate clearance, which
// admits new work on a replacement machine while the cleared entry stays
// unfinished; this ordering matters there and for a store written without
// the gate. An error reading the newer entries refuses, and
// so does an entry with no journal row or no recorded order; a store
// without NewerJournalEntries does not order entries.
func (e *Engine) newerRestorationRefusal(ctx context.Context, keys store.HostKeys, id uuid.UUID) error {
	ns, ok := e.store.(interface {
		NewerJournalEntries(context.Context, uuid.UUID, store.HostKeys) ([]uuid.UUID, error)
	})
	if !ok {
		return nil
	}
	refuse := func(why string) error {
		return fmt.Errorf("entries on one host restore newest first, and %s", why)
	}
	newer, err := ns.NewerJournalEntries(ctx, id, keys)
	if err != nil {
		return refuse("the entries prepared after this one could not be read, so nothing was restored: " + err.Error() + readFault(err))
	}
	if len(newer) == 0 {
		return nil
	}
	other := newer[0]
	first := "recover it first, on the machine it recorded, then this one"
	reader, _ := e.store.(interface {
		Get(context.Context, uuid.UUID, ...api.GetOption) (*api.TransactionRecord, error)
	})
	rs, _ := e.store.(resolutionStore)
	if reader != nil {
		record, err := reader.Get(ctx, other)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return refuse(fmt.Sprintf("transaction %s, prepared after this one, could not be read: %v%s", other, err, readFault(err)))
		case rs != nil:
			marker, err := rs.LoadResolution(ctx, other)
			if err != nil {
				return refuse(fmt.Sprintf("transaction %s, prepared after this one, could not be read: %v%s", other, err, readFault(err)))
			}
			if !ResumableRestoration(record, marker) {
				// This entry cannot restore under its change. Beside a gate
				// clearance its checked rollback is admitted on the
				// replacement machine; otherwise it is refused beside this
				// unfinished entry.
				first = "this entry cannot restore under its change. If a gate clearance admitted that run on a replacement machine beside this entry, its checked rollback on that machine is admitted, and this entry recovers after it. In a store written without the one-unfinished-transaction-per-host rule, its manual rollback is refused while this entry is unfinished, so Kensa restores neither here: restoring either one first could write over the other's change"
			}
		}
	}
	return refuse(fmt.Sprintf("transaction %s on this host%s was prepared after this one and has steps still to restore: %s", other, e.journalUniqueIDNote(ctx, keys, other), first))
}

// journalUniqueIDNote is [uniqueIDNote] for the journal entry id, read from
// the store. It is empty when the entry cannot be read.
func (e *Engine) journalUniqueIDNote(ctx context.Context, keys store.HostKeys, id uuid.UUID) string {
	js, ok := e.store.(interface {
		LoadJournalEntry(context.Context, uuid.UUID) (api.JournalEntry, error)
	})
	if !ok {
		return ""
	}
	entry, err := js.LoadJournalEntry(ctx, id)
	if err != nil {
		return ""
	}
	return uniqueIDNote(keys.MatchedByUniqueIDOnly(entry.HostID, entry.HostUUID), entry.HostID, entry.HostUUID)
}

// restorationRefusal is retainedDeadmanRefusal for a recovery about to
// restore exclude. Another entry's idle restoration gate does not refuse
// it: no restoration of that entry is running. Recovery orders entries
// itself, by newerRestorationRefusal.
func (e *Engine) restorationRefusal(ctx context.Context, keys store.HostKeys, exclude uuid.UUID, observed *api.TargetIdentity) error {
	return e.retainedWorkRefusal(ctx, keys, exclude, func(r store.RetainedDeadman) bool { return r.RestorationIdle }, observed)
}

// manualRollbackRefusal refuses a manual rollback of target while its host
// has another unfinished transaction, a running restoration gate or
// recorded timers, or while target waits on its own idle restoration gate.
// A host name holds one unfinished transaction, except where a gate
// clearance admitted another on a replacement machine: rolling back any
// other one underneath it could write that one's pre-state over a change it
// still has to restore, or the reverse. The unfinished transaction itself
// passes, so a run's own outcome with steps pending is rolled back here.
// Another transaction whose gate clearance admits observed, the identity
// the rollback's own check established, does not refuse it: that one
// changed a different machine.
func (e *Engine) manualRollbackRefusal(ctx context.Context, keys store.HostKeys, target uuid.UUID, observed *api.TargetIdentity) error {
	if err := e.retainedWorkRefusal(ctx, keys, uuid.Nil, func(r store.RetainedDeadman) bool { return r.RestorationIdle }, observed); err != nil {
		return err
	}
	if err := e.unfinishedRefusal(ctx, keys, target, "this rollback is refused until it is finished, so it cannot restore underneath that transaction's change", observed); err != nil {
		return err
	}
	rs, ok := e.store.(retainedDeadmanStore)
	if !ok {
		return nil
	}
	found, err := rs.RetainedDeadmen(ctx, keys, uuid.Nil)
	if err != nil {
		return &RetainedDeadmanError{msg: fmt.Sprintf("could not check host %s for restoration gates, so transaction %s is not rolled back: %v%s", keys, target, err, readFault(err)), cause: err, kind: api.HoldCheckFailed}
	}
	for _, r := range found {
		if r.RestorationIdle && r.TransactionID == target {
			host := r.HostID
			if host == "" {
				host = "HOST (the host the transaction changed; its record names none)"
			}
			return &RetainedDeadmanError{msg: fmt.Sprintf("transaction %s waits on its own restoration gate, with steps still to restore and no restoration running: a plain %s --host %s, with the connection flags you use to reach it, finishes its restoration, and a manual rollback of it is not needed", target, e.kensaCommand("recover"), host),
				kind: api.HoldRetainedDeadman, holders: []api.HostHolder{{TransactionID: target, Host: r.HostID, HostUUID: r.UniqueID}}}
		}
	}
	return nil
}

// UnfinishedTransactionError refuses work on a host that has an unfinished
// transaction, and names the command that finishes it.
type UnfinishedTransactionError struct {
	msg   string
	cause error
	// kind is api.HoldCheckFailed when the check could not be read, and
	// api.HoldUnfinished otherwise.
	kind    api.HoldKind
	holders []api.HostHolder
}

func (e *UnfinishedTransactionError) Error() string { return e.msg }

// Unwrap returns the store error when the check could not be read.
func (e *UnfinishedTransactionError) Unwrap() error { return e.cause }

// Is reports that the refusal is a hold ([api.ErrHostHeld]).
func (e *UnfinishedTransactionError) Is(target error) bool { return target == api.ErrHostHeld }

// As sets an *[api.HostHeldError] target to the refusal's kind, holders and
// text.
func (e *UnfinishedTransactionError) As(target any) bool {
	kind := e.kind
	if kind == "" {
		kind = api.HoldUnfinished
	}
	return heldAs(kind, e.holders, e.msg, e.cause, target)
}

type unfinishedStore interface {
	UnfinishedOn(context.Context, store.HostKeys, uuid.UUID) ([]store.Unfinished, error)
}

// unfinishedRefusal refuses, with consequence, while a transaction other
// than exclude is unfinished on any of keys. A store that cannot report
// unfinished transactions admits. A transaction whose gate clearance
// admits observed does not refuse; with nil no clearance applies.
func (e *Engine) unfinishedRefusal(ctx context.Context, keys store.HostKeys, exclude uuid.UUID, consequence string, observed *api.TargetIdentity) error {
	us, ok := e.store.(unfinishedStore)
	if !ok {
		return nil
	}
	found, err := us.UnfinishedOn(ctx, keys, exclude)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("check unfinished transactions: %w", err)
		}
		return &UnfinishedTransactionError{msg: fmt.Sprintf("could not check the host for unfinished transactions, so %s: %v%s", consequence, err, readFault(err)), cause: err, kind: api.HoldCheckFailed}
	}
	return e.describeUnfinished(ctx, store.Blocking(found, observed), consequence, observed)
}

// describeUnfinished names each unfinished transaction and the command
// that finishes it, or returns nil when there is none. A transaction with
// a gate clearance that did not admit observed says so, naming both
// machines.
func (e *Engine) describeUnfinished(ctx context.Context, found []store.Unfinished, consequence string, observed *api.TargetIdentity) error {
	if len(found) == 0 {
		return nil
	}
	parts := make([]string, 0, len(found))
	holders := make([]api.HostHolder, 0, len(found))
	for _, u := range found {
		parts = append(parts, e.finishRoute(ctx, u)+uniqueIDNote(u.ByUniqueID, u.HostID, u.UniqueID)+clearanceNote(u.Clearance, observed))
		holders = append(holders, api.HostHolder{TransactionID: u.TransactionID, Host: u.HostID, HostUUID: u.UniqueID})
	}
	return &UnfinishedTransactionError{msg: fmt.Sprintf("the host has an unfinished transaction, and %s: %s", consequence, strings.Join(parts, "; ")),
		kind: api.HoldUnfinished, holders: holders}
}

// FinishRoute names an unfinished transaction, why it is unfinished, and
// the command that finishes it, as a refused rollback names it.
func (e *Engine) FinishRoute(ctx context.Context, u store.Unfinished) string {
	return e.finishRoute(ctx, u)
}

// finishRoute names an unfinished transaction, why it is unfinished, and
// the command that finishes it: the acknowledgment when its completion is
// unknown, kensa rollback --txn for a run's own outcome with steps pending
// (recovery never resumes one), and a plain kensa recover otherwise.
func (e *Engine) finishRoute(ctx context.Context, u store.Unfinished) string {
	host := u.HostID
	where := ""
	if host == "" {
		host = "HOST"
		where = ", where HOST is the machine the transaction ran on"
	}
	flags := "with the --user, --key and --sudo flags you use to reach it"
	ack := fmt.Sprintf("%s, then run %s --host %s --txn %s --acknowledge-quiescence%s, %s", store.QuiescenceAcknowledgmentPrecondition, e.kensaCommand("recover"), host, u.TransactionID, where, flags)
	recover := fmt.Sprintf("run a plain %s --host %s%s, %s", e.kensaCommand("recover"), host, where, flags)
	var marker *store.Resolution
	if rs, ok := e.store.(resolutionStore); ok {
		m, err := rs.LoadResolution(ctx, u.TransactionID)
		if err != nil {
			return unreadableRoute(u, err)
		}
		marker = m
	}
	// An unknown completion comes first, whatever else is left: every
	// restoring command refuses until it is acknowledged.
	unknown := marker != nil && (marker.QuiescenceUnknown || marker.WorkQuiescenceUnknown)
	switch {
	case u.Kind == store.UnfinishedOpen && unknown:
		return fmt.Sprintf("transaction %s was interrupted and whether its last command completed is unknown: %s", u.TransactionID, ack)
	case u.Kind == store.UnfinishedOpen:
		// The store cannot tell a live run from a dead one; recover's lock
		// refuses while a Kensa process is still running it.
		return fmt.Sprintf("transaction %s has no recorded outcome: it is still running, or it was interrupted. Once no Kensa process is running it, %s", u.TransactionID, recover)
	case u.Kind == store.UnfinishedUnknown || unknown:
		return fmt.Sprintf("transaction %s has a recorded outcome whose completion is unknown: %s; anything still to restore is named after that", u.TransactionID, ack)
	case u.Kind == store.UnfinishedPending:
		reader, _ := e.store.(interface {
			Get(context.Context, uuid.UUID, ...api.GetOption) (*api.TransactionRecord, error)
		})
		if reader != nil {
			record, err := reader.Get(ctx, u.TransactionID)
			if err != nil {
				return unreadableRoute(u, err)
			}
			if marker == nil {
				return unreadableRoute(u, errors.New("its safety record was not found"))
			}
			if !ResumableRestoration(record, marker) {
				// A read that failed while checking leaves nothing decided: name
				// the rollback, which checks again and refuses as retryable.
				if problem, err := e.pendingProblem(ctx, record, marker); err == nil && problem != "" {
					return fmt.Sprintf("transaction %s is a run whose own rollback left steps to restore, and %s", u.TransactionID, problem)
				}
				return fmt.Sprintf("transaction %s is a run whose own rollback left steps to restore, which recovery does not resume: run %s --host %s --txn %s%s, %s", u.TransactionID, e.rollbackCommand(ctx), host, u.TransactionID, where, flags)
			}
		}
		return fmt.Sprintf("transaction %s has steps still to restore: %s", u.TransactionID, recover)
	default:
		return fmt.Sprintf("transaction %s still records deadman or restoration-gate timers: %s", u.TransactionID, ack)
	}
}

// unreadableRoute names an unfinished transaction whose records could not
// be read, without deciding what finishes it. A stored value that cannot be
// decoded is permanent: no command in this release can finish the
// transaction. Any other failed read may pass, so the command is run again.
func unreadableRoute(u store.Unfinished, err error) string {
	if errors.Is(err, store.ErrUndecodable) {
		return fmt.Sprintf("transaction %s is unfinished on the host, but its stored record cannot be decoded (%v), so Kensa cannot tell what finishes it%s", u.TransactionID, err, heldRoute)
	}
	return fmt.Sprintf("transaction %s is unfinished on the host (%s), but its record could not be read (%v), so nothing was decided%s", u.TransactionID, u.Kind, err, retryRoute)
}

// The routes after a refusal caused by a failed store read. A stored value
// that cannot be decoded never decodes on a later read, so the command is
// not run again: the host is restored by hand.
const (
	permanentLead = "; a stored record cannot be decoded, so running the command again does not help"
	timerClause   = "; a deadman or restoration-gate timer the transaction recorded (a systemd timer or at job) may still be armed on the host and write those pre-states when it fires"
	// heldRoute is for a transaction known to hold its host, or a check
	// that cannot finish for any transaction on the host.
	heldRoute = permanentLead + ": restore the host by hand to its state before the unfinished transaction" + timerClause + "; no command in this release clears the record, so this store keeps refusing new work on the host"
	// UndecodableRoute is for one transaction that may be finished.
	UndecodableRoute = permanentLead + ": if the transaction changed the host, restore the host by hand to its state before it" + timerClause + "; if it is unfinished, no command in this release clears its record, so this store keeps refusing new work on its host"
	retryRoute       = ": run the command again; if the read keeps failing, check the store"
)

// readFault is the route after a refusal on the host's admission or
// restoration order caused by err.
func readFault(err error) string {
	if errors.Is(err, store.ErrUndecodable) {
		return heldRoute
	}
	return "; run the command again; if the read keeps failing, check the store"
}

// RouteStoreFault adds UndecodableRoute to an error whose cause is a stored
// value that cannot be decoded, unless it already names the permanent
// route; any other error is returned as it is. recover applies it where
// the CLI prints its error, and rollback --txn on its own error path, once
// each, so a route they print for a corrupted record ends at restoring by
// hand, never at a command that fails the same way. remediate's refusals
// carry the engine's own route.
func RouteStoreFault(err error) error {
	if err == nil || !errors.Is(err, store.ErrUndecodable) || strings.Contains(err.Error(), permanentLead[2:]) {
		return err
	}
	return fmt.Errorf("%w%s", err, UndecodableRoute)
}

// retainedWorkRefusal refuses while a host key has retained deadman work
// other than exclude's. A record for which pass returns true does not
// refuse.
func (e *Engine) retainedWorkRefusal(ctx context.Context, keys store.HostKeys, exclude uuid.UUID, pass func(store.RetainedDeadman) bool, observed *api.TargetIdentity) error {
	rs, ok := e.store.(retainedDeadmanStore)
	if !ok {
		return nil
	}
	found, err := rs.RetainedDeadmen(ctx, keys, exclude)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("check retained deadman for host %s: %w", keys, err)
		}
		// Fail closed, as a gate refusal: the host may have retained work
		// that could not be read.
		return &RetainedDeadmanError{msg: fmt.Sprintf("could not check host %s for retained deadman work, so no new work starts on it: %v%s", keys, err, readFault(err)), cause: err, kind: api.HoldCheckFailed}
	}
	var retained []store.RetainedDeadman
	for _, record := range found {
		if pass == nil || !pass(record) {
			retained = append(retained, record)
		}
	}
	host := ""
	if len(keys.Names) > 0 {
		host = keys.Names[0]
	}
	// A record's gate clearance is read only when it would refuse.
	var cleared map[uuid.UUID]store.Unfinished
	if len(retained) > 0 {
		var err error
		if cleared, err = e.clearances(ctx, keys, exclude); err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("check gate clearances: %w", err)
			}
			return &RetainedDeadmanError{msg: fmt.Sprintf("could not check host %q for gate clearances, so no new work starts on it: %v%s", host, err, readFault(err)), cause: err, kind: api.HoldCheckFailed}
		}
	}
	var records []string
	var holders []api.HostHolder
	for _, record := range retained {
		u, ok := cleared[record.TransactionID]
		if ok && u.ClearedFor(observed) {
			continue
		}
		records = append(records, describeRetained(e.kensaCommand("recover"), record)+uniqueIDNote(record.ByUniqueID, record.HostID, record.UniqueID)+clearanceNote(u.Clearance, observed))
		holders = append(holders, api.HostHolder{TransactionID: record.TransactionID, Host: record.HostID, HostUUID: record.UniqueID})
	}
	if len(records) > 0 {
		label := fmt.Sprintf("host %q", host)
		if len(keys.Names) > 1 {
			quoted := make([]string, 0, len(keys.Names)-1)
			for _, k := range keys.Names[1:] {
				quoted = append(quoted, fmt.Sprintf("%q", k))
			}
			label += " (also reached as " + strings.Join(quoted, ", ") + ")"
		}
		return &RetainedDeadmanError{msg: fmt.Sprintf("%s has retained deadman work: %s; %s before starting new work",
			label, strings.Join(records, "; "), store.QuiescenceAcknowledgmentPrecondition),
			kind: api.HoldRetainedDeadman, holders: holders}
	}
	return nil
}

func (e *Engine) armState(txnID uuid.UUID, fire int64, unsafe bool) (store.RetainedDeadman, bool) {
	if provider, ok := e.deadman.(DeadmanStateProvider); ok {
		if state, known := provider.DeadmanState(txnID); known {
			return state, true
		}
	}
	if !unsafe && fire == 0 {
		return store.RetainedDeadman{}, false
	}
	state := store.RetainedDeadman{
		TransactionID: txnID,
		Legs:          []store.DeadmanLeg{{Scheduler: "opaque", JobID: txnID.String()}},
	}
	if fire > 0 {
		state.FiresAt = time.Unix(fire, 0).UTC()
	}
	return state, true
}

func (x *execution) setDeadman(state store.RetainedDeadman) {
	x.mu.Lock()
	x.deadmanLegs = append([]store.DeadmanLeg(nil), state.Legs...)
	x.firesAt = state.FiresAt
	x.mu.Unlock()
}

func (x *execution) clearDeadman() {
	x.mu.Lock()
	x.deadmanLegs = nil
	x.firesAt = time.Time{}
	x.timerUnsafe = false
	x.timerPending = nil
	x.mu.Unlock()
}

func (x *execution) persistDeadman(ctx context.Context) error {
	if len(x.deadmanLegs) == 0 {
		return nil
	}
	rs, ok := x.engine.store.(retainedDeadmanStore)
	if !ok {
		return fmt.Errorf("store cannot durably record an armed deadman")
	}
	return rs.RecordDeadman(ctx, x.txn.ID, x.deadmanLegs, x.firesAt)
}

type attemptedStep struct {
	result     api.StepResult
	classified bool
	ack        bool
	qualified  bool
	unknown    bool
	restored   bool
	// rollbackDetail is the Detail the step's rollback reported, which a
	// mechanism's restoration equivalence may read.
	rollbackDetail string
	// refused records that the step's handler declined before changing
	// anything (its Apply returned an error wrapping api.ErrRefused) and
	// that its completion is known. refusalConfirmed records that
	// confirmRefusal accepted the refusal: a read-back equal to the
	// pre-state, or, for a step Kensa cannot capture, the handler's
	// refusal alone. Only a confirmed refusal leaves the step with nothing
	// to restore.
	refused          bool
	refusalConfirmed bool
	detection        sync.Once
}

type execution struct {
	mu           sync.Mutex
	caller       context.Context
	txn          *api.Transaction
	engine       *Engine
	steps        map[int]*attemptedStep
	issues       error
	applyErrors  error
	firesAt      time.Time
	limits       [6]time.Duration
	shortfall    bool
	rollbackLeft int
	timerUnsafe  bool
	timerPending []int
	deadmanLegs  []store.DeadmanLeg
	// uncleared: a confirmed cancel's record could not be cleared. The
	// record is kept, unresolved, for acknowledgment.
	uncleared bool
	// noTimer: a clear failed where no timer can fire. The row is written
	// resolved, with no legs.
	noTimer  bool
	recovery bool
	// readBack: the post-states read back after a rollback or a refusal,
	// reused by finalize so the envelope records the read-back the verdict
	// was judged on.
	readBack []api.PreState
	// restoring: this recovery wrote the restoration gate before its first
	// restoring command. Its outcome keeps the gate while any step is
	// pending or unknown.
	restoring bool
	residual  api.TransactionStatus
}

func (e *Engine) withExecution(ctx context.Context, txn *api.Transaction) context.Context {
	x := &execution{caller: ctx, txn: txn, engine: e, steps: make(map[int]*attemptedStep), limits: ownedBudgets}
	return context.WithValue(ctx, executionKey{}, x)
}

func executionOf(ctx context.Context) *execution {
	x, _ := ctx.Value(executionKey{}).(*execution)
	return x
}

func (x *execution) issue(err error) {
	if err != nil {
		x.mu.Lock()
		x.issues = errors.Join(x.issues, err)
		x.mu.Unlock()
	}
}

// budget reserves only work still reachable before this timer can be
// canceled. Once Cancel succeeds there is no timer window to allocate.
func (x *execution) budget(kind budgetKind) time.Duration {
	x.mu.Lock()
	defer x.mu.Unlock()
	duration := x.limits[kind]
	if x.firesAt.IsZero() || kind == persistBudget || kind == cleanupBudget {
		return duration
	}
	reserve := time.Duration(0)
	switch kind {
	case graceBudget:
		count := len(x.steps)
		reserve = time.Duration(count)*x.limits[rollbackBudget] + x.limits[cancelBudget]
	case rollbackBudget:
		reserve = time.Duration(max(0, x.rollbackLeft-1))*x.limits[rollbackBudget] + x.limits[cancelBudget]
	case cancelBudget:
		// Successful cancellation makes later phases independent of fire.
	case recaptureBudget:
		reserve = x.limits[persistBudget] + x.limits[cleanupBudget]
	case persistBudget:
		reserve = x.limits[cleanupBudget]
	}
	window := max(0, time.Until(x.firesAt))
	available := max(0, window-deadmanMargin-reserve)
	if available >= duration {
		return duration
	}
	if x.caller.Err() == nil {
		return duration
	}
	if !x.shortfall {
		slog.Warn("deadman budget shortfall", "phase", kind.String(), "required", duration+reserve+deadmanMargin, "remaining", window)
		x.shortfall = true
	}
	return min(duration, available)
}

// ownedPhase preserves base timing until cancellation for phases base did not
// time out. Audit recapture stays detached from caller cancellation, but after
// cancellation its timeout can be clamped to the remaining deadman window.
func ownedPhase(ctx context.Context, kind budgetKind) (context.Context, func()) {
	if kind != recaptureBudget {
		return boundedAfterCancel(ctx, kind)
	}
	duration := ownedBudgets[kind]
	if x := executionOf(ctx); x != nil && x.caller.Err() != nil {
		duration = x.budget(kind)
	}
	return context.WithTimeout(context.WithoutCancel(ctx), duration)
}
func compensationContext(ctx context.Context) (context.Context, func()) {
	return boundedAfterCancel(ctx, rollbackBudget)
}
func boundedAfterCancel(ctx context.Context, kind budgetKind) (context.Context, func()) {
	x := executionOf(ctx)
	caller := ctx
	budget := func() time.Duration {
		if x != nil {
			return x.budget(kind)
		}
		return ownedBudgets[kind]
	}
	if x != nil {
		caller = x.caller
		_ = x.budget(kind)
	}
	if caller.Err() != nil {
		return context.WithTimeout(context.WithoutCancel(ctx), budget())
	}
	owned, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-done:
			return
		case <-caller.Done():
		}
		timer := time.NewTimer(budget())
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			cancel()
		}
	}()
	return owned, func() { close(done); cancel(); <-stopped }
}

func (e *Engine) completionSource(transport api.Transport) completionSource {
	if e.agentClient != nil {
		source, _ := e.agentClient.(completionSource)
		return source
	}
	source, _ := transport.(completionSource)
	return source
}

// admittedContext has no new deadline while the caller remains active.
// A caller cancellation starts grace; it never directly cancels the work.
func admittedContext(ctx context.Context) (context.Context, func()) {
	return boundedAfterCancel(ctx, graceBudget)
}

type invocationResult[T any] struct {
	value T
	err   error
}

// invoke waits for completion or the owned limit. A noncooperating custom
// implementation can outlive the limit; that is unknown, never restoration
// proof. The buffered result lets its late return finish without blocking.
func invoke[T any](ctx context.Context, source completionSource, unknown func(error), f func(context.Context) (T, error)) (T, bool, bool, error) {
	classified := source != nil
	var finish func() (bool, error)
	if unknown != nil {
		ctx = completion.WithUnknownHandler(ctx, unknown)
	}
	if classified {
		ctx, finish = source.BeginTransactionCall(ctx)
	}
	replies := make(chan invocationResult[T], 1)
	go func() {
		value, err := f(ctx)
		replies <- invocationResult[T]{value: value, err: err}
	}()
	var value T
	var err error
	select {
	case reply := <-replies:
		value, err = reply.value, reply.err
	case <-ctx.Done():
		err = fmt.Errorf("owned operation ended before completion: %w", ctx.Err())
	}
	ack := false
	var problem error
	if finish != nil {
		ack, problem = finish()
	}
	if ctx.Err() != nil {
		problem = errors.Join(problem, fmt.Errorf("owned completion limit: %w", ctx.Err()))
	}
	if problem != nil && unknown != nil {
		unknown(problem)
	}
	return value, classified && ack && problem == nil, problem != nil, err
}

// safetyContext protects detected uncertainty independently of the fire window.
// A timer cannot revoke the controller's local safety-record write.
func safetyContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), ownedBudgets[persistBudget])
}
func (kind budgetKind) String() string {
	switch kind {
	case graceBudget:
		return "completion-grace"
	case rollbackBudget:
		return "restoration"
	case recaptureBudget:
		return "recapture"
	case persistBudget:
		return "recording"
	case cancelBudget:
		return "timer-cancel"
	case cleanupBudget:
		return "journal-cleanup"
	default:
		return "unknown"
	}
}

// retainTimer keeps a timer that could not be confirmed gone. The steps it
// marks pending are the captured ones whose Apply was dispatched, including
// any whose completion is unknown: a step never dispatched was not changed
// by this run.
func (x *execution) retainTimer(pre []api.PreState, reason error) {
	x.mu.Lock()
	x.timerUnsafe = true
	for _, ps := range pre {
		if ps.Capturable && x.steps[ps.StepIndex] != nil {
			x.timerPending = append(x.timerPending, ps.StepIndex)
		}
	}
	x.mu.Unlock()
	x.issue(reason)
	if rs, ok := x.engine.store.(resolutionStore); ok {
		ctx, done := safetyContext(x.caller)
		defer done()
		x.issue(rs.MarkQuiescenceUnknown(ctx, x.txn.ID, x.resolution()))
	}
}
func (x *execution) detect(index int, problem error) {
	x.mu.Lock()
	step := x.steps[index]
	x.mu.Unlock()
	if step == nil {
		x.issue(problem)
		return
	}
	step.detection.Do(func() {
		x.mu.Lock()
		step.unknown = true
		x.issues = errors.Join(x.issues, fmt.Errorf("step %d: quiescence unknown: %w", index, problem))
		x.mu.Unlock()
		if rs, ok := x.engine.store.(resolutionStore); ok {
			ctx := context.WithValue(context.WithoutCancel(x.caller), executionKey{}, x)
			pc, done := safetyContext(ctx)
			defer done()
			r := x.resolution()
			x.issue(rs.MarkQuiescenceUnknown(pc, x.txn.ID, r))
		}
	})
}

// NewerTransactionError refuses a manual rollback, before any change, while
// a newer transaction on the same host may still hold a change, and names
// the command that undoes that one first.
type NewerTransactionError struct {
	msg   string
	cause error
}

func (e *NewerTransactionError) Error() string { return e.msg }

// Unwrap returns the store error when the check could not be read.
func (e *NewerTransactionError) Unwrap() error { return e.cause }

type newerRevertibleStore interface {
	NewerRevertibleOn(context.Context, store.HostKeys, uuid.UUID) ([]store.NewerRevertible, error)
}

// newerRevertibleRefusal refuses a manual rollback of target while another
// transaction on its host may still hold a change and started after it, or
// cannot be ordered against it. Each transaction's saved state is the host
// as it was before that transaction: restoring target's underneath a newer
// change, and the newer one's later, ends at the state between the two
// changes. A store that cannot report this admits.
func (e *Engine) newerRevertibleRefusal(ctx context.Context, keys store.HostKeys, target uuid.UUID) error {
	ns, ok := e.store.(newerRevertibleStore)
	if !ok {
		return nil
	}
	found, err := ns.NewerRevertibleOn(ctx, keys, target)
	if err != nil {
		return &NewerTransactionError{msg: fmt.Sprintf("could not check for newer transactions on this host, so transaction %s is not rolled back and nothing was changed: %v%s", target, err, readFault(err)), cause: err}
	}
	if len(found) == 0 {
		return nil
	}
	return &NewerTransactionError{msg: NewerRevertibleAdvice(target, found, e.rollbackCommand(ctx))}
}

// NewerRevertibleAdvice states why target is not rolled back while found
// remain, and the commands that undo them first: one --txn per transaction,
// in the order given, which [store.SQLite.NewerRevertibleOn] returns newest
// first. Each is then the newest holder left when its turn comes, so the
// newer-transaction check does not refuse it. A --start of a session is not
// advised: the session may hold an older change under another newer one.
func NewerRevertibleAdvice(target uuid.UUID, found []store.NewerRevertible, rollback string) string {
	return newerAdvice(fmt.Sprintf("transaction %s", target), "run this rollback again", rollback, found)
}

// NewerRevertibleSessionAdvice is [NewerRevertibleAdvice] for a --start of
// session sessID refused before connecting: it speaks of the session and
// says to run its --start again.
func NewerRevertibleSessionAdvice(sessID string, found []store.NewerRevertible, rollback string) string {
	return newerAdvice(fmt.Sprintf("session %s", sessID), fmt.Sprintf("run %s --start %s again", rollback, sessID), rollback, found)
}

func newerAdvice(subject, rerun, rollback string, found []store.NewerRevertible) string {
	var newer, unknown []string
	var steps []string
	for _, n := range found {
		name := fmt.Sprintf("%s (%s, %s)%s", n.TransactionID, n.RuleID, n.Status, uniqueIDNote(n.ByUniqueID, n.HostID, n.UniqueID))
		if n.OrderUnknown {
			unknown = append(unknown, name)
			continue
		}
		newer = append(newer, name)
		steps = append(steps, fmt.Sprintf("%s --txn %s", rollback, n.TransactionID))
	}
	var parts []string
	if len(newer) > 0 {
		parts = append(parts, fmt.Sprintf("%s is not rolled back and nothing was changed: newer transactions on the same host may still hold changes made over it: %s. Undo them first, in this order, with the same connection flags: %s; then %s",
			subject, strings.Join(newer, ", "), strings.Join(steps, "; "), rerun))
	}
	if len(unknown) > 0 {
		parts = append(parts, fmt.Sprintf("%s is not rolled back and nothing was changed: its order against %s cannot be established (they were recorded before this release's start order, and their recorded start times tie, cannot be read, or contradict their recorded order). Kensa undoes neither out of order; check the host by hand",
			subject, strings.Join(unknown, ", ")))
	}
	return strings.Join(parts, "; ")
}

// clearances returns the unfinished transactions on keys, other than
// exclude, that carry a gate clearance. A store that cannot report
// unfinished transactions has none.
func (e *Engine) clearances(ctx context.Context, keys store.HostKeys, exclude uuid.UUID) (map[uuid.UUID]store.Unfinished, error) {
	us, ok := e.store.(unfinishedStore)
	if !ok {
		return nil, nil
	}
	found, err := us.UnfinishedOn(ctx, keys, exclude)
	if err != nil {
		return nil, err
	}
	out := map[uuid.UUID]store.Unfinished{}
	for _, u := range found {
		if u.Clearance != nil {
			out[u.TransactionID] = u
		}
	}
	return out, nil
}

// clearanceNote says, for a transaction whose gate clearance did not admit
// observed, which machine the clearance admits and which one this is.
func clearanceNote(c *store.GateClearance, observed *api.TargetIdentity) string {
	if c == nil {
		return ""
	}
	seen := "this target's identity was not read"
	if observed != nil {
		seen = "this target has " + targetid.Describe(observed)
	}
	return fmt.Sprintf(" (a gate clearance recorded at %s admits work beside it only on the machine with %s; %s)", c.At.Format(time.RFC3339), targetid.Describe(c.Observed), seen)
}

// newWorkCheck is newWorkRefusal's check for one observation, nil when the
// target's identity was not read: retained deadman work, then unfinished
// transactions, each admitted beside a gate clearance only on the cleared
// machine.
func (e *Engine) newWorkCheck(ctx context.Context, keys store.HostKeys, exclude uuid.UUID, observed *api.TargetIdentity) error {
	if err := e.retainedDeadmanRefusal(ctx, keys, exclude, observed); err != nil {
		return err
	}
	return e.unfinishedRefusal(ctx, keys, exclude, admissionConsequence, observed)
}

// NewWorkRefusal is the admission check new work on host makes, with the
// keys a run over tr with host id hostUUID uses, judged against observed,
// the target's identity read read-only before it: retained deadman work, then unfinished
// transactions, with gate clearances. It writes nothing and sends no
// command. Agent-mode remediation runs it before the agent starts.
func (e *Engine) NewWorkRefusal(ctx context.Context, tr api.Transport, host, hostUUID string, observed *api.TargetIdentity) error {
	return e.newWorkCheck(ctx, gateKeys(tr, host, hostUUID), uuid.Nil, observed)
}

// newWorkRefusal is the admission check new work makes before any command
// is sent: retained deadman work, then unfinished transactions, on the
// host keys. When every transaction that refuses carries a gate clearance,
// it reads the target's identity, read-only, and checks again with it, so
// new work proceeds only on a cleared machine and nothing is written on
// any other. PREPARE checks again under the store's write lock with the
// identity it records.
func (e *Engine) newWorkRefusal(ctx context.Context, tr api.Transport, keys store.HostKeys, exclude uuid.UUID) error {
	check := func(observed *api.TargetIdentity) error {
		return e.newWorkCheck(ctx, keys, exclude, observed)
	}
	refusal := check(nil)
	if refusal == nil || tr == nil {
		return refusal
	}
	us, ok := e.store.(unfinishedStore)
	if !ok {
		return refusal
	}
	found, err := us.UnfinishedOn(ctx, keys, exclude)
	if err != nil || len(found) == 0 {
		return refusal
	}
	for _, u := range found {
		if u.Clearance == nil {
			return refusal
		}
	}
	outcome, observed, perr := targetid.Probe(ctx, tr, false)
	if outcome != targetid.Observed {
		why := outcome.String()
		if perr != nil {
			why += ": " + perr.Error()
		}
		return withHeldSuffix(refusal, fmt.Sprintf("; the target's identity could not be read to check the clearance (%s)", why))
	}
	return check(observed)
}

// withHeldSuffix returns refusal with suffix added to its text. A hold
// keeps its type, so the suffix is also in the [api.HostHeldError] Detail
// errors.As reaches; any other error is wrapped.
func withHeldSuffix(refusal error, suffix string) error {
	switch r := refusal.(type) {
	case *UnfinishedTransactionError:
		c := *r
		c.msg += suffix
		return &c
	case *RetainedDeadmanError:
		c := *r
		c.msg += suffix
		return &c
	}
	return fmt.Errorf("%w%s", refusal, suffix)
}
