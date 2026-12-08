package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/store"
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
	RetainedDeadmen(context.Context, string, uuid.UUID) ([]store.RetainedDeadman, error)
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
	case "agent":
		return fmt.Sprintf("a timer held in memory by the kensa agent process on the host for transaction %s; that process runs the rollback when the timer ends, when its parent process exits, or on SIGTERM", txn)
	default:
		return fmt.Sprintf("a leg recorded as %q, whose kind cannot be known from the record: inspect the host by transaction %s (systemd units %s.timer and %s.service, an at job running %s, marker %s, and any kensa agent process)",
			leg.Scheduler, txn, unit, unit, script, marker)
	}
}

// describeRetained names a transaction's retained deadman work, its legs,
// and the acknowledgment that releases it.
func describeRetained(record store.RetainedDeadman) string {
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
	command := fmt.Sprintf("kensa recover --host %s --txn %s --acknowledge-quiescence", host, record.TransactionID)
	if record.HostID == "" {
		command += ", where HOST is the machine the transaction ran on"
	}
	command += ", with the --user, --key and --sudo flags you use to reach it"
	if record.RestorationIdle {
		// Only the gate is left and the restoration's completion is known:
		// a plain recover resumes it, with no acknowledgment.
		return fmt.Sprintf("transaction %s (recorded host %q%s): %s; resume it with a plain kensa recover --host %s, with the same connection flags; the acknowledgment, %s, is not needed for it",
			record.TransactionID, record.HostID, fire, strings.Join(legs, ", "), host, command)
	}
	return fmt.Sprintf("transaction %s (recorded host %q%s): %s; acknowledge with %s",
		record.TransactionID, record.HostID, fire, strings.Join(legs, ", "), command)
}

// hostKeys returns every host key a gate check uses: the caller's label or
// the record's host, kept even when empty (an empty key matches every
// record), and the identity the transport reports, when it reports one.
// A name that neither reports, such as another alias or an address, is not
// matched.
func hostKeys(tr api.Transport, primary string) []string {
	keys := []string{primary}
	if identified, ok := tr.(interface{ HostID() string }); ok {
		if id := identified.HostID(); id != "" && id != primary {
			keys = append(keys, id)
		}
	}
	return keys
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
// cannot be canceled from the record. Under an operator's acknowledgment
// it rests on the operator's assertion that the process has ended; without
// one it keeps the entry refused.
func (e *Engine) cancelRecordedLegs(ctx context.Context, transport api.Transport, entry api.JournalEntry, marker *store.Resolution, report *RecoveryReport, acknowledged bool) string {
	record := func(legs []store.DeadmanLeg) store.RetainedDeadman {
		return store.RetainedDeadman{TransactionID: entry.TxnID, HostID: entry.HostID, FiresAt: marker.DeadmanFiresAt, Legs: legs}
	}
	// The restoration gate is Kensa's own record, not a timer: it is
	// released without asking the host. Only the timers are canceled.
	var legs []store.DeadmanLeg
	agent := false
	for _, leg := range marker.DeadmanLegs {
		switch {
		case store.IsRestorationGate(leg):
		case acknowledged && leg.Scheduler == "agent":
			agent = true
		default:
			legs = append(legs, leg)
		}
	}
	if agent {
		report.AgentLegsUnchecked = append(report.AgentLegsUnchecked, entry.TxnID)
	}
	if len(legs) == 0 {
		return ""
	}
	canceller, ok := e.deadman.(RecordedDeadmanCanceller)
	if !ok || transport == nil {
		return "recovery has no connection to the host that can cancel the retained deadman legs, so nothing was acknowledged and the gate stays: " + describeRetained(record(marker.DeadmanLegs))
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
		if (acknowledged && leg.Scheduler == "agent") || store.IsRestorationGate(leg) {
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
		reason, describeRetained(record(remaining)))
}

// RetainedDeadmanError is the refusal of work on a host with retained
// deadman work. Its text names each retained leg and the acknowledgment
// that releases it. It is also the refusal when the retained records could
// not be read, other than because the caller was canceled.
type RetainedDeadmanError struct {
	msg   string
	cause error
}

func (e *RetainedDeadmanError) Error() string { return e.msg }

// Unwrap returns the store error when the gate could not be read.
func (e *RetainedDeadmanError) Unwrap() error { return e.cause }

// retainedDeadmanRefusal refuses new work while any transaction other than
// exclude has retained deadman work recorded under any of the host keys.
func (e *Engine) retainedDeadmanRefusal(ctx context.Context, keys []string, exclude uuid.UUID) error {
	return e.retainedWorkRefusal(ctx, keys, exclude, nil)
}

// newerRestorationRefusal refuses the restoration of id while an entry
// recorded under one of the host keys, prepared after id, still has steps
// to restore: entries on one host restore newest first, so two entries
// that changed one file leave it at its bytes from before both. The store
// returns a newer entry with no terminal record, and a newer rollback_failed
// or errored outcome with pending steps, whoever wrote it. The refusal names
// the newer entry and how it is restored: by recovery when it has no
// terminal record or a recovery wrote its outcome, otherwise by kensa
// rollback --txn. When no newer entry remains, newerChangeRefusal refuses
// it while a transaction prepared after it, or not known to be older, has
// no journal entry and still carries its change. Both run before any
// restoring command, so recovery never restores an entry under a newer
// change. An error reading the newer entries refuses, and so does an entry
// with no journal row or no recorded order; a store without
// NewerJournalEntries does not order entries.
func (e *Engine) newerRestorationRefusal(ctx context.Context, keys []string, id uuid.UUID) error {
	ns, ok := e.store.(interface {
		NewerJournalEntries(context.Context, uuid.UUID, []string) ([]uuid.UUID, error)
	})
	if !ok {
		return nil
	}
	refuse := func(why string) error {
		return fmt.Errorf("entries on one host restore newest first, and %s", why)
	}
	newer, err := ns.NewerJournalEntries(ctx, id, keys)
	if err != nil {
		return refuse("the entries prepared after this one could not be read, so nothing was restored: " + err.Error())
	}
	if len(newer) == 0 {
		return e.newerChangeRefusal(ctx, keys, id, refuse)
	}
	other := newer[0]
	first := "recover it first, then this one"
	reader, _ := e.store.(interface {
		Get(context.Context, uuid.UUID, ...api.GetOption) (*api.TransactionRecord, error)
	})
	rs, _ := e.store.(resolutionStore)
	if reader != nil {
		record, err := reader.Get(ctx, other)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return refuse(fmt.Sprintf("transaction %s, prepared after this one, could not be read: %v", other, err))
		case rs != nil:
			marker, err := rs.LoadResolution(ctx, other)
			if err != nil {
				return refuse(fmt.Sprintf("transaction %s, prepared after this one, could not be read: %v", other, err))
			}
			if !ResumableRestoration(record, marker) {
				first = fmt.Sprintf("restore it first with kensa rollback --txn %s, then recover this one", other)
			}
		}
	}
	return refuse(fmt.Sprintf("transaction %s on this host was prepared after this one and has steps still to restore: %s", other, first))
}

// restorationRefusal is retainedDeadmanRefusal for a recovery about to
// restore exclude. Another entry's idle restoration gate does not refuse
// it: no restoration of that entry is running. Recovery orders entries
// itself, by newerRestorationRefusal.
func (e *Engine) restorationRefusal(ctx context.Context, keys []string, exclude uuid.UUID) error {
	return e.retainedWorkRefusal(ctx, keys, exclude, func(r store.RetainedDeadman) bool { return r.RestorationIdle })
}

// newerChangeRefusal refuses to restore id while a transaction on its host
// with no journal entry, prepared after it or not known to be before it,
// still carries its change: a committed one, above all, whose journal
// entry was cleared at commit. Restoring id first would write id's
// pre-state over that later change, and that transaction's own rollback
// would then write id's change back. The refusal names kensa rollback
// --txn for the newer transaction. It runs before any restoring command.
func (e *Engine) newerChangeRefusal(ctx context.Context, keys []string, id uuid.UUID, refuse func(string) error) error {
	ns, ok := e.store.(interface {
		NewerChanges(context.Context, uuid.UUID, []string) ([]store.NewerChange, error)
	})
	if !ok {
		return nil
	}
	changes, err := ns.NewerChanges(ctx, id, keys)
	if err != nil {
		return refuse("the transactions recorded after this one could not be read, so nothing was restored: " + err.Error())
	}
	if len(changes) == 0 {
		return nil
	}
	c := changes[0]
	if c.Ordered {
		return refuse(fmt.Sprintf("transaction %s on this host was prepared after this one and its change is still on the host (status %s): restore it first with kensa rollback --txn %s, then recover this one", c.TransactionID, c.Status, c.TransactionID))
	}
	why := "it was recorded by an earlier release and this one was prepared before the upgrade"
	if !c.Recorded {
		why = "it has no recorded start order (it never prepared, or the store was edited)"
	}
	return refuse(fmt.Sprintf("transaction %s on this host still carries its change (status %s), and which of it and this one changed the host last is unknown: %s, so nothing was restored. Rolling %s back first is right only if it changed the host after this one; check the host's state before you choose what to restore", c.TransactionID, c.Status, why, c.TransactionID))
}

type startOrderStore interface {
	StartOrder(context.Context, uuid.UUID) (int64, bool, error)
	StartMark(context.Context) (int64, error)
}

// manualRollbackRefusal refuses a manual rollback of target while
// restoration work on its host must come first. Running gates and recorded
// timers refuse it as they refuse new work. Of the idle restoration gates,
// only those of transactions prepared before target let it pass. That is
// safe because such a holder has sent no restoring command since target
// changed the host: from its first restoring command its gate is held,
// and new work is refused, until nothing of it is pending; and recovery
// sends none while a transaction prepared after it still carries its
// change (newerRestorationRefusal). So target, the later change, is
// restored first. The idle gate of a transaction prepared after target
// refuses it, naming a plain kensa recover for that transaction's host and
// then this rollback again; target's own idle gate refuses it, naming the
// plain recover that finishes it. When the order of target and a gate's
// transaction is not known (store.StartAfter), the refusal says so, says
// that releasing the gate does not establish it, and asks for the host to
// be checked.
func (e *Engine) manualRollbackRefusal(ctx context.Context, keys []string, target uuid.UUID) error {
	if err := e.retainedWorkRefusal(ctx, keys, uuid.Nil, func(r store.RetainedDeadman) bool { return r.RestorationIdle }); err != nil {
		return err
	}
	rs, ok := e.store.(retainedDeadmanStore)
	if !ok {
		return nil
	}
	var seq, mark int64
	known := false
	if so, ok := e.store.(startOrderStore); ok {
		s, k, err := so.StartOrder(ctx, target)
		if err == nil {
			mark, err = so.StartMark(ctx)
		}
		if err != nil {
			return &RetainedDeadmanError{msg: fmt.Sprintf("could not read the start order of transaction %s, so it is not rolled back beside another transaction's restoration: %v", target, err), cause: err}
		}
		seq, known = s, k
	}
	hostOf := func(r store.RetainedDeadman) string {
		if r.HostID == "" {
			return "HOST (the host the transaction changed; its record names none)"
		}
		return r.HostID
	}
	var parts []string
	seen := map[uuid.UUID]bool{}
	for _, key := range keys {
		found, err := rs.RetainedDeadmen(ctx, key, uuid.Nil)
		if err != nil {
			return &RetainedDeadmanError{msg: fmt.Sprintf("could not check host %q for restoration gates, so transaction %s is not rolled back: %v", key, target, err), cause: err}
		}
		for _, r := range found {
			if !r.RestorationIdle || seen[r.TransactionID] {
				continue
			}
			seen[r.TransactionID] = true
			if r.TransactionID == target {
				parts = append(parts, fmt.Sprintf("transaction %s waits on its own restoration gate, with steps still to restore and no restoration running: a plain kensa recover --host %s, with the connection flags you use to reach it, finishes its restoration, and a manual rollback of it is not needed", target, hostOf(r)))
				continue
			}
			after, ordered := store.StartAfter(r.StartSeq, r.StartKnown, seq, known, mark)
			switch {
			case ordered && after:
				parts = append(parts, fmt.Sprintf("transaction %s on this host was prepared after %s and waits on its restoration gate with steps still to restore: run a plain kensa recover --host %s, with the connection flags you use to reach it, which restores it first, then run this rollback again", r.TransactionID, target, hostOf(r)))
			case !ordered:
				var why string
				switch {
				case !known:
					why = fmt.Sprintf("%s has no recorded start order (it never prepared, or the store was edited)", target)
				case !r.StartKnown:
					why = fmt.Sprintf("%s has no recorded start order, which only an edited store leaves", r.TransactionID)
				default:
					why = fmt.Sprintf("%s was recorded by an earlier release and %s was prepared before the upgrade, and the two were not ordered then", target, r.TransactionID)
				}
				parts = append(parts, fmt.Sprintf("transaction %s waits on its restoration gate with steps still to restore, and which of it and %s changed the host last is unknown: %s. This rollback is refused while that gate is held, and releasing the gate does not establish the order: if %s changed the host after %s, recovering %s and then rolling back %s leaves %s's change on the host. Check the host's state before you choose what to restore", r.TransactionID, target, why, target, r.TransactionID, r.TransactionID, target, r.TransactionID))
			}
		}
	}
	if len(parts) == 0 {
		return nil
	}
	return &RetainedDeadmanError{msg: strings.Join(parts, "; ")}
}

// retainedWorkRefusal refuses while a host key has retained deadman work
// other than exclude's. A record for which pass returns true does not
// refuse.
func (e *Engine) retainedWorkRefusal(ctx context.Context, keys []string, exclude uuid.UUID, pass func(store.RetainedDeadman) bool) error {
	rs, ok := e.store.(retainedDeadmanStore)
	if !ok {
		return nil
	}
	var retained []store.RetainedDeadman
	seen := map[uuid.UUID]bool{}
	for _, host := range keys {
		found, err := rs.RetainedDeadmen(ctx, host, exclude)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return fmt.Errorf("check retained deadman for host %q: %w", host, err)
			}
			// Fail closed, as a gate refusal: the host may have retained
			// work that could not be read.
			return &RetainedDeadmanError{msg: fmt.Sprintf("could not check host %q for retained deadman work, so no new work starts on it: %v", host, err), cause: err}
		}
		for _, record := range found {
			if pass != nil && pass(record) {
				continue
			}
			if !seen[record.TransactionID] {
				seen[record.TransactionID] = true
				retained = append(retained, record)
			}
		}
	}
	host := ""
	if len(keys) > 0 {
		host = keys[0]
	}
	var records []string
	for _, record := range retained {
		records = append(records, describeRetained(record))
	}
	if len(records) > 0 {
		label := fmt.Sprintf("host %q", host)
		if len(keys) > 1 {
			quoted := make([]string, 0, len(keys)-1)
			for _, k := range keys[1:] {
				quoted = append(quoted, fmt.Sprintf("%q", k))
			}
			label += " (also reached as " + strings.Join(quoted, ", ") + ")"
		}
		return &RetainedDeadmanError{msg: fmt.Sprintf("%s has retained deadman work: %s; %s before starting new work",
			label, strings.Join(records, "; "), store.QuiescenceAcknowledgmentPrecondition)}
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
	detection  sync.Once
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
