package engine_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/store"
)

func manualRollback(t *testing.T, f *cancellationFixture, id uuid.UUID) (*api.RollbackResult, error) {
	t.Helper()
	record, err := f.store.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return f.engine.RollbackTransaction(context.Background(), f.transport, record)
}

// refusedFor runs new work on the fixture's host and requires it refused
// before any change, with every text in want, in order.
func refusedFor(t *testing.T, f *cancellationFixture, want ...string) {
	t.Helper()
	r := workOn(t, f.engine, f)
	if r.Status != api.StatusErrored || !r.HostUnchanged || r.Error == nil {
		t.Fatalf("new work was admitted beside an unfinished transaction: %+v %v", r, r.Error)
	}
	msg, at := r.Error.Error(), 0
	for _, w := range want {
		i := strings.Index(msg[at:], w)
		if i < 0 {
			t.Fatalf("the refusal does not name %q in order: %s", w, msg)
		}
		at += i + len(w)
	}
	fileIs(t, f, 2, f.before[2])
}

func admitted(t *testing.T, f *cancellationFixture) {
	t.Helper()
	if r := workOn(t, f.engine, f); r.Status != api.StatusCommitted {
		t.Fatalf("new work was not admitted: %+v %v", r, r.Error)
	}
	fileIs(t, f, 2, "new work\n")
}

// A host name holds one unfinished transaction, except beside a gate
// clearance, which admits new work on a replacement machine. New work beside it is refused
// before any change, and the refusal names the command that finishes it:
// a plain recover for an interrupted entry or a recovery that did not
// finish, the acknowledgment when a completion is unknown, and kensa
// rollback --txn for a run's own outcome with a step pending, which
// recovery does not resume. Following only the printed text finishes the
// transaction, leaves its file at its bytes from before it, and admits the
// new work.
//
// @spec recovery-replay
// @ac AC-32
func TestNewWorkWaitsForTheHostsUnfinishedTransaction(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-32")
	ctx := context.Background()
	host := "fixture"
	recoverPlain := func(t *testing.T, f *cancellationFixture, id uuid.UUID) {
		t.Helper()
		report, err := f.engine.RecoverReport(ctx, f.transport, host)
		if err != nil || len(report.Results) != 1 || report.Results[0].TransactionID != id || len(report.Refusals) != 0 {
			t.Fatalf("the plain recover did not finish %s: %+v %v", id, report, err)
		}
	}
	acknowledge := func(t *testing.T, f *cancellationFixture, id uuid.UUID) {
		t.Helper()
		report, err := f.engine.RecoverAcknowledged(ctx, f.transport, host, id)
		if err != nil || len(report.Refusals) != 0 {
			t.Fatalf("the acknowledgment of %s was refused: %+v %v", id, report, err)
		}
	}
	rollBack := func(t *testing.T, f *cancellationFixture, id uuid.UUID) {
		t.Helper()
		if rb, err := manualRollback(t, f, id); err != nil || rb == nil || !rb.Success {
			t.Fatalf("the printed rollback of %s did not finish it: %+v %v", id, rb, err)
		}
	}
	ackText := func(id uuid.UUID) []string {
		return []string{store.QuiescenceAcknowledgmentPrecondition, "kensa recover --host " + host + " --txn " + id.String() + " --acknowledge-quiescence"}
	}
	rollbackText := func(id uuid.UUID) string { return "kensa rollback --host " + host + " --txn " + id.String() }
	for _, arm := range []struct {
		name   string
		setup  func(*cancellationFixture) uuid.UUID
		route  func(uuid.UUID) []string
		follow func(*testing.T, *cancellationFixture, uuid.UUID)
	}{
		{"an interrupted entry",
			func(f *cancellationFixture) uuid.UUID { return entryOn(t, f, 0, "by entry\n", nil, false) },
			func(id uuid.UUID) []string {
				return []string{id.String(), "no recorded outcome", "plain kensa recover --host " + host}
			},
			recoverPlain},
		{"an interrupted entry whose completion is unknown",
			func(f *cancellationFixture) uuid.UUID { return entryOn(t, f, 0, "by entry\n", nil, true) },
			func(id uuid.UUID) []string { return append([]string{id.String()}, ackText(id)...) },
			acknowledge},
		{"a run whose own rollback left a step pending",
			func(f *cancellationFixture) uuid.UUID {
				id := entryOn(t, f, 0, "by run\n", nil, false)
				runRollbackFailed(t, f, id)
				return id
			},
			func(id uuid.UUID) []string {
				return []string{id.String(), "recovery does not resume", rollbackText(id)}
			},
			rollBack},
		{"an errored run with a step pending",
			func(f *cancellationFixture) uuid.UUID {
				id := entryOn(t, f, 0, "by run\n", nil, false)
				runOutcome(t, f, id, api.StatusErrored, store.Resolution{Pending: []int{0}},
					[]api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: true}})
				return id
			},
			func(id uuid.UUID) []string { return []string{id.String(), rollbackText(id)} },
			rollBack},
		{"a recorded outcome whose completion is unknown",
			func(f *cancellationFixture) uuid.UUID {
				id := entryOn(t, f, 0, "by run\n", nil, false)
				runRollbackFailedWith(t, f, id, store.Resolution{Pending: []int{0}, QuiescenceUnknown: true})
				return id
			},
			func(id uuid.UUID) []string { return append([]string{id.String()}, ackText(id)...) },
			func(t *testing.T, f *cancellationFixture, id uuid.UUID) {
				acknowledge(t, f, id)
				// The acknowledgment leaves the pending step, and the next
				// refusal names what finishes it.
				refusedFor(t, f, id.String(), rollbackText(id))
				rollBack(t, f, id)
			}},
		{"a recovery that did not finish",
			func(f *cancellationFixture) uuid.UUID {
				id := entryOn(t, f, 0, "by entry\n", nil, false)
				parkOnOwnGate(t, f, id)
				return id
			},
			func(id uuid.UUID) []string { return []string{id.String(), "plain kensa recover --host " + host} },
			recoverPlain},
	} {
		t.Run(arm.name, func(t *testing.T) {
			f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
			id := arm.setup(f)
			refusedFor(t, f, arm.route(id)...)
			arm.follow(t, f, id)
			fileIs(t, f, 0, f.before[0])
			if !settled(t, f, id) {
				t.Fatalf("%s is not settled after its printed route", id)
			}
			admitted(t, f)
		})
	}
	t.Run("a plan executed beside an interrupted entry", func(t *testing.T) {
		f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
		id := entryOn(t, f, 0, "by entry\n", nil, false)
		plan := func() *api.Plan {
			rule := multiStepRule([]api.RemediationStep{{Mechanism: "file_content", Params: api.Params{"path": f.files[2], "content": "planned\n", "mode": "0600"}}})
			p, err := f.engine.PlanTransaction(ctx, f.transport, rule)
			if err != nil {
				t.Fatal(err)
			}
			p.HostID = host
			return p
		}
		refused := plan()
		sent := len(f.transport.runs)
		r, err := f.engine.ExecutePlan(ctx, f.transport, refused)
		if err != nil || r.Status != api.StatusErrored || !r.HostUnchanged || r.Error == nil || !strings.Contains(r.Error.Error(), "plain kensa recover --host "+host) {
			t.Fatalf("a plan beside an interrupted entry was not refused with its route: %+v %v", r, err)
		}
		// The read before the staleness capture refuses it, so it sends no
		// capture or change command.
		for _, command := range f.transport.runs[sent:] {
			if strings.Contains(command, f.files[2]) {
				t.Fatalf("the refused plan sent a command touching its target: %q", command)
			}
		}
		fileIs(t, f, 2, f.before[2])
		recoverPlain(t, f, id)
		if r, err := f.engine.ExecutePlan(ctx, f.transport, plan()); err != nil || r.Status != api.StatusCommitted {
			t.Fatalf("the plan was not admitted once the entry finished: %+v %v", r, err)
		}
		fileIs(t, f, 2, "planned\n")
	})
}

// A finished transaction does not hold its host, whatever its status: a
// committed run, a run whose residual no restoration can undo with nothing
// pending, a partially applied run, and an errored run with nothing
// pending all admit new work.
//
// @spec recovery-replay
// @ac AC-32
func TestFinishedTransactionsAdmitNewWork(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-32")
	applied := []api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: true}}
	for _, arm := range []struct {
		name  string
		setup func(*cancellationFixture)
	}{
		{"committed", func(f *cancellationFixture) { commitOn(t, f, 0, "by run\n") }},
		{"an unrestorable residual with nothing pending", func(f *cancellationFixture) {
			runRollbackFailedWith(t, f, entryOn(t, f, 0, "by run\n", nil, false), store.Resolution{Unrestorable: true, Residual: api.StatusRollbackFailed})
		}},
		{"partially applied", func(f *cancellationFixture) {
			runOutcome(t, f, entryOn(t, f, 0, "by run\n", nil, false), api.StatusPartiallyApplied, store.Resolution{Unrestorable: true, Residual: api.StatusPartiallyApplied}, applied)
		}},
		{"errored with nothing pending", func(f *cancellationFixture) {
			runOutcome(t, f, entryOn(t, f, 0, "by run\n", nil, false), api.StatusErrored, store.Resolution{}, applied)
		}},
	} {
		t.Run(arm.name, func(t *testing.T) {
			f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
			arm.setup(f)
			admitted(t, f)
		})
	}
}

// A manual rollback of a finished transaction waits while another
// transaction on its host is unfinished, and is refused before any change
// naming the command that finishes that one. Following it, the rollback
// then runs, and both files end at their bytes from before.
//
// @spec recovery-replay
// @ac AC-29
func TestAManualRollbackWaitsForTheHostsUnfinishedTransaction(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-29")
	ctx := context.Background()
	for _, unknown := range []bool{false, true} {
		name := "beside an interrupted entry"
		if unknown {
			name = "beside an interrupted entry whose completion is unknown"
		}
		t.Run(name, func(t *testing.T) {
			f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
			target := commitOn(t, f, 0, "by target\n")
			holder := entryOn(t, f, 1, "by holder\n", nil, unknown)
			rb, err := manualRollback(t, f, target)
			want := "plain kensa recover --host fixture"
			if unknown {
				want = "kensa recover --host fixture --txn " + holder.String() + " --acknowledge-quiescence"
			}
			if err == nil || !strings.Contains(err.Error(), "manual rollback refused") || !strings.Contains(err.Error(), holder.String()) || !strings.Contains(err.Error(), want) {
				t.Fatalf("the rollback beside %s was not refused with its route: %+v %v", holder, rb, err)
			}
			fileIs(t, f, 0, "by target\n")
			var report *engine.RecoveryReport
			if unknown {
				report, err = f.engine.RecoverAcknowledged(ctx, f.transport, "fixture", holder)
			} else {
				report, err = f.engine.RecoverReport(ctx, f.transport, "fixture")
			}
			if err != nil || len(report.Refusals) != 0 {
				t.Fatalf("the printed route for %s was refused: %+v %v", holder, report, err)
			}
			if rb, err := manualRollback(t, f, target); err != nil || !rb.Success {
				t.Fatalf("the rollback was refused once the host was finished: %+v %v", rb, err)
			}
			fileIs(t, f, 0, f.before[0])
			fileIs(t, f, 1, f.before[1])
		})
	}
}

// A store written without the admission gate, or edited, can hold an
// older interrupted entry and a newer run whose own rollback left a step
// pending on the same file. Neither restores under the other: recovery
// refuses the older one and says Kensa restores neither, and the newer
// one's manual rollback is refused beside the older one. The file keeps
// the newer change.
//
// @spec recovery-replay
// @ac AC-27
func TestTwoUnfinishedTransactionsFromAStoreWithoutTheGateRestoreNeither(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-27")
	ctx := context.Background()
	f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
	older := entryOn(t, f, 0, "by older\n", nil, false)
	newer := entryOn(t, f, 0, "by newer\n", nil, false)
	runRollbackFailed(t, f, newer)
	report, err := f.engine.RecoverReport(ctx, f.transport, "fixture")
	if err != nil || len(report.Results) != 0 || len(report.Refusals) != 1 || report.Refusals[0].TransactionID != older ||
		!strings.Contains(report.Refusals[0].Findings[0].Detail, "Kensa restores neither") ||
		strings.Contains(report.Refusals[0].Findings[0].Detail, "kensa rollback") {
		t.Fatalf("the older entry was not refused with neither restored: %+v %v", report, err)
	}
	if rb, err := manualRollback(t, f, newer); err == nil || !strings.Contains(err.Error(), older.String()) {
		t.Fatalf("the newer run's rollback was not refused beside the older entry: %+v %v", rb, err)
	}
	fileIs(t, f, 0, "by newer\n")
}

// A run whose deadman covered a step it reported failed records that step
// pending. Its manual rollback restores it from the captured pre-state with
// the handler's own Rollback, whatever the deadman did: when the deadman
// already ran the write is idempotent, and when it was gone without running,
// or Apply changed part of the file, the file returns to its bytes from
// before. The record then resolves and new work is admitted. A pending
// step Kensa cannot restore refuses the rollback before any change, and
// the refusal of new work says so instead of naming the rollback.
//
// @spec recovery-replay
// @ac AC-29
func TestAManualRollbackRestoresAStepItsDeadmanCovered(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-29")
	failed := []api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: false, Detail: "write failed"}}
	marker := store.Resolution{Pending: []int{0}, Unrestorable: true, Residual: api.StatusRollbackFailed}
	for _, arm := range []struct{ name, onHost string }{
		{"the deadman already ran", ""},
		{"the deadman was gone without running", "by run\n"},
		{"Apply changed part of the file", "by r"},
	} {
		t.Run(arm.name, func(t *testing.T) {
			f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
			id := entryOn(t, f, 0, "by run\n", nil, false)
			runOutcome(t, f, id, api.StatusRollbackFailed, marker, failed)
			onHost := arm.onHost
			if onHost == "" {
				onHost = f.before[0]
			}
			if err := os.WriteFile(f.files[0], []byte(onHost), 0o600); err != nil {
				t.Fatal(err)
			}
			refusedFor(t, f, id.String(), "kensa rollback --host fixture --txn "+id.String())
			if rb, err := manualRollback(t, f, id); err != nil || !rb.Success {
				t.Fatalf("the printed rollback did not restore the covered step: %+v %v", rb, err)
			}
			fileIs(t, f, 0, f.before[0])
			if !settled(t, f, id) {
				t.Fatal("the record did not resolve after every step was restored")
			}
			admitted(t, f)
		})
	}
	for _, arm := range []struct {
		name    string
		marker  store.Resolution
		applied []api.StepResult
	}{
		{"a pending step with no captured pre-state", store.Resolution{Pending: []int{1}, Unrestorable: true, Residual: api.StatusRollbackFailed}, failed},
		{"a pending step that was not captured", marker,
			[]api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: false, Success: false}}},
	} {
		t.Run(arm.name, func(t *testing.T) {
			f := newCancellationFixture(t, engine.WithDeadman(&legsGone{}))
			id := entryOn(t, f, 0, "by run\n", nil, false)
			runOutcome(t, f, id, api.StatusRollbackFailed, arm.marker, arm.applied)
			r := workOn(t, f.engine, f)
			if r.Status != api.StatusErrored || r.Error == nil || !strings.Contains(r.Error.Error(), "cannot all be restored by Kensa") ||
				strings.Contains(r.Error.Error(), "kensa rollback --host") {
				t.Fatalf("the refusal names a rollback that cannot finish %s: %+v %v", id, r, r.Error)
			}
			rb, err := manualRollback(t, f, id)
			if err == nil || !strings.Contains(err.Error(), "refused before any change") {
				t.Fatalf("the rollback of an unrestorable pending step was not refused: %+v %v", rb, err)
			}
			fileIs(t, f, 0, "by run\n")
		})
	}
}

// A run with no deadman whose connection drops after a step's write, with
// SSH exit 255, records that step's completion as lost and keeps it
// pending. Following only the printed text: new work is refused naming the
// acknowledgment first; after it, new work is refused naming kensa
// rollback --txn; that rollback restores the step from its captured
// pre-state with the handler's own Rollback, the record resolves, and new
// work is admitted.
//
// @spec recovery-replay
// @ac AC-29
func TestAManualRollbackRestoresAnAcknowledgedLostCompletion(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-29")
	ctx := context.Background()
	f := newCancellationFixture(t)
	f.transport.target, f.transport.mode = f.files[1], "disconnect"
	id := f.txn.ID
	r, err := f.engine.Run(ctx, f.transport, f.txn, false)
	if err != nil || r == nil || r.Status != api.StatusRollbackFailed || r.HostUnchanged {
		t.Fatalf("the lost completion was not recorded as rollback_failed: %+v %v", r, err)
	}
	fileIs(t, f, 0, f.before[0])
	fileIs(t, f, 1, "changed-1\n")
	if m, err := f.store.LoadResolution(ctx, id); err != nil || m == nil || !m.WorkQuiescenceUnknown || len(m.Pending) != 1 || m.Pending[0] != 1 || len(m.DeadmanLegs) != 0 {
		t.Fatalf("the lost step is not pending with its completion unknown and no deadman: %+v %v", m, err)
	}
	refusedFor(t, f, id.String(), "--txn "+id.String()+" --acknowledge-quiescence")
	if rb, err := manualRollback(t, f, id); err == nil {
		t.Fatalf("the rollback ran before the acknowledgment: %+v", rb)
	}
	fileIs(t, f, 1, "changed-1\n")
	if report, err := f.engine.RecoverAcknowledged(ctx, f.transport, "fixture", id); err != nil || len(report.Refusals) != 0 {
		t.Fatalf("the acknowledgment was refused: %+v %v", report, err)
	}
	fileIs(t, f, 1, "changed-1\n")
	refusedFor(t, f, id.String(), "kensa rollback --host fixture --txn "+id.String())
	if rb, err := manualRollback(t, f, id); err != nil || !rb.Success {
		t.Fatalf("the printed rollback did not restore the lost step: %+v %v", rb, err)
	}
	fileIs(t, f, 0, f.before[0])
	fileIs(t, f, 1, f.before[1])
	if !settled(t, f, id) {
		t.Fatal("the record did not resolve after the lost step was restored")
	}
	admitted(t, f)
}

// A caller cancellation after a successful inverse cannot obscure the
// durable resolution written with an owned persistence context.
// @spec recovery-replay
// @ac AC-29
func TestAcknowledgedLostCompletionManualRollbackAfterCancel(t *testing.T) {
	ctx := context.Background()
	f := newCancellationFixture(t)
	f.transport.target, f.transport.mode = f.files[1], "disconnect"
	id := f.txn.ID
	if r, err := f.engine.Run(ctx, f.transport, f.txn, false); err != nil || r == nil || r.Status != api.StatusRollbackFailed {
		t.Fatalf("lost completion fixture: %+v %v commands=%q", r, err, f.transport.runs)
	}
	if _, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, id); err != nil {
		t.Fatal(err)
	}
	record, err := f.store.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	call, cancel := context.WithCancel(ctx)
	defer cancel()
	f.transport.mu.Lock()
	f.transport.target, f.transport.mode, f.transport.consumed, f.transport.cancel = f.files[1], "cancel-success", false, cancel
	f.transport.mu.Unlock()
	rb, err := f.engine.RollbackTransaction(call, f.transport, record)
	if err != nil || rb == nil || !rb.Success || call.Err() != context.Canceled {
		t.Fatalf("successful inverse reported incomplete: %+v %v", rb, err)
	}
	fileIs(t, f, 1, f.before[1])
	if !settled(t, f, id) {
		t.Fatal("durable resolution remains pending")
	}
	recorded, err := f.store.Get(context.Background(), id)
	if err != nil || recorded == nil || recorded.Status != api.StatusRolledBack {
		t.Fatalf("durable status after inverse: %+v %v", recorded, err)
	}
	admitted(t, f)
}

// A failed post-write read gives no evidence that the earlier pending
// marker still describes the durable outcome.
// @spec recovery-replay
// @ac AC-29
func TestManualRollbackDoesNotReportStalePendingAfterReloadFailure(t *testing.T) {
	ctx := context.Background()
	f := newCancellationFixture(t)
	f.transport.target, f.transport.mode = f.files[1], "disconnect"
	id := f.txn.ID
	if r, err := f.engine.Run(ctx, f.transport, f.txn, false); err != nil || r == nil || r.Status != api.StatusRollbackFailed {
		t.Fatalf("lost completion fixture: %+v %v", r, err)
	}
	if _, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, id); err != nil {
		t.Fatal(err)
	}
	record, err := f.store.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	st := &postRollbackReadFailureStore{SQLite: f.store}
	reg := handler.NewRegistry()
	reg.Register(filecontent.New())
	e := engine.New(engine.WithStore(st), engine.WithRegistry(reg))
	f.transport.mu.Lock()
	f.transport.target, f.transport.mode, f.transport.consumed = "", "", false
	f.transport.mu.Unlock()
	rb, err := e.RollbackTransaction(ctx, f.transport, record)
	if err != nil || rb == nil || rb.Success || !st.finished || !strings.Contains(rb.Detail, "reload") || strings.Contains(rb.Detail, "pending step indices") {
		t.Fatalf("a stale pending marker was asserted after reload failed: %+v %v", rb, err)
	}
}

// A clean committed record has no pending preflight marker. A failed
// read after the successful write still cannot establish a clean reply.
// @spec recovery-replay
// @ac AC-29
func TestCommittedManualRollbackCannotClaimSuccessAfterReloadFailure(t *testing.T) {
	ctx := context.Background()
	f := newCancellationFixture(t)
	committed := f.run(ctx, t, f.transport)
	if committed.Status != api.StatusCommitted {
		t.Fatalf("fixture did not commit: %+v", committed)
	}
	before, err := f.store.LoadResolution(ctx, f.txn.ID)
	if err != nil || before == nil || len(before.Pending) != 0 {
		t.Fatalf("expected no pending preflight marker: %+v %v", before, err)
	}
	record, err := f.store.Get(ctx, f.txn.ID)
	if err != nil || record == nil {
		t.Fatalf("committed record: %+v %v", record, err)
	}
	st := &postRollbackReadFailureStore{SQLite: f.store}
	reg := handler.NewRegistry()
	reg.Register(filecontent.New())
	e := engine.New(engine.WithStore(st), engine.WithRegistry(reg))
	rb, err := e.RollbackTransaction(ctx, f.transport, record)
	if err != nil || rb == nil || rb.Success || !st.finished || !strings.Contains(rb.Detail, "cannot be confirmed") || strings.Contains(rb.Detail, "pending step indices") {
		t.Fatalf("unconfirmed clean reload returned success or stale pending: %+v %v", rb, err)
	}
	for i := range f.files {
		fileIs(t, f, i, f.before[i])
	}
	recorded, err := f.store.Get(ctx, f.txn.ID)
	if err != nil || recorded == nil || recorded.Status != api.StatusRolledBack {
		t.Fatalf("persisted status: %+v %v", recorded, err)
	}
}

// uncapturedFile restores like file_content but reports itself not
// capturable, so a pre-state that says capturable disagrees with it.
type uncapturedFile struct{ *filecontent.Handler }

func (*uncapturedFile) Name() string     { return "uncaptured_file" }
func (*uncapturedFile) Capturable() bool { return false }

// A manual rollback of a run's own outcome checks its pending steps before
// any change, with recovery's identity check against the controller's
// registry. The intent checked is the step the run recorded at each pending
// index (what the rollback dispatches), and the journal's intent step only
// where the run recorded none; the journal's step must also agree with the
// recorded step (TestAManualRollbackRefusesAJournalItCannotAgreeWith). Refused, with no command sent to the host
// and the record unchanged: a pre-state whose mechanism differs from its
// step's; a recorded step that disagrees with both its pre-state and its
// journal step; two pre-states for one step (only a library caller can pass
// such a record: the store keys pre-states by step); a pre-state whose
// capturable flag disagrees with its handler; and a pending pre-state with
// no step. The run's other applied steps are not checked here: they are
// dispatched as any manual rollback dispatches them.
//
// @spec recovery-replay
// @ac AC-29
func TestAManualRollbackChecksItsPendingStepsAgainstTheRecordedSteps(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-29")
	ctx := context.Background()
	registry := handler.NewRegistry()
	registry.Register(filecontent.New())
	registry.Register(&qualifiedFixture{filecontent.New()})
	registry.Register(&uncapturedFile{filecontent.New()})
	failed := []api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: false, Detail: "write failed"}}
	for _, arm := range []struct {
		name    string
		pending []int
		tamper  func(*api.TransactionRecord)
		finding engine.RecoveryFindingCode
	}{
		{"a pre-state whose mechanism differs from its step's", []int{0}, func(r *api.TransactionRecord) {
			r.PreStates[0].Mechanism = "qualified_fixture"
		}, engine.FindingMechanismMismatch},
		{"a recorded step that disagrees with its pre-state and its journal step", []int{0}, func(r *api.TransactionRecord) {
			r.Steps[0].Mechanism = "qualified_fixture"
		}, engine.FindingMechanismMismatch},
		{"two pre-states for one step", []int{0}, func(r *api.TransactionRecord) {
			r.PreStates = append(r.PreStates, r.PreStates[0])
		}, engine.FindingDuplicatePreStateIndex},
		{"a capturable flag its handler disagrees with", []int{0}, func(r *api.TransactionRecord) {
			r.PreStates[0].Mechanism = "uncaptured_file"
			r.Steps[0].Mechanism = "uncaptured_file"
		}, engine.FindingCapturabilityDisagreement},
		{"a pending pre-state with no step", []int{1}, func(r *api.TransactionRecord) {
			extra := r.PreStates[0]
			extra.StepIndex = 1
			r.PreStates = append(r.PreStates, extra)
		}, engine.FindingUnmatchedPreState},
	} {
		t.Run(arm.name, func(t *testing.T) {
			f := newCancellationFixture(t, engine.WithRegistry(registry))
			id := entryOn(t, f, 0, "by run\n", nil, false)
			marker := store.Resolution{Pending: arm.pending, Unrestorable: true, Residual: api.StatusRollbackFailed}
			runOutcome(t, f, id, api.StatusRollbackFailed, marker, failed)
			record, err := f.store.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			arm.tamper(record)
			before, err := f.store.LoadResolution(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			sent := len(f.transport.runs)
			rb, err := f.engine.RollbackTransaction(ctx, f.transport, record)
			if err == nil || !strings.Contains(err.Error(), "refused before any change") || !strings.Contains(err.Error(), string(arm.finding)) {
				t.Fatalf("the rollback of a bundle recovery refuses (%s) was not refused naming it: %+v %v", arm.finding, rb, err)
			}
			if got := f.transport.runs[sent:]; len(got) != 0 {
				t.Fatalf("the refused rollback sent commands to the host: %q", got)
			}
			fileIs(t, f, 0, "by run\n")
			after, err := f.store.LoadResolution(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if fmt.Sprintf("%+v", before) != fmt.Sprintf("%+v", after) {
				t.Fatalf("the refused rollback changed the safety record: %+v -> %+v", before, after)
			}
			if stored, err := f.store.Get(ctx, id); err != nil || stored.Status != api.StatusRollbackFailed {
				t.Fatalf("the refused rollback changed the record: %+v %v", stored, err)
			}
		})
	}
}

// readMissesStore answers the pre-capture read with nothing unfinished,
// as a read that lost a race would, while PREPARE still checks under the
// write lock.
type readMissesStore struct{ *store.SQLite }

func (readMissesStore) UnfinishedOn(context.Context, store.HostKeys, uuid.UUID) ([]store.Unfinished, error) {
	return nil, nil
}

// New work beside an unfinished transaction sends no capture or change
// command to the host: the read before capture refuses it, so no command
// touches its target. When that read misses (a race), PREPARE refuses
// under the write lock after the capture's reads and before any write, and
// the target keeps its bytes.
//
// @spec recovery-replay
// @ac AC-32
func TestARefusedTransactionSendsNoCaptureOrChange(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-32")
	isWrite := isContentWrite
	// The matcher must recognize the write an admitted run sends, or the
	// assertions below hold vacuously.
	control := newCancellationFixture(t)
	sent := len(control.transport.runs)
	if r := workOn(t, control.engine, control); r.Status != api.StatusCommitted {
		t.Fatalf("the control run was not admitted: %+v %v", r, r.Error)
	}
	// What an admitted run sends to the target before its first write is
	// its capture's reads; the race arm may send those and nothing else.
	recognized := false
	var captureReads []string
	for _, command := range control.transport.runs[sent:] {
		if isWrite(command, control.files[2]) {
			recognized = true
			break
		}
		if strings.Contains(command, control.files[2]) {
			captureReads = append(captureReads, command)
		}
	}
	if !recognized || len(captureReads) == 0 {
		t.Fatalf("the control run does not show a capture read and then a write: %q", control.transport.runs[sent:])
	}
	for _, arm := range []struct {
		name   string
		misses bool
	}{{"the read before capture refuses", false}, {"the read misses and PREPARE refuses", true}} {
		t.Run(arm.name, func(t *testing.T) {
			f := newCancellationFixture(t)
			id := entryOn(t, f, 0, "by A\n", nil, false)
			if arm.misses {
				registry := handler.NewRegistry()
				registry.Register(filecontent.New())
				f.engine = engine.New(engine.WithStore(readMissesStore{f.store}), engine.WithRegistry(registry))
			}
			sent := len(f.transport.runs)
			refusedFor(t, f, id.String(), "plain kensa recover --host fixture")
			var touched, writes []string
			for _, command := range f.transport.runs[sent:] {
				if strings.Contains(command, f.files[2]) {
					touched = append(touched, command)
				}
				if isWrite(command, f.files[2]) {
					writes = append(writes, command)
				}
			}
			t.Logf("commands sent: %d; touching the target: %d; writes: %d", len(f.transport.runs[sent:]), len(touched), len(writes))
			if len(writes) != 0 {
				t.Fatalf("the refused transaction wrote to its target: %q", writes)
			}
			if !arm.misses && len(touched) != 0 {
				t.Fatalf("the refused transaction captured or changed its target before the refusal: %q", touched)
			}
			if arm.misses && len(touched) == 0 {
				t.Fatal("the race arm never reached capture, so it does not test the refusal at PREPARE")
			}
			if arm.misses {
				// Every command touching the target is one of the capture's
				// reads, in the order an admitted run sends them.
				if len(touched) != len(captureReads) {
					t.Fatalf("the refused transaction sent %d commands touching its target, not the %d capture reads: %q", len(touched), len(captureReads), touched)
				}
				for i, command := range touched {
					if want := strings.ReplaceAll(captureReads[i], control.files[2], f.files[2]); command != want {
						t.Fatalf("command %d touching the target is not the capture read:\n got %q\nwant %q", i, command, want)
					}
				}
			}
			if entries, err := f.store.LoadOpenJournalEntries(context.Background()); err != nil || len(entries) != 1 || entries[0].TxnID != id {
				t.Fatalf("the refused transaction left a PREPARE: %+v %v", entries, err)
			}
		})
	}
}

// journalReadFails is the store with LoadJournalEntry failing while fail
// is set, as a busy or broken read would.
type journalReadFails struct {
	*store.SQLite
	fail *bool
}

func (s journalReadFails) LoadJournalEntry(ctx context.Context, id uuid.UUID) (api.JournalEntry, error) {
	if *s.fail {
		return api.JournalEntry{}, errors.New("injected: journal read failed")
	}
	return s.SQLite.LoadJournalEntry(ctx, id)
}

// A failed read of the journal entry a pending step's check needs refuses
// the manual rollback as retryable, changing nothing, and never as a
// permanent identity problem; once the read succeeds, the same rollback
// restores the step.
//
// @spec recovery-replay
// @ac AC-29
func TestAManualRollbackRetriesAFailedJournalRead(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-29")
	ctx := context.Background()
	f := newCancellationFixture(t)
	id := entryOn(t, f, 0, "by run\n", nil, false)
	// The run recorded no step at index 0, so its check needs the journal.
	runOutcome(t, f, id, api.StatusRollbackFailed, store.Resolution{Pending: []int{0}, Unrestorable: true, Residual: api.StatusRollbackFailed}, nil)
	fail := true
	registry := handler.NewRegistry()
	registry.Register(filecontent.New())
	e := engine.New(engine.WithStore(journalReadFails{f.store, &fail}), engine.WithRegistry(registry))
	record, err := f.store.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	sent := len(f.transport.runs)
	rb, err := e.RollbackTransaction(ctx, f.transport, record)
	if err == nil || !strings.Contains(err.Error(), "refused before any change") || !strings.Contains(err.Error(), "injected: journal read failed") ||
		!strings.Contains(err.Error(), "run it again") || strings.Contains(err.Error(), "unmatched_prestate") || strings.Contains(err.Error(), "by hand") {
		t.Fatalf("a failed journal read was not refused as retryable: %+v %v", rb, err)
	}
	if got := f.transport.runs[sent:]; len(got) != 0 {
		t.Fatalf("the refused rollback sent commands to the host: %q", got)
	}
	fileIs(t, f, 0, "by run\n")
	if !strings.Contains(workOn(t, e, f).Error.Error(), "kensa rollback --host fixture --txn "+id.String()) {
		t.Fatal("while the read fails, new work is not refused naming the rollback")
	}
	fail = false
	if rb, err := e.RollbackTransaction(ctx, f.transport, record); err != nil || !rb.Success {
		t.Fatalf("the rollback did not restore once the read succeeded: %+v %v", rb, err)
	}
	fileIs(t, f, 0, f.before[0])
	if !settled(t, f, id) {
		t.Fatal("the restored transaction is not settled")
	}
}
