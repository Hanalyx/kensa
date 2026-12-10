package engine_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
)

// closingTransport observes its calls as ssh and the agent client do, and
// closes itself right after the write of its target file. A closed
// transport refuses every later call before sending it, as ssh's closed
// check does, until the test reopens it.
type closingTransport struct {
	inner  *cancellationTransport
	target string
	mu     sync.Mutex
	closed bool
}

func (tr *closingTransport) BeginTransactionCall(ctx context.Context) (context.Context, func() (bool, error)) {
	return completion.Begin(ctx)
}

func (tr *closingTransport) Run(ctx context.Context, command string) (result *api.CommandResult, err error) {
	tr.mu.Lock()
	closed := tr.closed
	tr.mu.Unlock()
	if closed {
		err = errors.New("fixture: transport is closed")
		completion.NotSent(ctx, err)
		return nil, err
	}
	result, err = tr.inner.Run(ctx, command)
	if err != nil {
		completion.Unknown(ctx, err)
	} else {
		completion.Acknowledge(ctx)
	}
	if err == nil && tr.target != "" && isContentWrite(command, tr.target) {
		tr.mu.Lock()
		tr.closed = true
		tr.mu.Unlock()
	}
	return result, err
}

func (tr *closingTransport) Put(ctx context.Context, local, remote string, mode fs.FileMode) error {
	return tr.inner.Put(ctx, local, remote, mode)
}
func (tr *closingTransport) Get(ctx context.Context, remote, local string) error {
	return tr.inner.Get(ctx, remote, local)
}
func (*closingTransport) ControlChannelSensitive() bool { return false }
func (*closingTransport) Close() error                  { return nil }

func (tr *closingTransport) reopen() {
	tr.mu.Lock()
	tr.closed = false
	tr.target = ""
	tr.mu.Unlock()
}

// refusedApplyRestores runs f's transaction over tr, which closes during
// it. It requires that the run did not commit, that file changed still
// holds its new bytes, and that every step in pending is pending with the
// work's completion unknown and nothing recorded unrestorable. It then
// reopens tr, acknowledges the unknown completion, and requires the
// manual rollback (engine.RollbackTransaction, what the printed kensa
// rollback --txn runs) to restore every file to its bytes from before.
func refusedApplyRestores(t *testing.T, f *cancellationFixture, tr *closingTransport, changed int, pending ...int) {
	t.Helper()
	ctx := context.Background()
	result, err := f.engine.Run(ctx, tr, f.txn, false)
	if err != nil || result == nil {
		t.Fatalf("Run result=%v error=%v", result, err)
	}
	f.expectFile(t, changed, false)
	if result.Status == api.StatusCommitted || result.Error == nil {
		t.Fatalf("a refused Apply call was reported as success: %+v", result)
	}
	marker, err := f.store.LoadResolution(ctx, f.txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int]bool{}
	for _, i := range marker.Pending {
		got[i] = true
	}
	if !marker.WorkQuiescenceUnknown || marker.Unrestorable || marker.Residual == api.StatusRollbackFailed {
		t.Fatalf("the refused Apply is not recorded as unknown completion with nothing unrestorable: %+v", marker)
	}
	for _, i := range pending {
		if !got[i] {
			t.Fatalf("step %d is not pending: %+v", i, marker)
		}
	}
	tr.reopen()
	report, err := f.engine.RecoverAcknowledged(ctx, tr, f.txn.HostID, f.txn.ID)
	if err != nil || len(report.Refusals) != 0 {
		t.Fatalf("the acknowledgment was refused: %+v %v", report, err)
	}
	record, err := f.store.Get(ctx, f.txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := f.engine.RollbackTransaction(ctx, tr, record)
	if err != nil || rb == nil || !rb.Success {
		t.Fatalf("the manual rollback did not restore the transaction: %+v %v", rb, err)
	}
	for i := range f.files {
		f.expectFile(t, i, true)
	}
}

// A file_content Apply is a single call. Here the transport closes after
// step 1's write, so step 2's Apply is refused before anything of it was
// sent. Outside a rollback or compensation call that refusal is unknown
// completion, as before: step 2 stays pending with unknown quiescence and
// nothing is recorded unrestorable. The compensations of steps 0 and 1,
// refused by the same closed transport, leave those steps pending. After
// the acknowledgment the manual rollback restores every file.
//
// @spec engine-transaction
// @ac AC-58
func TestAnApplyRefusedOnAClosedTransportStaysPendingAndIsRestored(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-58")
	f := newCancellationFixture(t)
	refusedApplyRestores(t, f, &closingTransport{inner: f.transport, target: f.files[1]}, 1, 0, 1, 2)
}

// twoCallFixture is test-only: a file_content step whose Apply makes a
// second call after its write, so one Apply can have a call acknowledged
// and a later call refused.
type twoCallFixture struct{ *filecontent.Handler }

func (*twoCallFixture) Name() string { return "two_call_fixture" }

func (h *twoCallFixture) Apply(ctx context.Context, tr api.Transport, params api.Params, pre *api.PreState) (*api.StepResult, error) {
	res, err := h.Handler.Apply(ctx, tr, params, pre)
	if err != nil || res == nil || !res.Success {
		return res, err
	}
	if _, err := tr.Run(ctx, "true"); err != nil {
		return nil, fmt.Errorf("after the write: %w", err)
	}
	return res, nil
}

// An Apply whose write was acknowledged and whose next call the closed
// transport refused stays pending with its completion unknown: a refusal
// is not sent only in a rollback or compensation call, so the write it
// made is not recorded as unrestorable. After the acknowledgment the
// manual rollback restores that write, and the step before it, whose
// compensation was refused, too.
//
// @spec engine-transaction
// @ac AC-58
func TestAnApplyRefusedAfterItsWriteStaysPendingAndIsRestored(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-58")
	f := newCancellationFixture(t)
	f.txn.Steps[1].Mechanism = "two_call_fixture"
	reg := handler.NewRegistry()
	reg.Register(filecontent.New())
	reg.Register(&twoCallFixture{filecontent.New()})
	f.engine = engine.New(engine.WithStore(f.store), engine.WithRegistry(reg))
	refusedApplyRestores(t, f, &closingTransport{inner: f.transport, target: f.files[1]}, 1, 0, 1)
}

// failingWriteTransport observes its calls and answers the write of its
// target file with exit 1 without running it; every other command runs.
type failingWriteTransport struct {
	closingTransport
	fail string
}

func (tr *failingWriteTransport) Run(ctx context.Context, command string) (*api.CommandResult, error) {
	if isContentWrite(command, tr.fail) {
		completion.Acknowledge(ctx)
		return &api.CommandResult{ExitCode: 1, Stderr: "fixture: write failed"}, nil
	}
	return tr.closingTransport.Run(ctx, command)
}

// kensa recover reports what became of each step of an interrupted
// transaction whose restoration ran: a step it restored reads restored,
// and a step whose restore command answered with a failure is not
// restored and is named with its class.
//
// @spec cli-rollback-session-aware
// @ac AC-26
func TestRecoverReportsWhatBecameOfEachStepItRan(t *testing.T) {
	t.Log("// @spec cli-rollback-session-aware\n// @ac AC-26")
	ctx := context.Background()
	f := newCancellationFixture(t)
	var steps []api.Step
	var pres []api.PreState
	for i := 0; i < 2; i++ {
		step := api.Step{Index: i, Mechanism: "file_content", Params: api.Params{"path": f.files[i], "content": "by entry\n", "mode": "0600"}}
		pre, err := filecontent.New().Capture(ctx, f.transport, step.Params)
		if err != nil {
			t.Fatal(err)
		}
		pre.StepIndex = i
		steps, pres = append(steps, step), append(pres, *pre)
	}
	id := uuid.New()
	if err := f.store.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: engine.FakeObservedIdentity(engine.FakeTargetIdentity), TxnID: id, HostID: f.txn.HostID, RuleID: "entry-two-steps", Transactional: true,
		Phase: "applying", Cursor: 1, Intent: steps, CreatedAt: time.Now().UTC()}, pres); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := os.WriteFile(f.files[i], []byte("by entry\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tr := &failingWriteTransport{closingTransport: closingTransport{inner: f.transport}, fail: f.files[1]}
	report, err := f.engine.RecoverReport(ctx, tr, f.txn.HostID)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	fileIs(t, f, 0, f.before[0])
	fileIs(t, f, 1, "by entry\n")
	got := map[int]rollbackoutcome.Class{}
	for _, st := range report.StepOutcomes[id] {
		got[st.Index] = st.Class
	}
	if len(got) != 2 || got[0] != rollbackoutcome.Restored || got[1] == "" || got[1] == rollbackoutcome.Restored {
		t.Fatalf("the recovery does not say what became of each step it ran: %+v", report.StepOutcomes[id])
	}
	if got[1] != rollbackoutcome.Failed {
		t.Errorf("the step whose restore answered with a failure reads %q, want failed", got[1])
	}
}
