package engine_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/client"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// fixtureReason is a refusal reason in the form the converted handlers use.
const fixtureReason = "fixture_set: refusing: /etc/fixture.conf carries extended attributes (user.x)"

// refusingHandler declines before any change, as the converted handlers do.
func refusingHandler(name string, capturable bool) *engine.FakeHandler {
	h := &engine.FakeHandler{HandlerName: name, IsCapturable: capturable,
		ApplyErr: fmt.Errorf("%s: %w", fixtureReason, api.ErrRefused)}
	if capturable {
		h.CapturePreState = &api.PreState{Mechanism: name, Capturable: true, Data: map[string]any{"prior": "original"}}
	}
	return h
}

// uncopyableRefuser refuses, and its captured state holds a value the
// evidence envelope cannot copy, so the envelope cannot be signed.
func uncopyableRefuser() *engine.FakeHandler {
	h := refusingHandler("fixture_set", true)
	h.CapturePreState.Data["typed_map"] = map[string]string{"a": "b"}
	return h
}

// driftingHandler refuses, but its state reads back differently after the
// first capture, or cannot be read back at all.
type driftingHandler struct {
	*engine.FakeHandler
	unreadable bool
	// stable is how many captures read back the original state.
	stable int
	// drifted is the state read back after the stable captures; nil reads
	// back a changed value.
	drifted  map[string]any
	mu       sync.Mutex
	captures int
}

func (d *driftingHandler) Capture(ctx context.Context, tr api.Transport, p api.Params) (*api.PreState, error) {
	d.mu.Lock()
	d.captures++
	n := d.captures
	d.mu.Unlock()
	if n <= max(d.stable, 1) {
		return d.FakeHandler.Capture(ctx, tr, p)
	}
	if d.unreadable {
		return nil, errors.New("induced read-back failure")
	}
	if d.drifted != nil {
		return &api.PreState{Mechanism: d.HandlerName, Capturable: true, Data: d.drifted}, nil
	}
	return &api.PreState{Mechanism: d.HandlerName, Capturable: true, Data: map[string]any{"prior": "changed"}}, nil
}

// unknownRefuser refuses, but its completion is lost first: whether the
// call changed anything is not known.
type unknownRefuser struct{ *engine.FakeHandler }

func (u unknownRefuser) Apply(ctx context.Context, tr api.Transport, p api.Params, pre *api.PreState) (*api.StepResult, error) {
	completion.Unknown(ctx, errors.New("induced lost completion"))
	return u.FakeHandler.Apply(ctx, tr, p, pre)
}

// classifiedTransport opens a completion scope per call, as the SSH and
// agent transports do, so a lost completion is detected.
type classifiedTransport struct{ *engine.FakeTransport }

func (classifiedTransport) BeginTransactionCall(ctx context.Context) (context.Context, func() (bool, error)) {
	return completion.Begin(ctx)
}

type refusalRun struct {
	res    *api.TransactionResult
	events []api.Event
}

// runRefusal drives txn through Run with a real signer and the given store,
// and collects the events it published.
func runRefusal(t *testing.T, st engine.Store, signer engine.Signer, txn *api.Transaction, handlers ...api.Handler) refusalRun {
	return runRefusalOver(t, engine.NewFakeTransport(), st, signer, txn, handlers...)
}

func runRefusalOver(t *testing.T, tr api.Transport, st engine.Store, signer engine.Signer, txn *api.Transaction, handlers ...api.Handler) refusalRun {
	return runRefusalWith(t, tr, st, signer, txn, nil, handlers...)
}

func runRefusalWith(t *testing.T, tr api.Transport, st engine.Store, signer engine.Signer, txn *api.Transaction, opts []engine.Option, handlers ...api.Handler) refusalRun {
	t.Helper()
	r := handler.NewRegistry()
	for _, h := range handlers {
		r.Register(h)
	}
	bus := engine.NewInMemoryEventBus()
	subCtx, cancel := context.WithCancel(context.Background())
	ch, err := bus.Subscribe(subCtx, api.EventFilter{})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	opts = append([]engine.Option{engine.WithRegistry(r), engine.WithEvents(bus), engine.WithStore(st), engine.WithSigner(signer)}, opts...)
	res, err := engine.New(opts...).Run(context.Background(), tr, txn, false)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	cancel()
	return refusalRun{res: res, events: drainEvents(ch)}
}

func kinds(events []api.Event) map[api.EventKind]int {
	out := map[api.EventKind]int{}
	for _, ev := range events {
		out[ev.Kind]++
	}
	return out
}

// requireRefusedImpliesUnchangedAndNoError is the property every result
// must keep: refused implies the host unchanged and no error.
func requireRefusedImpliesUnchangedAndNoError(t *testing.T, res *api.TransactionResult) {
	t.Helper()
	if res.Status == api.StatusRefused && (!res.HostUnchanged || res.Error != nil) {
		t.Errorf("refused with HostUnchanged=%v Error=%v", res.HostUnchanged, res.Error)
	}
}

// A first-step refusal ends the transaction refused, with every field a
// refused result promises, for a step whose state Kensa captures and one
// whose state it cannot capture.
//
// @spec engine-transaction
// @ac AC-62
func TestRefused_FirstStepRefusalIsRefused(t *testing.T) {
	t.Run("engine-transaction/AC-62", func(t *testing.T) {
		for _, capturable := range []bool{true, false} {
			t.Run(fmt.Sprintf("capturable=%v", capturable), func(t *testing.T) {
				signer := realSigner(t)
				st := openStore(t)
				later := capOK("fixture_later")
				// A rule with a step Kensa cannot capture is transactional:false.
				txn := applyFailTxn(capturable, "fixture_set", "fixture_later")
				run := runRefusal(t, st, signer, txn, refusingHandler("fixture_set", capturable), later)
				res := run.res
				if res.Status != api.StatusRefused {
					t.Fatalf("status %s (error %v), want refused", res.Status, res.Error)
				}
				requireRefusedImpliesUnchangedAndNoError(t, res)
				if !res.HostUnchanged || res.Error != nil {
					t.Errorf("HostUnchanged=%v Error=%v", res.HostUnchanged, res.Error)
				}
				// Signed, with the refused decision.
				if res.Envelope == nil || res.Envelope.Decision != api.StatusRefused || len(res.Envelope.Signature) == 0 {
					t.Fatalf("envelope %+v", res.Envelope)
				}
				mustVerify(t, signer, res.Envelope, "refused envelope")
				// One step with the bare reason, nothing committed or rolled
				// back, a pre-state and post-state per declared step.
				if len(res.Steps) != 1 {
					t.Fatalf("%d steps, want exactly one", len(res.Steps))
				}
				s := res.Steps[0]
				if s.Success || s.Staged || s.Stranded || s.Capturable != capturable || s.Detail != fixtureReason {
					t.Errorf("step %+v; want the bare reason %q", s, fixtureReason)
				}
				if res.AlreadyCompliant || res.CommittedAt != nil || res.RolledBackAt != nil {
					t.Errorf("AlreadyCompliant=%v CommittedAt=%v RolledBackAt=%v", res.AlreadyCompliant, res.CommittedAt, res.RolledBackAt)
				}
				if len(res.PreStates) != 2 || len(res.Envelope.PreStateBundle) != 2 || len(res.Envelope.PostStateBundle) != 2 {
					t.Errorf("pre=%d bundle=%d post=%d, want one per declared step", len(res.PreStates), len(res.Envelope.PreStateBundle), len(res.Envelope.PostStateBundle))
				}
				if len(res.RollbackResults) != 0 || len(res.Envelope.RollbackResults) != 0 || len(res.Envelope.ValidatorResults) != 0 {
					t.Errorf("rollback=%d envelope rollback=%d validators=%d, want none", len(res.RollbackResults), len(res.Envelope.RollbackResults), len(res.Envelope.ValidatorResults))
				}
				if later.ApplyCalls != 0 {
					t.Errorf("a later step ran %d time(s)", later.ApplyCalls)
				}
				// The Refused event, and no RolledBack event.
				k := kinds(run.events)
				if k[api.Refused] != 1 || k[api.RolledBack] != 0 {
					t.Errorf("events %v, want one refused and no rolled_back", k)
				}
				for _, ev := range run.events {
					if ev.Kind != api.Refused {
						continue
					}
					if d, ok := ev.Data.(api.RefusedData); !ok || d.Detail != fixtureReason || d.RuleID != txn.RuleID || ev.TxnID == nil || *ev.TxnID != txn.ID {
						t.Errorf("refused event %+v", ev)
					}
				}
				// Resolved: no recovery entry and no admission hold remain.
				ctx := context.Background()
				if marker, err := st.LoadResolution(ctx, txn.ID); err != nil || marker == nil || !marker.Resolved || len(marker.Pending) != 0 || marker.Unrestorable {
					t.Errorf("resolution %+v err %v, want resolved with nothing pending", marker, err)
				}
				if entries, err := st.LoadRecoverableJournalEntries(ctx); err != nil || len(entries) != 0 {
					t.Errorf("recoverable journal entries %d err %v, want none", len(entries), err)
				}
				if unfinished, err := st.UnfinishedOn(ctx, store.HostNames(txn.HostID), [16]byte{}); err != nil || len(unfinished) != 0 {
					t.Errorf("unfinished %v err %v, want none", unfinished, err)
				}
			})
		}
	})
}

// Every refusal that cannot keep refused's promises reports what it did
// before refusals were reported: a refusal after an earlier step applied, a
// refusal whose host cannot be confirmed unchanged, a failure that is not a
// refusal, and a refusal whose evidence cannot be signed or recorded.
//
// @spec engine-transaction
// @ac AC-63
func TestRefused_FallsBackWhenItCannotKeepItsPromises(t *testing.T) {
	t.Run("engine-transaction/AC-63", func(t *testing.T) {
		drift := func(unreadable bool) api.Handler {
			return &driftingHandler{FakeHandler: refusingHandler("fixture_set", true), unreadable: unreadable}
		}
		cases := []struct {
			name      string
			store     func(t *testing.T) engine.Store
			signer    func(t *testing.T) engine.Signer
			txn       *api.Transaction
			handlers  []api.Handler
			status    api.TransactionStatus
			unchanged bool
			errText   string
		}{
			{"refusal after an earlier step applied", nil, nil, applyFailTxn(true, "fixture_first", "fixture_set"),
				[]api.Handler{capOK("fixture_first"), refusingHandler("fixture_set", true)}, api.StatusRollbackFailed, false, ""},
			{"refusal after a step that cannot be rolled back", nil, nil, applyFailTxn(false, "fixture_first", "fixture_set"),
				[]api.Handler{&engine.FakeHandler{HandlerName: "fixture_first"}, refusingHandler("fixture_set", false)}, api.StatusRollbackFailed, false, ""},
			{"state read back differs", nil, nil, applyFailTxn(true, "fixture_set"),
				[]api.Handler{drift(false)}, api.StatusRollbackFailed, false, "differs from the captured pre-state"},
			{"state cannot be read back", nil, nil, applyFailTxn(true, "fixture_set"),
				[]api.Handler{drift(true)}, api.StatusRollbackFailed, false, "could not be read back"},
			{"completion unknown", nil, nil, applyFailTxn(true, "fixture_set"),
				[]api.Handler{unknownRefuser{refusingHandler("fixture_set", true)}}, api.StatusRollbackFailed, false, "quiescence unknown"},
			{"a failure that is not a refusal", nil, nil, applyFailTxn(true, "fixture_set"),
				[]api.Handler{&engine.FakeHandler{HandlerName: "fixture_set", IsCapturable: true, ApplyErr: errors.New(fixtureReason)}}, api.StatusRollbackFailed, false, fixtureReason},
			{"the signer fails", nil, func(*testing.T) engine.Signer { return signFailSigner{} }, applyFailTxn(true, "fixture_set"),
				[]api.Handler{refusingHandler("fixture_set", true)}, api.StatusErrored, true, "induced signer failure"},
			{"the evidence cannot be copied", nil, nil, applyFailTxn(true, "fixture_set"),
				[]api.Handler{uncopyableRefuser()}, api.StatusErrored, true, "evidence: "},
			{"the result cannot be recorded", func(*testing.T) engine.Store { return persistFailStore{} }, nil, applyFailTxn(true, "fixture_set"),
				[]api.Handler{refusingHandler("fixture_set", true)}, api.StatusErrored, true, "induced persist failure"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var st engine.Store = openStore(t)
				if tc.store != nil {
					st = tc.store(t)
				}
				var signer engine.Signer = realSigner(t)
				if tc.signer != nil {
					signer = tc.signer(t)
				}
				var tr api.Transport = engine.NewFakeTransport()
				if tc.name == "completion unknown" {
					tr = classifiedTransport{engine.NewFakeTransport()}
				}
				run := runRefusalOver(t, tr, st, signer, tc.txn, tc.handlers...)
				res := run.res
				requireRefusedImpliesUnchangedAndNoError(t, res)
				if res.Status != tc.status || res.HostUnchanged != tc.unchanged {
					t.Fatalf("status %s HostUnchanged %v (error %v), want %s %v", res.Status, res.HostUnchanged, res.Error, tc.status, tc.unchanged)
				}
				if tc.errText != "" && (res.Error == nil || !strings.Contains(res.Error.Error(), tc.errText)) {
					t.Errorf("error %v, want it to say %q", res.Error, tc.errText)
				}
				if k := kinds(run.events); k[api.Refused] != 0 {
					t.Errorf("a result that is not refused published %d refused event(s)", k[api.Refused])
				}
				if res.Status == api.StatusErrored && res.Envelope != nil && (res.Envelope.Decision == api.StatusRefused) {
					t.Errorf("errored result kept the refused decision")
				}
			})
		}
	})
}

// refusingAgent answers Apply as the real agent client does for a refusal:
// an AgentError with the refused code and the bare reason.
type refusingAgent struct{ fakeAgentClient }

func (a *refusingAgent) Apply(context.Context, string, api.Params, *api.PreState) (*api.StepResult, error) {
	a.applyCount.Add(1)
	return nil, &client.AgentError{Code: client.CodeRefused, Detail: fixtureReason}
}

// The same refusal gives the same refused result in agent mode as in shell
// mode: host unchanged, no error, signed, and the same step Detail.
//
// @spec engine-transaction
// @ac AC-66
func TestRefused_AgentModeMatchesShellMode(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-66")
	signer := realSigner(t)
	shell := runRefusal(t, openStore(t), signer, applyFailTxn(true, "fixture_set"), refusingHandler("fixture_set", true)).res
	agent := &refusingAgent{}
	// The registry still names the mechanism, so the engine knows it is
	// capturable; Capture and Apply go to the agent.
	viaAgent := runRefusalWith(t, engine.NewFakeTransport(), openStore(t), signer, applyFailTxn(true, "fixture_set"),
		[]engine.Option{engine.WithAgentClient(agent)}, &engine.FakeHandler{HandlerName: "fixture_set", IsCapturable: true}).res
	if agent.applyCount.Load() != 1 {
		t.Fatalf("agent Apply calls %d, want 1", agent.applyCount.Load())
	}
	for name, res := range map[string]*api.TransactionResult{"shell": shell, "agent": viaAgent} {
		if res.Status != api.StatusRefused {
			t.Fatalf("%s: status %s (error %v), want refused", name, res.Status, res.Error)
		}
		requireRefusedImpliesUnchangedAndNoError(t, res)
		if res.Envelope == nil || len(res.Envelope.Signature) == 0 {
			t.Errorf("%s: envelope not signed", name)
		}
	}
	if len(viaAgent.Steps) != 1 || viaAgent.Steps[0].Detail != shell.Steps[0].Detail || shell.Steps[0].Detail != fixtureReason {
		t.Errorf("agent detail %q, shell detail %q; want both %q", viaAgent.Steps[0].Detail, shell.Steps[0].Detail, fixtureReason)
	}
}

// The post-state a refused envelope records is the read-back that confirmed
// the refusal, not a later read: a host that changes after the confirmation
// cannot put a changed post-state into a record that says refused.
//
// @spec engine-transaction
// @ac AC-62
func TestRefused_EvidenceKeepsTheConfirmingReadBack(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-62")
	h := &driftingHandler{FakeHandler: refusingHandler("fixture_set", true), stable: 2}
	res := runRefusal(t, openStore(t), realSigner(t), applyFailTxn(true, "fixture_set"), h).res
	if res.Status != api.StatusRefused {
		t.Fatalf("status %s (error %v), want refused", res.Status, res.Error)
	}
	if got := res.Envelope.PostStateBundle[0].Data["prior"]; got != "original" {
		t.Errorf("envelope post-state %v, want the confirming read-back", res.Envelope.PostStateBundle[0].Data)
	}
}
