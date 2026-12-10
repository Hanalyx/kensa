package engine_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// k1Timer arms with no durable legs; its cancel is confirmed unless failCancel.
type k1Timer struct{ failCancel bool }

func (k1Timer) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	return "", 0, nil
}

func (t k1Timer) Cancel(context.Context, api.Transport, uuid.UUID) error {
	if t.failCancel {
		return errors.New("induced: the timer cancel was not confirmed")
	}
	return nil
}

// journalClearFailStore stores the outcome but cannot clear its journal entry.
type journalClearFailStore struct{ *store.SQLite }

func (journalClearFailStore) ClearJournalEntry(context.Context, uuid.UUID) error {
	return errors.New("induced: the journal entry could not be cleared")
}

// deadmanClearFailStore cannot clear a deadman record after its cancel.
type deadmanClearFailStore struct{ *store.SQLite }

func (deadmanClearFailStore) ClearDeadman(context.Context, uuid.UUID) error {
	return errors.New("induced: the deadman record could not be cleared")
}

// K1 as a property over every terminal path a first-step refusal can take:
// a result whose status is refused has HostUnchanged true, Error nil and a
// signed refused envelope, and every path that cannot keep that ends with
// the status it names and publishes no Refused event.
//
// @spec engine-transaction
// @ac AC-61
func TestRefused_K1HoldsOnEveryTerminalPath(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-61")
	type path struct {
		name      string
		txn       func() *api.Transaction
		handlers  func() []api.Handler
		store     func(*testing.T) engine.Store
		signer    func(*testing.T) engine.Signer
		transport func() api.Transport
		opts      []engine.Option
		want      api.TransactionStatus
	}
	one := func(capturable bool, mech string) func() *api.Transaction {
		return func() *api.Transaction { return applyFailTxn(capturable, mech) }
	}
	refuser := func(mech string, capturable bool) func() []api.Handler {
		return func() []api.Handler { return []api.Handler{refusingHandler(mech, capturable)} }
	}
	sqlite := func(t *testing.T) engine.Store { return openStore(t) }
	paths := []path{
		{name: "captured step, confirmed", txn: one(true, "fixture_set"), handlers: refuser("fixture_set", true), want: api.StatusRefused},
		{name: "step Kensa cannot capture", txn: one(false, "fixture_set"), handlers: refuser("fixture_set", false), want: api.StatusRefused},
		{name: "control-channel step, timer canceled", txn: one(true, "service_enabled"), handlers: refuser("service_enabled", true),
			opts: []engine.Option{engine.WithDeadman(k1Timer{})}, want: api.StatusRefused},
		{name: "after an earlier reversible step", txn: func() *api.Transaction { return applyFailTxn(true, "fixture_first", "fixture_set") },
			handlers: func() []api.Handler {
				return []api.Handler{capOK("fixture_first"), refusingHandler("fixture_set", true)}
			}, want: api.StatusRollbackFailed},
		{name: "after an earlier step that cannot be rolled back", txn: func() *api.Transaction { return applyFailTxn(false, "fixture_first", "fixture_set") },
			handlers: func() []api.Handler {
				return []api.Handler{&engine.FakeHandler{HandlerName: "fixture_first"}, refusingHandler("fixture_set", false)}
			}, want: api.StatusRollbackFailed},
		{name: "read-back differs", txn: one(true, "fixture_set"),
			handlers: func() []api.Handler {
				return []api.Handler{&driftingHandler{FakeHandler: refusingHandler("fixture_set", true)}}
			}, want: api.StatusRollbackFailed},
		{name: "read-back unreadable", txn: one(true, "fixture_set"),
			handlers: func() []api.Handler {
				return []api.Handler{&driftingHandler{FakeHandler: refusingHandler("fixture_set", true), unreadable: true}}
			}, want: api.StatusRollbackFailed},
		{name: "completion unknown", txn: one(true, "fixture_set"),
			handlers:  func() []api.Handler { return []api.Handler{unknownRefuser{refusingHandler("fixture_set", true)}} },
			transport: func() api.Transport { return classifiedTransport{engine.NewFakeTransport()} }, want: api.StatusRollbackFailed},
		{name: "timer cancel not confirmed", txn: one(true, "service_enabled"), handlers: refuser("service_enabled", true),
			opts: []engine.Option{engine.WithDeadman(k1Timer{failCancel: true})}, want: api.StatusRollbackFailed},
		{name: "deadman record not cleared", txn: one(true, "service_enabled"), handlers: refuser("service_enabled", true),
			store: func(t *testing.T) engine.Store { return deadmanClearFailStore{openStore(t)} },
			opts:  []engine.Option{engine.WithDeadman(k1Timer{})}, want: api.StatusRollbackFailed},
		{name: "evidence cannot be copied", txn: one(true, "fixture_set"),
			handlers: func() []api.Handler { return []api.Handler{uncopyableRefuser()} }, want: api.StatusErrored},
		{name: "signer fails", txn: one(true, "fixture_set"), handlers: refuser("fixture_set", true),
			signer: func(*testing.T) engine.Signer { return signFailSigner{} }, want: api.StatusErrored},
		{name: "result cannot be recorded", txn: one(true, "fixture_set"), handlers: refuser("fixture_set", true),
			store: func(*testing.T) engine.Store { return persistFailStore{} }, want: api.StatusErrored},
		{name: "journal entry cannot be cleared", txn: one(true, "fixture_set"), handlers: refuser("fixture_set", true),
			store: func(t *testing.T) engine.Store { return journalClearFailStore{openStore(t)} }, want: api.StatusErrored},
	}
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			st, sg, tr := sqlite, func(t *testing.T) engine.Signer { return realSigner(t) }, func() api.Transport { return engine.NewFakeTransport() }
			if p.store != nil {
				st = p.store
			}
			if p.signer != nil {
				sg = p.signer
			}
			if p.transport != nil {
				tr = p.transport
			}
			txn := p.txn()
			txn.HostID = "h"
			run := runRefusalWith(t, tr(), st(t), sg(t), txn, p.opts, p.handlers()...)
			res := run.res
			refusedEvents := kinds(run.events)[api.Refused]
			if res.Status != p.want {
				t.Fatalf("status %s (error %v), want %s", res.Status, res.Error, p.want)
			}
			if res.Status == api.StatusRefused {
				if !res.HostUnchanged || res.Error != nil || res.Envelope == nil || res.Envelope.Decision != api.StatusRefused || len(res.Envelope.Signature) == 0 || refusedEvents != 1 {
					t.Errorf("K1/K2: HostUnchanged=%v Error=%v envelope=%+v refused events=%d", res.HostUnchanged, res.Error, res.Envelope, refusedEvents)
				}
				return
			}
			// A later-step refusal reports rollback_failed as a failed step
			// did before refusals were reported, with no error of its own.
			if refusedEvents != 0 || (res.Status == api.StatusErrored && res.Error == nil) {
				t.Errorf("fallback %s published %d refused events, error %v", res.Status, refusedEvents, res.Error)
			}
			if res.Envelope != nil && res.Envelope.Decision != res.Status {
				t.Errorf("envelope decision %s on a %s result", res.Envelope.Decision, res.Status)
			}
			if res.Status == api.StatusErrored && !res.HostUnchanged {
				t.Errorf("an errored refusal lost HostUnchanged")
			}
		})
	}
}

// A plan's pre-states may go through JSON, which turns a list of strings
// into a list of interfaces. ExecutePlan's staleness check compares by JSON
// and accepts it; the refusal's confirming read-back compares the same way,
// so the refusal is confirmed and not reported as a read-back that differs.
//
// @spec engine-transaction
// @ac AC-60
func TestRefused_PlanThroughJSONIsConfirmed(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-60")
	h := refusingHandler("fixture_set", true)
	h.CapturePreState.Data["lines"] = []string{"a", "b"}
	r := handler.NewRegistry()
	r.Register(h)
	e := engine.New(engine.WithRegistry(r), engine.WithStore(openStore(t)), engine.WithSigner(realSigner(t)))
	rule := &api.Rule{ID: "plan-json-refusal", Title: "plan through JSON", Transactional: true,
		Implementations: []api.Implementation{{Default: true, Remediation: api.Remediation{Steps: []api.RemediationStep{{Mechanism: "fixture_set"}}}}}}
	plan, err := e.PlanTransaction(context.Background(), engine.NewFakeTransport(), rule)
	if err != nil {
		t.Fatalf("PlanTransaction: %v", err)
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	var decoded api.Plan
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, widened := decoded.PreStates[0].Data["lines"].([]interface{}); !widened {
		t.Fatalf("the plan did not go through JSON: %T", decoded.PreStates[0].Data["lines"])
	}
	res, err := e.ExecutePlan(context.Background(), engine.NewFakeTransport(), &decoded)
	if err != nil {
		t.Fatalf("ExecutePlan: %v", err)
	}
	if res.Status != api.StatusRefused || !res.HostUnchanged || res.Error != nil {
		t.Errorf("a plan through JSON: status %s, HostUnchanged %v, error %v; want refused", res.Status, res.HostUnchanged, res.Error)
	}
}

// The JSON comparison does not match a read-back holding an invalid UTF-8
// byte to a pre-state holding U+FFFD, which a JSON round trip would make
// equal: the comparison is of the encodings, not of decoded values.
//
// @spec engine-transaction
// @ac AC-61
func TestRefused_ReadBackWithInvalidUTF8IsNotMatchedThroughJSON(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-61")
	h := &driftingHandler{FakeHandler: refusingHandler("fixture_set", true), stable: 1}
	h.CapturePreState.Data["prior"] = "�"
	h.drifted = map[string]any{"prior": "\xff"}
	txn := applyFailTxn(true, "fixture_set")
	txn.HostID = "h"
	res := runRefusalWith(t, engine.NewFakeTransport(), openStore(t), realSigner(t), txn, nil, h).res
	if res.Status == api.StatusRefused {
		t.Errorf("a read-back holding invalid UTF-8 confirmed a refusal over a pre-state holding U+FFFD")
	}
}
