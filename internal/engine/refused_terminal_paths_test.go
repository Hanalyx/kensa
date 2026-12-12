package engine_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// refusalTimer arms with no durable legs; its cancel is confirmed unless
// failCancel.
type refusalTimer struct{ failCancel bool }

func (refusalTimer) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	return "", 0, nil
}

func (t refusalTimer) Cancel(context.Context, api.Transport, uuid.UUID) error {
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

// plainStore offers the engine only the engine.Store methods: no
// resolution record, no journal. db is the store underneath, which the test
// reads the stored record back through.
type plainStore struct {
	engine.Store
	db *store.SQLite
}

func newPlainStore(t *testing.T) engine.Store {
	db := openStore(t)
	return plainStore{Store: db, db: db}
}

// failSecondSigner signs once, then fails: the result cannot be recorded,
// and its errored evidence cannot be re-signed either.
type failSecondSigner struct {
	engine.Signer
	calls int
}

func (s *failSecondSigner) Sign(env *api.EvidenceEnvelope) ([]byte, string, error) {
	s.calls++
	if s.calls > 1 {
		return nil, "", errors.New("induced: the re-sign failed")
	}
	return s.Signer.Sign(env)
}

// recordReader reads a stored record back.
type recordReader interface {
	Get(context.Context, uuid.UUID, ...api.GetOption) (*api.TransactionRecord, error)
}

// deadmanClearFailStore cannot clear a deadman record after its cancel.
type deadmanClearFailStore struct{ *store.SQLite }

func (deadmanClearFailStore) ClearDeadman(context.Context, uuid.UUID) error {
	return errors.New("induced: the deadman record could not be cleared")
}

// Over every terminal path a first-step refusal can take, a result whose
// status is refused has HostUnchanged true, Error nil and a
// signed refused envelope, and every path that cannot keep that ends with
// the status it names and publishes no Refused event.
//
// @spec engine-transaction
// @ac AC-63
func TestRefused_HoldsItsPromisesOnEveryTerminalPath(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-63")
	type path struct {
		name      string
		txn       func() *api.Transaction
		handlers  func() []api.Handler
		store     func(*testing.T) engine.Store
		signer    func(*testing.T) engine.Signer
		transport func() api.Transport
		opts      []engine.Option
		want      api.TransactionStatus
		// after checks what a path leaves recorded beyond its status.
		after func(t *testing.T, st engine.Store, res *api.TransactionResult)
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
			opts: []engine.Option{engine.WithDeadman(refusalTimer{})}, want: api.StatusRefused},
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
			transport: func() api.Transport { return classifiedTransport{engine.NewFakeTransport()} }, want: api.StatusRollbackFailed,
			// An Apply whose completion is unknown may still be running: its
			// step stays pending, with the quiescence unknown, so recovery
			// or an acknowledgment restores it. A refusal does not excuse it.
			after: func(t *testing.T, st engine.Store, res *api.TransactionResult) {
				r, err := st.(*store.SQLite).LoadResolution(context.Background(), res.TransactionID)
				if err != nil {
					t.Fatal(err)
				}
				if len(r.Pending) != 1 || r.Pending[0] != 0 || !r.QuiescenceUnknown || !r.WorkQuiescenceUnknown {
					t.Errorf("resolution Pending=%v QuiescenceUnknown=%v WorkQuiescenceUnknown=%v; want step 0 pending, quiescence unknown", r.Pending, r.QuiescenceUnknown, r.WorkQuiescenceUnknown)
				}
				if len(res.Steps) != 1 || !strings.Contains(res.Steps[0].Detail, "[completion unknown]") || !strings.Contains(res.Steps[0].Detail, fixtureReason) {
					t.Errorf("steps %+v; want one step whose detail gives the reason and says its completion is unknown", res.Steps)
				}
			}},
		{name: "timer cancel not confirmed", txn: one(true, "service_enabled"), handlers: refuser("service_enabled", true),
			opts: []engine.Option{engine.WithDeadman(refusalTimer{failCancel: true})}, want: api.StatusRollbackFailed},
		{name: "deadman record not cleared", txn: one(true, "service_enabled"), handlers: refuser("service_enabled", true),
			store: func(t *testing.T) engine.Store { return deadmanClearFailStore{openStore(t)} },
			opts:  []engine.Option{engine.WithDeadman(refusalTimer{})}, want: api.StatusRollbackFailed},
		{name: "evidence cannot be copied", txn: one(true, "fixture_set"),
			handlers: func() []api.Handler { return []api.Handler{uncopyableRefuser()} }, want: api.StatusErrored},
		{name: "signer fails", txn: one(true, "fixture_set"), handlers: refuser("fixture_set", true),
			signer: func(*testing.T) engine.Signer { return signFailSigner{} }, want: api.StatusErrored},
		{name: "result cannot be recorded", txn: one(true, "fixture_set"), handlers: refuser("fixture_set", true),
			store: func(*testing.T) engine.Store { return persistFailStore{} }, want: api.StatusErrored},
		{name: "result cannot be recorded, nor its errored evidence re-signed", txn: one(true, "fixture_set"), handlers: refuser("fixture_set", true),
			store:  func(*testing.T) engine.Store { return persistFailStore{} },
			signer: func(t *testing.T) engine.Signer { return &failSecondSigner{Signer: realSigner(t)} }, want: api.StatusErrored},
		{name: "journal entry cannot be cleared", txn: one(true, "fixture_set"), handlers: refuser("fixture_set", true),
			store: func(t *testing.T) engine.Store { return journalClearFailStore{openStore(t)} }, want: api.StatusRefused},
		{name: "store with no resolution record or journal", txn: one(true, "fixture_set"), handlers: refuser("fixture_set", true),
			store: newPlainStore, want: api.StatusRefused},
		{name: "refusal over the agent wire", txn: one(true, "fixture_set"),
			handlers: func() []api.Handler {
				return []api.Handler{&engine.FakeHandler{HandlerName: "fixture_set", IsCapturable: true}}
			},
			opts: []engine.Option{engine.WithAgentClient(&refusingAgent{})}, want: api.StatusRefused},
		{name: "refusal over the agent wire, journal entry cannot be cleared", txn: one(true, "fixture_set"),
			handlers: func() []api.Handler {
				return []api.Handler{&engine.FakeHandler{HandlerName: "fixture_set", IsCapturable: true}}
			},
			store: func(t *testing.T) engine.Store { return journalClearFailStore{openStore(t)} },
			opts:  []engine.Option{engine.WithAgentClient(&refusingAgent{})}, want: api.StatusRefused},
		{name: "refusal over the agent wire, signer fails", txn: one(true, "fixture_set"),
			handlers: func() []api.Handler {
				return []api.Handler{&engine.FakeHandler{HandlerName: "fixture_set", IsCapturable: true}}
			},
			signer: func(*testing.T) engine.Signer { return signFailSigner{} },
			opts:   []engine.Option{engine.WithAgentClient(&refusingAgent{})}, want: api.StatusErrored},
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
			store, signer := st(t), sg(t)
			run := runRefusalWith(t, tr(), store, signer, txn, p.opts, p.handlers()...)
			res := run.res
			refusedEvents := kinds(run.events)[api.Refused]
			if res.Status != p.want {
				t.Fatalf("status %s (error %v), want %s", res.Status, res.Error, p.want)
			}
			if p.after != nil {
				p.after(t, store, res)
			}
			// The stored record says what the call returned. Only a store
			// that cannot record the result has none to read back.
			var r recordReader
			switch s := store.(type) {
			case plainStore:
				r = s.db
			case recordReader:
				r = s
			case persistFailStore:
			default:
				t.Fatalf("no way to read back the record stored in %T", store)
			}
			if r != nil {
				rec, err := r.Get(context.Background(), txn.ID)
				if err != nil {
					t.Fatalf("read the stored record: %v", err)
				}
				if rec.Status != res.Status {
					t.Errorf("stored status %s, returned %s", rec.Status, res.Status)
				}
				switch {
				case rec.Envelope == nil || res.Envelope == nil:
					t.Errorf("stored envelope %+v, returned %+v; want both", rec.Envelope, res.Envelope)
				case rec.Envelope.Decision != res.Envelope.Decision || string(rec.Envelope.Signature) != string(res.Envelope.Signature):
					t.Errorf("stored envelope (%s) is not the returned one (%s)", rec.Envelope.Decision, res.Envelope.Decision)
				}
			}
			if res.Status == api.StatusRefused {
				if v, err := signer.Verify(res.Envelope); err != nil || !v.Valid {
					t.Errorf("the refused envelope does not verify: %+v, %v", v, err)
				}
				if !res.HostUnchanged || res.Error != nil || res.Envelope == nil || res.Envelope.Decision != api.StatusRefused || len(res.Envelope.Signature) == 0 || refusedEvents != 1 {
					t.Errorf("refused result: HostUnchanged=%v Error=%v envelope=%+v refused events=%d", res.HostUnchanged, res.Error, res.Envelope, refusedEvents)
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
			if res.Status == api.StatusErrored && res.Envelope != nil && len(res.Envelope.Signature) != 0 {
				if v, err := signer.Verify(res.Envelope); err != nil || !v.Valid {
					t.Errorf("an errored refusal's envelope does not verify: %+v, %v", v, err)
				}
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
// @ac AC-62
func TestRefused_PlanThroughJSONIsConfirmed(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-62")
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
// @ac AC-63
func TestRefused_ReadBackWithInvalidUTF8IsNotMatchedThroughJSON(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-63")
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

// A refused transaction whose journal entry cannot be cleared after its
// record is stored stays refused: the call returns the stored record, the
// same status and the same signed envelope, with no error, and the failure
// is reported as a warning. The entry left behind holds nothing: no
// unfinished work on the host, nothing to recover, no newer transaction to
// restore, and nothing prune keeps.
//
// @spec engine-transaction
// @ac AC-63
func TestRefused_JournalClearFailureIsAWarning(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-63")
	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	st := journalClearFailStore{openStore(t)}
	txn := applyFailTxn(true, "fixture_set")
	txn.HostID = "h"
	res := runRefusalWith(t, engine.NewFakeTransport(), st, realSigner(t), txn, nil, refusingHandler("fixture_set", true)).res
	if res.Status != api.StatusRefused || res.Error != nil || !res.HostUnchanged {
		t.Fatalf("status %s, error %v, HostUnchanged %v; want refused, no error, unchanged", res.Status, res.Error, res.HostUnchanged)
	}
	rec, err := st.Get(context.Background(), txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != api.StatusRefused || rec.Envelope == nil || rec.Envelope.Decision != api.StatusRefused ||
		string(rec.Envelope.Signature) != string(res.Envelope.Signature) {
		t.Errorf("stored %s with envelope %+v; want the returned refused record", rec.Status, rec.Envelope)
	}
	out := logged.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, txn.ID.String()) || !strings.Contains(out, "induced: the journal entry could not be cleared") {
		t.Errorf("no warning naming the transaction and the failure: %q", out)
	}
	if _, err := st.LoadJournalEntry(context.Background(), txn.ID); err != nil {
		t.Fatalf("fixture: no journal entry was left behind: %v", err)
	}
	open, err := st.LoadOpenJournalEntries(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	recoverable, err := st.LoadRecoverableJournalEntries(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	unfinished, err := st.UnfinishedOn(context.Background(), store.HostNames("h"), uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 0 || len(recoverable) != 0 || len(unfinished) != 0 {
		t.Errorf("the entry left behind holds the host: %d open, %d recoverable, %d unfinished", len(open), len(recoverable), len(unfinished))
	}

	// A later refusal on the same host leaves an entry too. Neither is a
	// newer transaction with steps to restore for the other, and prune
	// deletes both with their records instead of keeping them as held.
	later := applyFailTxn(true, "fixture_set")
	later.HostID = "h"
	if r := runRefusalWith(t, engine.NewFakeTransport(), st, realSigner(t), later, nil, refusingHandler("fixture_set", true)).res; r.Status != api.StatusRefused {
		t.Fatalf("later refusal: status %s, error %v", r.Status, r.Error)
	}
	if _, err := st.LoadJournalEntry(context.Background(), later.ID); err != nil {
		t.Fatalf("fixture: the later refusal left no journal entry: %v", err)
	}
	newer, err := st.NewerJournalEntries(context.Background(), txn.ID, store.HostNames("h"))
	if err != nil {
		t.Fatal(err)
	}
	if len(newer) != 0 {
		t.Errorf("the later refusal's entry counts as a newer transaction to restore: %v", newer)
	}
	report, err := st.PruneSessions(context.Background(), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if report.TransactionsDeleted != 2 || report.UnresolvedTransactionsRetained != 0 || report.DeadmanTransactionsRetained != 0 || report.UnfinishedRestorationsRetained != 0 {
		t.Errorf("prune: %+v; want both refusals deleted and none retained", report)
	}
	for _, id := range []uuid.UUID{txn.ID, later.ID} {
		if _, err := st.LoadJournalEntry(context.Background(), id); err == nil {
			t.Errorf("prune left the journal entry of %s", id)
		}
	}
}
