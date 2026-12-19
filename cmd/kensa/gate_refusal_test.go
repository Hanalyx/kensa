package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/output"
	"github.com/Hanalyx/kensa/internal/store"
)

// A rule the retained-deadman gate refuses makes remediate exit 1, and the
// refusal, with each retained leg it names, reaches stderr whatever the
// output format; JSON on stdout stays valid. A rule that errors for any
// other reason with the host unchanged keeps exit 0.
//
// @spec engine-transaction
// @ac AC-52
func TestRemediateReportsAGateRefusalAndCannotProceed(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-52")
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := &engine.FakeHandler{HandlerName: "owned", IsCapturable: true}
	reg := handler.NewRegistry()
	reg.Register(h)
	retained := uuid.New()
	pre := []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}}}
	if err := s.PrepareTransaction(ctx, api.JournalEntry{TxnID: retained, HostID: "h", RuleID: "earlier", Transactional: true, Phase: "prepared", Cursor: -1,
		Intent: []api.Step{{Index: 0, Mechanism: h.Name()}}, CreatedAt: time.Now().UTC()}, pre); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordDeadman(ctx, retained, []store.DeadmanLeg{{Scheduler: "at", JobID: "42", Marker: "/m.fired"}}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	e := engine.New(engine.WithStore(s), engine.WithRegistry(reg))
	refused, err := e.Run(ctx, engine.NewFakeTransport(), &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "later", Transactional: true,
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}, false)
	if err != nil || refused == nil || refused.Status != api.StatusErrored {
		t.Fatalf("fixture: the gate did not refuse: %+v, %v", refused, err)
	}
	result := &api.RemediationResult{HostID: "h", Transactions: []api.TransactionResult{*refused}}

	var stdout, stderr bytes.Buffer
	w, ok := output.RemediationWriterFor("json")
	if !ok {
		t.Fatal("json writer missing")
	}
	if err := w.WriteRemediationResult(&stdout, "h", nil, result); err != nil || !json.Valid(stdout.Bytes()) {
		t.Fatalf("json output: %v\n%s", err, stdout.String())
	}
	exit := reportGateRefusals(&stderr, result)
	if exit == nil || IsUsageError(exit) {
		t.Fatalf("a gate refusal does not make remediate exit 1: %v", exit)
	}
	for _, want := range []string{retained.String(), "at job 42", "/m.fired", "kensa recover --host h --txn " + retained.String() + " --acknowledge-quiescence"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr.String())
		}
	}

	other := &api.RemediationResult{HostID: "h", Transactions: []api.TransactionResult{{TransactionID: uuid.New(), Status: api.StatusErrored, HostUnchanged: true, Error: errors.New("capture failed")}}}
	stderr.Reset()
	if err := remediateOutcome(&stderr, other, nil, nil); err != nil || stderr.Len() != 0 {
		t.Fatalf("an ordinary errored rule changed remediate's exit status or output: %v %q", err, stderr.String())
	}
}
