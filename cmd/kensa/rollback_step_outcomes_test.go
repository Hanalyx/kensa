package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
	"github.com/Hanalyx/kensa/internal/store"
)

// A --start rollback that stops at a transaction names every step of it
// and what became of each, not only the first failure: a three-step
// transaction whose middle inverse fails lists the two restored steps and
// the failed one.
//
// @spec cli-rollback-session-aware
// @ac AC-26
func TestARollbackNamesWhatBecameOfEachStep(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-26", func(t *testing.T) {})
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	reg := handler.NewRegistry()
	fakes := map[string]*engine.FakeHandler{}
	for _, m := range []string{"fake_a", "fake_b", "fake_c"} {
		fakes[m] = &engine.FakeHandler{HandlerName: m, IsCapturable: true}
		reg.Register(fakes[m])
	}
	e := engine.New(engine.WithStore(s), engine.WithRegistry(reg))
	txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: "rule-three", Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: "fake_a"}, {Index: 1, Mechanism: "fake_b"}, {Index: 2, Mechanism: "fake_c"}}}
	if res, err := e.Run(ctx, engine.NewFakeTransport(), txn, false); err != nil || res.Status != api.StatusCommitted {
		t.Fatalf("fixture: %+v, %v", res, err)
	}
	fakes["fake_b"].RollbackResult = &api.RollbackResult{Success: false, Detail: "fake_b: restore exited 1"}

	h := hostRollback{rollback: func(ctx context.Context, id uuid.UUID) (*api.RollbackResult, error) {
		rec, err := s.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		return e.RollbackTransaction(ctx, engine.NewFakeTransport(), rec)
	}}
	result := &rollbackStartResult{SessionID: "s1"}
	rollbackNewestFirst(ctx, []store.TxnRef{{TxnID: txn.ID, RuleID: "rule-three"}}, h, result)
	var text bytes.Buffer
	writeRollbackStartText(&text, result)
	for _, want := range []string{
		"rule-three: step 2 fake_c: restored",
		"rule-three: step 1 fake_b: ran and did not restore: fake_b: restore exited 1",
		"rule-three: step 0 fake_a: restored",
	} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("the text does not say %q:\n%s", want, text.String())
		}
	}
	for _, m := range []string{"fake_a", "fake_b", "fake_c"} {
		if fakes[m].RollbackCalls != 1 {
			t.Fatalf("fixture: %s inverse ran %d times", m, fakes[m].RollbackCalls)
		}
	}
}

// kensa recover names what became of each step not restored: one not sent
// still holds its change, one that ran did not restore.
//
// @spec cli-rollback-session-aware
// @ac AC-26
func TestRecoverNamesWhatBecameOfEachStep(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-26", func(t *testing.T) {})
	var out, errOut bytes.Buffer
	id := uuid.New()
	r := &api.TransactionResult{TransactionID: id, Status: api.StatusRollbackFailed,
		Envelope: &api.EvidenceEnvelope{RuleID: "rule-two"},
		RollbackResults: []api.RollbackResult{
			{StepIndex: 1, Mechanism: "sysctl_set", Success: false, Detail: "ssh: transport is closed"},
			{StepIndex: 0, Mechanism: "file_content", Success: false, Detail: "write /etc/proof: is a directory"},
		}}
	report := &engine.RecoveryReport{Results: []*api.TransactionResult{r}, StepOutcomes: map[uuid.UUID][]rollbackoutcome.Step{id: {
		{Index: 1, Mechanism: "sysctl_set", Class: rollbackoutcome.NotSent},
		{Index: 0, Mechanism: "file_content", Class: rollbackoutcome.Failed},
	}}}
	if err := renderRecoverReport(&out, &errOut, report, "h"); err == nil {
		t.Fatal("an unrestored step must make the command fail")
	}
	for _, want := range []string{
		"step 1 (sysctl_set) not sent; nothing of its rollback reached the host: ssh: transport is closed",
		"step 0 (file_content) ran and did not restore: write /etc/proof: is a directory",
	} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("stderr does not say %q: %q", want, errOut.String())
		}
	}
}

// A step whose handler said only running state is left reads "files
// restored, running state pending" even when another step of the same
// transaction fails; the transaction is failed, not runtime residue: it is
// not recorded as residue and keeps its status, --start does not go on to
// the older transaction, and the JSON names the failure with no partial or
// runtime_pending mark.
//
// @spec cli-rollback-session-aware
// @ac AC-26
func TestAStepWithOnlyRunningStateLeftBesideAFailedStepStopsStart(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-26", func(t *testing.T) {})
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	reg := handler.NewRegistry()
	fakes := map[string]*engine.FakeHandler{}
	for _, m := range []string{"fake_old", "sysctl_set", "fake_b"} {
		fakes[m] = &engine.FakeHandler{HandlerName: m, IsCapturable: true}
		reg.Register(fakes[m])
	}
	e := engine.New(engine.WithStore(s), engine.WithRegistry(reg))
	commit := func(rule string, mechanisms ...string) uuid.UUID {
		txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: rule, Transactional: true, StartedAt: time.Now().UTC()}
		for i, m := range mechanisms {
			txn.Steps = append(txn.Steps, api.Step{Index: i, Mechanism: m})
		}
		if res, err := e.Run(ctx, engine.NewFakeTransport(), txn, false); err != nil || res.Status != api.StatusCommitted {
			t.Fatalf("fixture: %+v, %v", res, err)
		}
		return txn.ID
	}
	fakes["sysctl_set"].CapturePreState = &api.PreState{
		Mechanism: "sysctl_set", Capturable: true,
		Data: map[string]any{
			"key":                  "vm.swappiness",
			"persist_file":         "/etc/sysctl.d/test.conf",
			"persist_file_existed": true,
			"persist_file_content": "vm.swappiness = 10\n",
		}}
	older := commit("rule-old", "fake_old")
	mixed := commit("rule-mixed", "sysctl_set", "fake_b")
	fakes["sysctl_set"].RollbackResult = &api.RollbackResult{Success: false, PartialRestore: true, Detail: "persist file restored; running value not set"}
	fakes["sysctl_set"].RollbackRunningStateOnly = true
	fakes["fake_b"].RollbackResult = &api.RollbackResult{Success: false, Detail: "fake_b: restore exited 1"}

	h := hostRollback{rollback: func(ctx context.Context, id uuid.UUID) (*api.RollbackResult, error) {
		rec, err := s.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		return e.RollbackTransaction(ctx, engine.NewFakeTransport(), rec)
	}}
	result := &rollbackStartResult{SessionID: "s1"}
	rollbackNewestFirst(ctx, []store.TxnRef{{TxnID: mixed, RuleID: "rule-mixed"}, {TxnID: older, RuleID: "rule-old"}}, h, result)
	var text bytes.Buffer
	writeRollbackStartText(&text, result)
	for _, want := range []string{
		"rule-mixed: step 1 fake_b: ran and did not restore: fake_b: restore exited 1",
		"rule-mixed: step 0 sysctl_set: files restored, running state pending: persist file restored; running value not set",
	} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("the text does not say %q:\n%s", want, text.String())
		}
	}
	if fakes["fake_old"].RollbackCalls != 0 || len(result.NotAttempted) != 1 || result.NotAttempted[0].TransactionID != older.String() {
		t.Errorf("--start went on past the failed transaction: older inverse ran %d time(s), not attempted %+v", fakes["fake_old"].RollbackCalls, result.NotAttempted)
	}
	if result.Failed != 1 || result.Partial != 0 || len(result.PerTxn) != 1 {
		t.Fatalf("counters: failed %d partial %d, entries %d", result.Failed, result.Partial, len(result.PerTxn))
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		PerTxn []map[string]interface{} `json:"per_txn"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	entry := doc.PerTxn[0]
	if entry["success"] != false || entry["error"] != "fake_b: restore exited 1" || entry["partial"] != nil || entry["runtime_pending"] != nil {
		t.Errorf("the JSON does not name the failed transaction as failed: %s", raw)
	}
	for key := range entry {
		if key != "rule_id" && key != "success" && key != "error" {
			t.Errorf("the JSON entry gained the key %q: %s", key, raw)
		}
	}
	if standing, err := s.RuntimeResidueStanding(ctx, mixed); err != nil || standing {
		t.Errorf("the failed transaction was recorded as runtime residue: %v, %v", standing, err)
	}
	if rec, err := s.Get(ctx, mixed); err != nil || rec.Status != api.StatusCommitted {
		t.Errorf("the failed transaction's status changed: %+v, %v", rec, err)
	}
}

// kensa recover names a step whose handler said only running state is
// left as such, and says nothing that suggests going on: the command still
// fails and names no session rollback or older transaction.
//
// @spec cli-rollback-session-aware
// @ac AC-26
func TestRecoverDoesNotSuggestGoingOnAfterARuntimePendingStep(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-26", func(t *testing.T) {})
	var out, errOut bytes.Buffer
	id := uuid.New()
	r := &api.TransactionResult{TransactionID: id, Status: api.StatusRollbackFailed,
		Envelope: &api.EvidenceEnvelope{RuleID: "rule-sysctl"},
		RollbackResults: []api.RollbackResult{
			{StepIndex: 0, Mechanism: "sysctl_set", Success: false, PartialRestore: true, Detail: "persist file restored; running value not set"},
		}}
	report := &engine.RecoveryReport{Results: []*api.TransactionResult{r}, StepOutcomes: map[uuid.UUID][]rollbackoutcome.Step{id: {
		{Index: 0, Mechanism: "sysctl_set", Class: rollbackoutcome.RuntimePending},
	}}}
	if err := renderRecoverReport(&out, &errOut, report, "h"); err == nil {
		t.Fatal("a step not restored must make the command fail")
	}
	all := out.String() + errOut.String()
	if !strings.Contains(errOut.String(), "step 0 (sysctl_set) files restored, running state pending: persist file restored; running value not set") {
		t.Errorf("stderr does not name the step: %q", errOut.String())
	}
	for _, never := range []string{"--start", "older transaction", "go on", "continue"} {
		if strings.Contains(all, never) {
			t.Errorf("the recover text says %q:\n%s", never, all)
		}
	}
}

// kensa rollback --txn of a two-step transaction whose newer step's inverse
// fails names, on stderr before its error, both steps and what became of
// each, not only the failed one, and exits non-zero. The stand-in handler
// fails without running a command over the connection, which observes its
// calls, so its step is not sent: no byte of it left the controller.
//
// @spec cli-rollback-session-aware
// @ac AC-26
func TestRollbackTxnNamesWhatBecameOfEachStep(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-26", func(t *testing.T) {})
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "store.db")
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	reg := handler.NewRegistry()
	fakes := map[string]*engine.FakeHandler{}
	for _, m := range []string{"fake_a", "fake_b"} {
		fakes[m] = &engine.FakeHandler{HandlerName: m, IsCapturable: true}
		reg.Register(fakes[m])
	}
	e := engine.New(engine.WithStore(s), engine.WithRegistry(reg))
	txn := &api.Transaction{ID: uuid.New(), HostID: "fixture.invalid", RuleID: "rule-two", Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: "fake_a"}, {Index: 1, Mechanism: "fake_b"}}}
	if res, err := e.Run(ctx, engine.NewFakeTransport(), txn, false); err != nil || res.Status != api.StatusCommitted {
		t.Fatalf("fixture: %+v, %v", res, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	fakes["fake_b"].RollbackResult = &api.RollbackResult{Success: false, Detail: "fake_b: restore exited 1"}
	installShim(t, dir, execShim(cliProbeCase()))
	prev := rollbackTxnEngineOptions
	t.Cleanup(func() { rollbackTxnEngineOptions = prev })
	rollbackTxnEngineOptions = func() []engine.Option { return []engine.Option{engine.WithRegistry(reg)} }

	id := txn.ID.String()
	code, _, errOut := runCLICapture(t, "--db", dbPath, "rollback", "--txn", id, "--host=fixture.invalid")
	if code == 0 || !strings.Contains(errOut, "rollback incomplete:") || strings.Contains(errOut, "rollback outcome unconfirmed:") {
		t.Fatalf("an incomplete rollback was misreported:\n%s", errOut)
	}
	for _, want := range []string{
		"kensa rollback --txn " + id + ": step 1 fake_b: not sent; nothing of its rollback reached the host: fake_b: restore exited 1",
		"kensa rollback --txn " + id + ": step 0 fake_a: restored",
	} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr does not say %q:\n%s", want, errOut)
		}
	}
}
