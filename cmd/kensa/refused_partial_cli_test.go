package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/restoration"
	"github.com/Hanalyx/kensa/internal/store"
)

// cliRefusedPartial is a sysctl_set stand-in whose rollback calls are
// marked as listed (ack or refused) on the connection's observation; it
// then says only running state is left and returns a partial. Once healed,
// it acknowledges one call and restores.
type cliRefusedPartial struct {
	*engine.FakeHandler
	calls  []string
	healed bool
	runs   int
}

func (h *cliRefusedPartial) Rollback(ctx context.Context, _ api.Transport, _ *api.PreState) (*api.RollbackResult, error) {
	h.runs++
	if h.healed {
		completion.Acknowledge(ctx)
		return &api.RollbackResult{Success: true}, nil
	}
	for _, c := range h.calls {
		switch c {
		case "ack":
			completion.Acknowledge(ctx)
		case "refused":
			completion.NotSent(ctx, errors.New("ssh: transport is closed"))
		}
	}
	restoration.RunningStateOnly(ctx)
	return &api.RollbackResult{Success: false, PartialRestore: true, Detail: "persist file restored; running value not set"}, nil
}

// sessionOf records a remediate session on fixture.invalid with one
// committed transaction per mechanism, oldest first, each with the fixture
// identity and a pre-state, and returns the store path, the session and
// the transaction ids.
func sessionOf(t *testing.T, dir string, mechanisms ...string) (string, uuid.UUID, []uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(dir, "store.db")
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sessID := uuid.New()
	if err := s.CreateSession(ctx, &store.Session{ID: sessID, StartedAt: now, Hostname: "fixture.invalid", Subcommand: "remediate", TxnTotal: len(mechanisms), TxnCommitted: len(mechanisms)}); err != nil {
		t.Fatal(err)
	}
	var ids []uuid.UUID
	for i, m := range mechanisms {
		id := uuid.New()
		at := now.Add(time.Duration(i) * time.Second)
		rule := fmt.Sprintf("rule-%d", i)
		step := api.Step{Index: 0, Mechanism: m}
		pre := api.PreState{StepIndex: 0, Mechanism: m, Capturable: true, Data: map[string]interface{}{"value": "before"}}
		if err := s.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: cliFixtureIdentity(), TxnID: id, HostID: "fixture.invalid", RuleID: rule, Transactional: true, Phase: "applying", Cursor: 0, Intent: []api.Step{step}, CreatedAt: at}, []api.PreState{pre}); err != nil {
			t.Fatal(err)
		}
		results := []api.StepResult{{StepIndex: 0, Mechanism: m, Capturable: true, Success: true}}
		result := &api.TransactionResult{TransactionID: id, Status: api.StatusCommitted, Steps: results, StartedAt: at, FinishedAt: at, CommittedAt: &at,
			Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: id, HostID: "fixture.invalid", RuleID: rule, Decision: api.StatusCommitted, StartedAt: at, FinishedAt: at, ApplySteps: results, Signature: []byte{}}}
		if err := s.PersistOutcome(ctx, result, store.Resolution{Resolved: true, Pending: []int{}}); err != nil {
			t.Fatal(err)
		}
		if err := s.AttachTransaction(ctx, id, sessID); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return dbPath, sessID, ids
}

// kensa rollback --start, through the rollbacker it opens on the host,
// stops at a sysctl_set step whose handler returned a running-state-only
// partial after a rollback command was refused before it was sent: the
// step reads not sent when every command was refused, and ran and did not
// restore when one ran first, and names what the handler reported as not
// confirmed. The older transaction is not attempted, no
// runtime-residue outcome is recorded, and a retry of the newer one with
// --txn is not refused and restores it.
//
// @spec cli-rollback-session-aware
// @ac AC-26
func TestRollbackStart_APartialAfterARefusedCallStops(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-26", func(t *testing.T) {})
	for _, tc := range []struct {
		name  string
		calls []string
		words string
	}{
		{"every call refused", []string{"refused"}, "rule-1: step 0 sysctl_set: not sent; nothing of its rollback reached the host"},
		{"a call ran, a later one refused", []string{"ack", "refused"}, "rule-1: step 0 sysctl_set: ran and did not restore"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dbPath, sessID, ids := sessionOf(t, dir, "fake_old", "sysctl_set")
			installShim(t, dir, execShim(cliProbeCase()))
			old := &engine.FakeHandler{HandlerName: "fake_old", IsCapturable: true}
			h := &cliRefusedPartial{FakeHandler: &engine.FakeHandler{HandlerName: "sysctl_set", IsCapturable: true}, calls: tc.calls}
			reg := handler.NewRegistry()
			reg.Register(old)
			reg.Register(h)
			prev := rollbackTxnEngineOptions
			t.Cleanup(func() { rollbackTxnEngineOptions = prev })
			rollbackTxnEngineOptions = func() []engine.Option { return []engine.Option{engine.WithRegistry(reg)} }

			code, out, errOut := runCLICapture(t, "--db", dbPath, "rollback", "--start", sessID.String(), "--host=fixture.invalid")
			if h.runs != 1 {
				t.Fatalf("fixture: the newer rollback ran %d time(s):\n%s\n%s", h.runs, out, errOut)
			}
			if code == 0 {
				t.Errorf("--start exited 0:\n%s\n%s", out, errOut)
			}
			line := tc.words + ": the handler reported: persist file restored; running value not set; a command of this rollback was refused before it was sent, so that report is not confirmed"
			if !strings.Contains(out, line) {
				t.Errorf("the text does not say %q:\n%s", line, out)
			}
			if old.RollbackCalls != 0 {
				t.Errorf("--start went on to the older transaction:\n%s", out)
			}
			s, err := store.OpenSQLite(context.Background(), dbPath)
			if err != nil {
				t.Fatal(err)
			}
			standing, err := s.RuntimeResidueStanding(context.Background(), ids[1])
			_ = s.Close()
			if err != nil || standing {
				t.Errorf("runtime residue recorded = %v (%v), want none", standing, err)
			}

			h.healed = true
			code, out, errOut = runCLICapture(t, "--db", dbPath, "rollback", "--txn", ids[1].String(), "--host=fixture.invalid")
			if code != 0 || h.runs != 2 {
				t.Errorf("a retry of the newer transaction was refused or did not run (exit %d, runs %d):\n%s\n%s", code, h.runs, out, errOut)
			}
		})
	}
}
