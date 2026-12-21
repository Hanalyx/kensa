package engine_test

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent"
	"github.com/Hanalyx/kensa/internal/agent/client"
	"github.com/Hanalyx/kensa/internal/agent/wirev1"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/sysctlset"
	"github.com/Hanalyx/kensa/internal/store"
)

// partialAgent answers Capture and Apply for any mechanism, and every
// Rollback with the given result.
func partialAgent(t *testing.T, rollback *wirev1.WireRollbackResult) agent.Handler {
	t.Helper()
	return func(req *wirev1.Request) *wirev1.Response {
		resp := &wirev1.Response{SchemaVersion: req.GetSchemaVersion(), CorrelationId: req.GetCorrelationId()}
		switch p := req.GetPayload().(type) {
		case *wirev1.Request_Capture:
			pre, err := wirev1.APIPreStateToWire(api.PreState{Mechanism: p.Capture.GetMechanism(), Capturable: true, Data: map[string]any{
				"key": "kernel.fixture", "persist_file": "/etc/sysctl.d/test.conf",
				"persist_file_existed": true, "persist_file_content": "original",
			}, CapturedAt: time.Now().UTC()})
			if err != nil {
				t.Errorf("capture: %v", err)
			}
			resp.Payload = &wirev1.Response_CaptureResp{CaptureResp: &wirev1.CaptureResponse{PreState: pre}}
		case *wirev1.Request_Apply:
			resp.Payload = &wirev1.Response_ApplyResp{ApplyResp: &wirev1.ApplyResponse{
				StepResult: wirev1.APIStepResultToWire(api.StepResult{Mechanism: p.Apply.GetMechanism(), Success: true, Capturable: true})}}
		case *wirev1.Request_Rollback:
			resp.Payload = &wirev1.Response_RollbackResp{RollbackResp: &wirev1.RollbackResponse{RollbackResult: rollback}}
		default:
			return agent.HandleEcho(req)
		}
		return resp
	}
}

// agentOver starts serve on a pipe pair and returns a client of it.
func agentOver(t *testing.T, serve agent.Handler) *client.Client {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = agent.RunWithValidator(context.Background(), c2sR, s2cW, io.Discard, serve, wirev1.ValidateRequest)
		_ = s2cW.Close()
	}()
	c, err := client.Open(c2sW, s2cR)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(); _ = c2sW.Close(); wg.Wait() })
	return c
}

// An agent's partial sysctl_set rollback is runtime residue only when the
// agent says the step's state on disk is restored. One that does not say
// it (an agent older than that flag, or one whose handler did not set it)
// gets no runtime-residue record, and a rollback of an older transaction
// on the host is refused before any change; one that says it is recorded
// as runtime residue, and the older rollback goes ahead.
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestAnAgentPartialThatDoesNotSayTheDiskIsRestoredIsNotRuntimeResidue(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	for _, says := range []bool{false, true} {
		t.Run(map[bool]string{false: "the agent does not say it", true: "the agent says it"}[says], func(t *testing.T) {
			agentPartialResidue(t, says)
		})
	}
}

func agentPartialResidue(t *testing.T, says bool) {
	t.Helper()
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	reg := handler.NewRegistry()
	reg.Register(sysctlset.New())
	c := agentOver(t, partialAgent(t, &wirev1.WireRollbackResult{Mechanism: "sysctl_set", PartialRestore: true, Detail: "persist restored but runtime value not restored", RunningStateOnly: says}))
	e := engine.New(engine.WithStore(s), engine.WithRegistry(reg), engine.WithAgentClient(c))

	commit := func(rule string) *api.TransactionRecord {
		t.Helper()
		txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: rule, Transactional: true, StartedAt: time.Now().UTC(),
			Steps: []api.Step{{Index: 0, Mechanism: "sysctl_set", Params: api.Params{"key": "kernel.fixture", "value": "1"}}}}
		res, err := e.Run(ctx, engine.NewFakeTransport(), txn, false)
		if err != nil || res.Status != api.StatusCommitted {
			t.Fatalf("remediate %s did not commit: %+v, %v", rule, res, err)
		}
		rec, err := s.Get(ctx, txn.ID)
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	older := commit("older")
	newer := commit("newer")
	res, err := e.RollbackTransaction(ctx, engine.NewFakeTransport(), newer)
	if err != nil || res.Success || !res.PartialRestore {
		t.Fatalf("newer rollback: %+v, %v", res, err)
	}
	standing, err := s.RuntimeResidueStanding(ctx, newer.ID)
	if err != nil || standing != says {
		t.Fatalf("runtime residue recorded = %v (%v), want %v", standing, err, says)
	}
	_, err = e.RollbackTransaction(ctx, engine.NewFakeTransport(), older)
	var ne *engine.NewerTransactionError
	if !says && !errors.As(err, &ne) {
		t.Fatalf("the older rollback was not refused: %v", err)
	}
	if says && err != nil {
		t.Fatalf("the older rollback was refused under runtime residue: %v", err)
	}
}
