package engine

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// The retained-deadman gate checks every host key in play: the caller's
// label or the record's host, and the identity the transport reports. Work
// labeled one way on a host whose deadman work is recorded under the
// transport's name is refused before it arms or applies anything.
//
// @spec engine-transaction
// @ac AC-49
func TestTheGateChecksEveryHostKeyInPlay(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49")
	ctx := context.Background()
	setup := func(t *testing.T, recordedHost string) (*store.SQLite, *FakeHandler, *handler.Registry) {
		s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		h := &FakeHandler{HandlerName: "owned", IsCapturable: true}
		reg := handler.NewRegistry()
		reg.Register(h)
		// A canceled timer that cannot be confirmed gone leaves retained
		// deadman work recorded under recordedHost.
		runOwned(t, New(WithStore(s), WithRegistry(reg), WithDeadman(&retainedFailureTimer{cancelErr: errors.New("completion unknown")})), h, recordedHost)
		if got, err := s.RetainedDeadmen(ctx, store.HostNames(recordedHost), uuid.Nil); err != nil || len(got) != 1 {
			t.Fatalf("fixture: no retained work under %q: %+v, %v", recordedHost, got, err)
		}
		return s, h, reg
	}
	t.Run("a run labeled with an alias of the transport's host", func(t *testing.T) {
		s, h, reg := setup(t, "web1.example.com")
		timer := &retainedFailureTimer{}
		e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer))
		applied := h.ApplyCalls
		txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: "alias", Transactional: true,
			Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
		result, err := e.Run(ctx, identifiedFakeTransport{FakeTransport: NewFakeTransport(), host: "web1.example.com"}, txn, false)
		if err != nil || result == nil || result.Status != api.StatusErrored || !result.HostUnchanged {
			t.Fatalf("work under an alias was not refused: %+v, %v", result, err)
		}
		if result.Error == nil || !strings.Contains(result.Error.Error(), "retained deadman work") || !strings.Contains(result.Error.Error(), `also reached as "web1.example.com"`) {
			t.Fatalf("the refusal does not name the transport's host: %v", result.Error)
		}
		if timer.arms != 0 || h.ApplyCalls != applied {
			t.Fatalf("work under an alias reached the host: arms=%d applies=%d", timer.arms, h.ApplyCalls-applied)
		}
	})
	t.Run("a plan labeled with an alias of the transport's host", func(t *testing.T) {
		s, h, reg := setup(t, "web1.example.com")
		timer := &retainedFailureTimer{}
		e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer))
		rule := &api.Rule{ID: "alias-plan", Transactional: true, Implementations: []api.Implementation{{
			Default: true, Remediation: api.Remediation{Steps: []api.RemediationStep{{Mechanism: h.Name()}}},
		}}}
		tr := identifiedFakeTransport{FakeTransport: NewFakeTransport(), host: "web1.example.com"}
		plan, err := e.PlanTransaction(ctx, tr, rule)
		if err != nil {
			t.Fatal(err)
		}
		plan.HostID = "web1"
		plan.ControlChannelSensitive = true
		applied := h.ApplyCalls
		result, err := e.ExecutePlan(ctx, tr, plan)
		if err != nil || result == nil || result.Status != api.StatusErrored || !result.HostUnchanged ||
			result.Error == nil || !strings.Contains(result.Error.Error(), "retained deadman work") {
			t.Fatalf("a plan under an alias was not refused: %+v, %v", result, err)
		}
		if timer.arms != 0 || h.ApplyCalls != applied {
			t.Fatalf("a plan under an alias reached the host: arms=%d applies=%d", timer.arms, h.ApplyCalls-applied)
		}
	})
	t.Run("a record from one host rolled back on another", func(t *testing.T) {
		s, _, reg := setup(t, "B")
		e := New(WithStore(s), WithRegistry(reg))
		record := &api.TransactionRecord{ID: uuid.New(), HostID: "A"}
		rr, err := e.RollbackTransaction(ctx, identifiedFakeTransport{FakeTransport: NewFakeTransport(), host: "B"}, record)
		if err == nil || !strings.Contains(err.Error(), "retained deadman") {
			t.Fatalf("a rollback on a host with retained deadman work was not refused: %+v, %v", rr, err)
		}
	})
}
