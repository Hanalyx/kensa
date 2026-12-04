package engine_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/store"
)

func replayTerminal(t *testing.T, rig *identityRig, id uuid.UUID, status api.TransactionStatus, marker store.Resolution) {
	t.Helper()
	now := time.Now().UTC()
	result := &api.TransactionResult{TransactionID: id, Status: status, StartedAt: now, FinishedAt: now, Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: id, RuleID: "terminal", HostID: "h", Decision: status, StartedAt: now, FinishedAt: now, Signature: []byte{}}}
	if err := rig.st.PersistOutcome(context.Background(), result, marker); err != nil {
		t.Fatal(err)
	}
}

// @spec recovery-replay
// @ac AC-10
// @ac AC-15
// @ac AC-16
func TestRecoveryOnlyRemainingSupportedEffects(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-10\n// @ac AC-15\n// @ac AC-16")
	for _, arm := range []string{"supported", "stranded", "only-unqualified", "only-stranded"} {
		ac := map[string]string{"supported": "AC-10", "stranded": "AC-15", "only-unqualified": "AC-16", "only-stranded": "AC-16"}[arm]
		t.Run("recovery-replay/"+ac+"/"+arm, func(t *testing.T) {
			rig := newIdentityRig(t)
			id := rig.crash("h", []api.Step{step(0, "cap_a"), step(1, "noncap_n")}, []api.PreState{pre(0, "cap_a", true), pre(1, "noncap_n", false)})
			marker := store.Resolution{Pending: []int{0}}
			originalStatus := api.StatusRollbackFailed
			if arm == "stranded" || arm == "only-stranded" {
				marker.Unrestorable = true
				marker.Residual = api.StatusPartiallyApplied
				originalStatus = api.StatusPartiallyApplied
			}
			if arm == "only-unqualified" {
				marker.Unrestorable = true
				marker.Residual = api.StatusRollbackFailed
			}
			if arm == "only-stranded" || arm == "only-unqualified" {
				marker.Pending = []int{}
			}
			replayTerminal(t, rig, id, originalStatus, marker)
			report, err := rig.engine().RecoverReport(context.Background(), engine.NewFakeTransport(), "h")
			if err != nil || len(report.Refusals) != 0 {
				t.Fatalf("recovery report=%+v err=%v", report, err)
			}
			after, err := rig.st.LoadResolution(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			if arm == "supported" || arm == "stranded" {
				if len(report.Results) != 1 || len(rig.log.snapshot()) != 1 {
					t.Fatalf("supported replay=%+v dispatch=%v", report, rig.log.snapshot())
				}
				result := report.Results[0]
				if arm == "supported" {
					if result.Status != api.StatusRecovered || !result.HostUnchanged || !after.Resolved {
						t.Fatalf("known supported restore=%+v marker=%+v", result, after)
					}
				} else if result.Status != api.StatusPartiallyApplied || result.HostUnchanged || after.Resolved {
					t.Fatalf("stranded effect hidden=%+v marker=%+v", result, after)
				}
			} else if len(report.Results) != 0 || len(rig.log.snapshot()) != 0 || after.Resolved {
				t.Fatalf("unfixable outcome reselected=%+v marker=%+v", report, after)
			}
			again, err := rig.engine().Recover(context.Background(), engine.NewFakeTransport(), "h")
			if err != nil || len(again) != 0 {
				t.Fatalf("recurring unfixable recovery=%+v err=%v", again, err)
			}
		})
	}
}

// @spec recovery-replay
// @ac AC-11
// @ac AC-12
// @ac AC-14
func TestRecoveryUnknownClearanceSelectsOneIdentity(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-11\n// @ac AC-12\n// @ac AC-14")
	rig := newIdentityRig(t)
	ctx := context.Background()
	q1 := rig.crash("h", []api.Step{step(0, "cap_a")}, []api.PreState{pre(0, "cap_a", true)})
	q2 := rig.crash("h", []api.Step{step(0, "cap_b")}, []api.PreState{pre(0, "cap_b", true)})
	for _, id := range []uuid.UUID{q1, q2} {
		if err := rig.st.MarkQuiescenceUnknown(ctx, id, store.Resolution{Pending: []int{0}}); err != nil {
			t.Fatal(err)
		}
	}
	report, err := rig.engine().RecoverReport(ctx, engine.NewFakeTransport(), "h")
	if err != nil || len(report.Refusals) != 2 || len(rig.log.snapshot()) != 0 {
		t.Fatalf("unknown open row dispatched=%+v %v", report, err)
	}
	report, err = rig.engine().RecoverAcknowledged(ctx, engine.NewFakeTransport(), "h", q1)
	if err != nil || len(report.Results) != 1 || report.Results[0].TransactionID != q1 {
		t.Fatalf("selected clearance=%+v %v", report, err)
	}
	marker, err := rig.st.LoadResolution(ctx, q2)
	if err != nil || marker == nil || !marker.QuiescenceUnknown || marker.Resolved {
		t.Fatalf("other transaction cleared=%+v %v", marker, err)
	}
	if len(rig.log.snapshot()) != 1 {
		t.Fatalf("clearance dispatched other entry: %v", rig.log.snapshot())
	}
}

// @spec recovery-replay
// @ac AC-14
func TestRecoveryClearanceCannotBypassIdentity(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-14")
	rig := newIdentityRig(t)
	ctx := context.Background()
	id := rig.crash("h", []api.Step{step(0, "cap_a")}, []api.PreState{pre(0, "cap_b", true)})
	if err := rig.st.MarkQuiescenceUnknown(ctx, id, store.Resolution{Pending: []int{0}}); err != nil {
		t.Fatal(err)
	}
	report, err := rig.engine().RecoverAcknowledged(ctx, engine.NewFakeTransport(), "h", id)
	if err != nil || len(report.Refusals) != 1 || len(report.Results) != 0 || len(rig.log.snapshot()) != 0 {
		t.Fatalf("identity bypass=%+v %v", report, err)
	}
	marker, err := rig.st.LoadResolution(ctx, id)
	if err != nil || marker == nil || !marker.QuiescenceUnknown {
		t.Fatalf("invalid identity cleared=%+v %v", marker, err)
	}
}
