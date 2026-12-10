package engine

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// Every refusal that names retained deadman work names each leg the way
// the host knows it, for every leg kind, in the admission refusal and in
// the recover refusal alike.
//
// @spec engine-transaction
// @ac AC-49
func TestEveryRefusalNamesEveryLegKind(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49")
	ctx := context.Background()
	for _, c := range []struct {
		leg  store.DeadmanLeg
		want func(txn uuid.UUID) []string
	}{
		{store.DeadmanLeg{Scheduler: "systemd-run", JobID: "kensa-rollback-U"}, func(uuid.UUID) []string {
			return []string{"systemd units kensa-rollback-U.timer and kensa-rollback-U.service"}
		}},
		{store.DeadmanLeg{Scheduler: "at", JobID: "42", Marker: "/m.fired"}, func(txn uuid.UUID) []string {
			return []string{"at job 42 if its body still carries marker /m.fired, or any queued at job that does (at reuses job numbers; script /var/lib/kensa/deadman/kensa-rollback-" + txn.String() + ".sh)"}
		}},
		{store.DeadmanLeg{Scheduler: "at", Marker: "/m.fired"}, func(txn uuid.UUID) []string {
			return []string{"an at job whose number is not known", "/var/lib/kensa/deadman/kensa-rollback-" + txn.String() + ".sh"}
		}},
		{store.DeadmanLeg{Scheduler: "arming", JobID: "x"}, func(txn uuid.UUID) []string {
			return []string{"kensa-rollback-" + txn.String() + ".timer", "kensa-rollback-" + txn.String() + ".service",
				"/var/lib/kensa/deadman/kensa-rollback-" + txn.String() + ".sh", "/var/lib/kensa/deadman/kensa-rollback-" + txn.String() + ".fired"}
		}},
		{store.DeadmanLeg{Scheduler: "agent", JobID: "x"}, func(txn uuid.UUID) []string {
			return []string{"kensa agent process", "transaction " + txn.String()}
		}},
		{store.DeadmanLeg{Scheduler: "opaque", JobID: "x"}, func(txn uuid.UUID) []string {
			return []string{"inspect the host by transaction " + txn.String(), "kensa-rollback-" + txn.String() + ".timer",
				"/var/lib/kensa/deadman/kensa-rollback-" + txn.String() + ".sh"}
		}},
	} {
		name := c.leg.Scheduler
		if c.leg.Scheduler == "at" && c.leg.JobID == "" {
			name = "at with no job number"
		}
		t.Run(name, func(t *testing.T) {
			s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			h := &FakeHandler{HandlerName: "owned", IsCapturable: true}
			reg := handler.NewRegistry()
			reg.Register(h)
			e := New(WithStore(s), WithRegistry(reg))
			txn := &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "legs", Transactional: true, StartedAt: time.Now().UTC(),
				Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
			if err := e.prepare(ctx, txn, []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}}}, store.HostKeys{}, FakeObservedIdentity(FakeTargetIdentity)); err != nil {
				t.Fatal(err)
			}
			if err := s.RecordDeadman(ctx, txn.ID, []store.DeadmanLeg{c.leg}, time.Time{}); err != nil {
				t.Fatal(err)
			}
			admission := e.retainedDeadmanRefusal(ctx, store.HostNames("h"), uuid.Nil, nil)
			report, err := e.RecoverReport(ctx, NewFakeTransport(), "h")
			if err != nil || report == nil || len(report.Refusals) != 1 || len(report.Refusals[0].Findings) != 1 {
				t.Fatalf("recover did not refuse once: %+v, %v", report, err)
			}
			for surface, text := range map[string]string{"admission": errText(admission), "recover": report.Refusals[0].Findings[0].Detail} {
				for _, want := range c.want(txn.ID) {
					if !strings.Contains(text, want) {
						t.Errorf("%s refusal lacks %q:\n%s", surface, want, text)
					}
				}
			}
		})
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
