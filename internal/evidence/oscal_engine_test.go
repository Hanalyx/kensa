package evidence_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/evidence"
	"github.com/Hanalyx/kensa/internal/handler"
)

// The envelopes the real engine signs agree with the OSCAL export and with
// TransactionResult.Verified: a verified commit is satisfied, and a commit
// whose re-check read the host and cannot show the result is not. (A
// re-check that cannot read the host rolls the change back instead.)
//
// @spec remediation-outcome
// @ac AC-08
func TestExportOSCAL_AgreesWithTheEngine(t *testing.T) {
	t.Run("remediation-outcome/AC-08", func(t *testing.T) {
		for _, verified := range []bool{true, false} {
			reg := handler.NewRegistry()
			reg.Register(&engine.FakeHandler{HandlerName: "o_fix", IsCapturable: true})
			e := engine.New(engine.WithRegistry(reg))
			ft := engine.NewFakeTransport()
			ft.Results["probe"] = &api.CommandResult{ExitCode: 0}
			txn := &api.Transaction{
				ID: uuid.New(), RuleID: "r", HostID: "h", Transactional: true,
				Steps:     []api.Step{{Index: 0, Mechanism: "o_fix"}},
				StartedAt: time.Now().UTC(), Deadline: time.Now().Add(time.Minute),
				Check: api.Check{Method: "command", Params: api.Params{"cmd": "probe"}},
			}
			if !verified {
				// An arch-less watch lists ambiguously: the host was read and
				// the result cannot be shown.
				ft.Results["auditctl -l"] = &api.CommandResult{Stdout: "-w /etc/passwd -p wa -k identity"}
				txn.Check = api.Check{Method: "audit_rule_exists", Params: api.Params{"rule": "-w /etc/passwd -p wa -k identity"}}
			}
			var tr api.Transport = ft
			res, err := e.Run(context.Background(), tr, txn, false)
			if err != nil || res.Status != api.StatusCommitted {
				t.Fatalf("verified=%v: %v %v", verified, res, err)
			}
			if res.Verified != verified || evidence.RecheckVerified(res.Envelope) != verified {
				t.Fatalf("Verified=%v, signed record %v, want %v", res.Verified, evidence.RecheckVerified(res.Envelope), verified)
			}
			b, err := evidence.ExportOSCAL(res.Envelope)
			if err != nil {
				t.Fatal(err)
			}
			var doc evidence.OSCALAssessmentResults
			if err := json.Unmarshal(b, &doc); err != nil {
				t.Fatal(err)
			}
			want := "not-satisfied"
			if verified {
				want = "satisfied"
			}
			if got := doc.AssessmentResults.Results[0].Findings[0].Target.Status.State; got != want {
				t.Errorf("verified=%v: OSCAL state %q, want %q", verified, got, want)
			}
		}
	})
}
