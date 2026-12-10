package evidence_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/evidence"
	"github.com/Hanalyx/kensa/internal/handler"
)

// recheckErrTransport fails the re-check's command, so the commit is left
// applied and unverified.
type recheckErrTransport struct{ *engine.FakeTransport }

func (t recheckErrTransport) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if cmd == "probe" {
		return nil, errors.New("induced re-check failure")
	}
	return t.FakeTransport.Run(ctx, cmd)
}

// The envelopes the real engine signs agree with the OSCAL export and with
// TransactionResult.Verified: a verified commit is satisfied, and a commit
// whose re-check could not read the host is not.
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
			var tr api.Transport = ft
			if !verified {
				tr = recheckErrTransport{ft}
			}
			txn := &api.Transaction{
				ID: uuid.New(), RuleID: "r", HostID: "h", Transactional: true,
				Steps:     []api.Step{{Index: 0, Mechanism: "o_fix"}},
				StartedAt: time.Now().UTC(), Deadline: time.Now().Add(time.Minute),
				Check: api.Check{Method: "command", Params: api.Params{"cmd": "probe"}},
			}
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
