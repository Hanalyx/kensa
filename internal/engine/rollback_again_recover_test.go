package engine_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
)

// A recovered transaction whose rollback leaves state for the operator to
// clear names the rollback to run after, for the recovered transaction and
// its host, in place of the handler's token.
//
// @spec engine-transaction
// @ac AC-78
func TestRecoveryNamesTheRollbackToRunAgain(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-78")
	t.Run("engine-transaction/AC-78/recovery", func(t *testing.T) {
		js := newJournalRecorderStore()
		h := &engine.FakeHandler{
			HandlerName:  "rec_mech",
			IsCapturable: true,
			RollbackResult: &api.RollbackResult{Success: false,
				Detail: "rec_mech: accounts added or changed since the remediation: user x. Check it before you run anything; if the install added it, this removes it, as root: userdel 'x'. Then run " + handler.RollbackAgain},
			CapturePreState: crashedPreState(),
		}
		e := durabilityEngine(t, js, nil, h)
		txnID := prepareCrashedTxn(t, js, "rec_mech", "host-x")
		results, err := e.Recover(context.Background(), engine.NewFakeTransport(), "host-x")
		if err != nil {
			t.Fatalf("Recover: %v", err)
		}
		if len(results) != 1 || len(results[0].RollbackResults) != 1 {
			t.Fatalf("results %+v", results)
		}
		d := results[0].RollbackResults[0].Detail
		want := " --host host-x --txn " + txnID.String() + ", with the --user, --key and --sudo flags you use to reach it"
		if !strings.Contains(d, "rollback"+want) || strings.Contains(d, handler.RollbackAgain) {
			t.Fatalf("recovered rollback detail: %s", d)
		}
	})
}
