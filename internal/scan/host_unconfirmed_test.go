package scan_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/check"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/scan"
)

// HostUnconfirmed holds for a rollback_failed or partially_applied record,
// never for a committed or staged one, and otherwise exactly when the record
// does not hold the host unchanged and is not marked as the shipped engine
// stopping before it reached the host.
//
// @spec cli-remediate-exit-code
// @ac AC-01
func TestHostUnconfirmedOverEveryStatus(t *testing.T) {
	statuses := []api.TransactionStatus{
		api.StatusCommitted, api.StatusStaged, api.StatusRolledBack, api.StatusRefused,
		api.StatusErrored, api.StatusRollbackFailed, api.StatusPartiallyApplied,
		api.StatusRecovered, api.TransactionStatus(""), api.TransactionStatus("unknown"),
	}
	before := beforeHostRecord(t)
	for _, status := range statuses {
		for _, unchanged := range []bool{false, true} {
			for _, marked := range []bool{false, true} {
				txr := api.TransactionResult{Status: status, HostUnchanged: unchanged, Error: errors.New("plain")}
				if marked {
					txr.Error = before.Error
				}
				var want bool
				switch status {
				case api.StatusCommitted, api.StatusStaged:
					want = false
				case api.StatusRollbackFailed, api.StatusPartiallyApplied:
					want = true
				default:
					want = !unchanged && !marked
				}
				name := "cli-remediate-exit-code/AC-01/" + string(status) + map[bool]string{true: "/unchanged", false: "/changed"}[unchanged] + map[bool]string{true: "/before-host", false: ""}[marked]
				t.Run(name, func(t *testing.T) {
					if got := scan.HostUnconfirmed(txr); got != want {
						t.Fatalf("HostUnconfirmed(%s, HostUnchanged=%v, marked=%v) = %v, want %v", status, unchanged, marked, got, want)
					}
				})
			}
		}
	}
}

// beforeHostRecord is the record the runner builds when the shipped engine
// cannot take its recover lock: the engine returns an error and no result.
func beforeHostRecord(t *testing.T) api.TransactionResult {
	t.Helper()
	eng := engine.New(engine.WithRecoverLock(filepath.Join(t.TempDir(), "missing", "recover.lock")))
	res, err := scan.New(eng).Remediate(context.Background(), failingPreCheck(), []*api.Rule{remediableRule("rule-lock")})
	if err != nil || res == nil || len(res.Transactions) != 1 {
		t.Fatalf("fixture: %+v, %v", res, err)
	}
	return res.Transactions[0]
}

// Every record the runner builds without a result from the engine, and the
// record of a rule already compliant, is not unconfirmed: none of them can
// make remediate exit 1 through a HostUnchanged left false. A record for an
// engine other than the shipped one that returned an error and no result
// stays unconfirmed, because such an engine may have changed the host.
//
// @spec cli-remediate-exit-code
// @ac AC-02
func TestRecordsWithoutAChangeAreNotUnconfirmed(t *testing.T) {
	t.Run("cli-remediate-exit-code/AC-02/refused-before-the-engine", func(t *testing.T) {
		eng := &fakeEngine{}
		res, err := scan.New(eng).Remediate(context.Background(), skipTransport("-w /etc/passwd -p wa -k audit_rules_usergroup_modification"), []*api.Rule{
			rhelMinRule("rule-platform", 9),
			notApplicableRule("rule-noimpl"),
			auditWatchRule("rule-ambiguous"),
			malformedWhenRule("rule-badwhen"),
		})
		if err != nil || eng.runs != 0 || len(res.Transactions) != 4 {
			t.Fatalf("fixture: %d records, %d engine runs, %v", len(res.Transactions), eng.runs, err)
		}
		for i, txr := range res.Transactions {
			if scan.HostUnconfirmed(txr) {
				t.Errorf("%s: record %+v is unconfirmed", res.Outcomes[i].RuleID, txr)
			}
		}
	})
	t.Run("cli-remediate-exit-code/AC-02/prerequisite-without-an-answer", func(t *testing.T) {
		res, _, _, _ := remediateWithLostPrerequisite(t)
		if txr := res.Transactions[2]; scan.HostUnconfirmed(txr) {
			t.Errorf("the dependent's record is unconfirmed: %+v", txr)
		}
	})
	t.Run("cli-remediate-exit-code/AC-02/already-compliant", func(t *testing.T) {
		tp := &fakeTransport{results: map[string]api.CommandResult{check.SysctlReadCommand("net.ipv4.ip_forward"): {Stdout: "0"}}}
		eng := &fakeEngine{}
		res, err := scan.New(eng).Remediate(context.Background(), tp, []*api.Rule{remediableRule("rule-met")})
		if err != nil || eng.runs != 0 || len(res.Transactions) != 1 || !res.Transactions[0].AlreadyCompliant {
			t.Fatalf("fixture: %+v, %v", res, err)
		}
		if scan.HostUnconfirmed(res.Transactions[0]) {
			t.Errorf("an already compliant record is unconfirmed: %+v", res.Transactions[0])
		}
	})
	t.Run("cli-remediate-exit-code/AC-02/shipped-engine-without-a-result", func(t *testing.T) {
		txr := beforeHostRecord(t)
		if txr.Status != api.StatusErrored || txr.HostUnchanged || !errors.Is(txr.Error, scan.ErrEngineBeforeHost) || errors.Is(txr.Error, scan.ErrNotRun) {
			t.Fatalf("record: status=%s unchanged=%v error=%v", txr.Status, txr.HostUnchanged, txr.Error)
		}
		if !strings.HasPrefix(txr.Error.Error(), "rule-lock: engine: acquire recover-shared lock: ") {
			t.Errorf("record error text changed: %q", txr.Error)
		}
		if scan.HostUnconfirmed(txr) {
			t.Errorf("the shipped engine's lock failure is unconfirmed: %+v", txr)
		}
	})
	t.Run("cli-remediate-exit-code/AC-02/injected-engine-without-a-result", func(t *testing.T) {
		failing := &failingEngine{err: errors.New("failed after apply")}
		res, err := scan.New(failing).Remediate(context.Background(), failingPreCheck(), []*api.Rule{remediableRule("rule-injected")})
		if err != nil || len(res.Transactions) != 1 {
			t.Fatalf("fixture: %+v, %v", res, err)
		}
		txr := res.Transactions[0]
		if errors.Is(txr.Error, scan.ErrEngineBeforeHost) || !scan.HostUnconfirmed(txr) {
			t.Errorf("an injected engine's failure without a result is not unconfirmed: %+v", txr)
		}
		if txr.Error.Error() != "rule-injected: failed after apply" {
			t.Errorf("record error text changed: %q", txr.Error)
		}
	})
}
