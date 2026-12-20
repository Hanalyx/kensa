package scan_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/Hanalyx/kensa/internal/check"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/scan"
	"github.com/Hanalyx/kensa/pkg/kensa"
)

// remediateWithLostPrerequisite remediates required, change and child, where
// child depends on required. change reaches the engine, so child must re-check
// required first, and that re-check gets no answer.
func remediateWithLostPrerequisite(t *testing.T) (*api.RemediationResult, *prerequisiteTransport, *fakeEngine, *recordingSink) {
	t.Helper()
	tr := &prerequisiteTransport{reads: map[string]int{}, onRecheck: func() (*api.CommandResult, error) {
		return nil, fmt.Errorf("run %q: %w", check.SysctlReadCommand("test.required"), completion.ErrConnectionLost)
	}}
	required, change, child := minimalRule("required"), minimalRule("change"), minimalRule("child")
	required.Implementations[0].Check.Params["key"] = "test.required"
	child.Implementations[0].Check.Params["key"] = "test.child"
	child.DependsOn = []string{required.ID}
	tr.results = map[string]api.CommandResult{check.SysctlReadCommand("net.ipv4.ip_forward"): {Stdout: "1"}}
	eng := &fakeEngine{}
	sink := &recordingSink{}
	result, err := scan.New(eng, scan.WithProgress(sink)).Remediate(context.Background(), tr, []*api.Rule{required, change, child})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Transactions) != 3 || len(result.Outcomes) != 3 {
		t.Fatalf("result: %+v", result)
	}
	return result, tr, eng, sink
}

// A prerequisite re-check that got no answer leaves the dependent rule ERROR,
// never PASS or FAIL: its record is errored with the host unchanged and wraps
// ErrConnectionLost, its own check is never read, the engine never runs it,
// and its row streams as ERROR.
//
// @spec ssh-connection
// @ac AC-05
func TestLostPrerequisiteRecheckLeavesTheDependentError(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-05")
	result, tr, eng, sink := remediateWithLostPrerequisite(t)
	if tr.reads[check.SysctlReadCommand("test.required")] < 2 {
		t.Fatalf("the prerequisite was not re-checked: reads %v", tr.reads)
	}
	if eng.runs != 1 {
		t.Errorf("engine.Run reached %d times, want 1 (change only)", eng.runs)
	}
	if n := tr.reads[check.SysctlReadCommand("test.child")]; n != 0 {
		t.Errorf("the dependent's own check ran %d times after its prerequisite got no answer", n)
	}
	txn := result.Transactions[2]
	if txn.Status != api.StatusErrored || !txn.HostUnchanged || txn.CommittedAt != nil || txn.AlreadyCompliant {
		t.Errorf("dependent record: status=%s unchanged=%v committed=%v compliant=%v", txn.Status, txn.HostUnchanged, txn.CommittedAt, txn.AlreadyCompliant)
	}
	if !errors.Is(txn.Error, completion.ErrConnectionLost) {
		t.Errorf("dependent record error does not wrap ErrConnectionLost: %v", txn.Error)
	}
	out := result.Outcomes[2]
	if out.Status != api.ComplianceError || !errors.Is(out.Err, completion.ErrConnectionLost) {
		t.Errorf("dependent outcome: status=%s err=%v, want ERROR wrapping ErrConnectionLost", out.Status, out.Err)
	}
	if result.Outcomes[0].Status == api.CompliancePass {
		t.Errorf("the prerequisite stayed PASS although its re-check got no answer")
	}
	var childRows int
	for _, row := range checkedRows(sink) {
		if row.RuleID != "child" {
			continue
		}
		childRows++
		if row.OK || !row.Errored || row.Skipped || row.Fixed {
			t.Errorf("dependent row: %+v, want ERROR", row)
		}
	}
	if childRows != 1 {
		t.Errorf("the dependent streamed %d rows, want one ERROR row", childRows)
	}
}

// The dependent's record is marked as refused before the engine ran, so
// grouping the run into a session passes over it without a warning or a
// storage failure.
//
// @spec ssh-connection
// @ac AC-13
func TestLostPrerequisiteRecheckRecordIsNotRun(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-13")
	result, _, _, _ := remediateWithLostPrerequisite(t)
	txn := result.Transactions[2]
	if !errors.Is(txn.Error, scan.ErrNotRun) {
		t.Fatalf("dependent record is not marked as refused before the engine ran: %v", txn.Error)
	}
	svc, err := kensa.Default(context.Background(), filepath.Join(t.TempDir(), "session.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Close() }()
	if _, err := svc.RecordRemediateSession(context.Background(), "host-a", &api.RemediationResult{
		HostID: "host-a", Transactions: []api.TransactionResult{txn},
	}); err != nil {
		t.Errorf("session grouping reported the dependent's record: %v", err)
	}
}
