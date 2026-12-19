package scan_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/internal/check"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/scan"
)

// TestRefusedPrerequisiteStopsOnlyDependents exercises selected dependencies.
// @spec handler-package-present
// @ac AC-09
func TestRefusedPrerequisiteStopsOnlyDependents(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-09")
	tp := &fakeTransport{results: map[string]api.CommandResult{check.SysctlReadCommand("net.ipv4.ip_forward"): {Stdout: "1"}}}
	for _, status := range []api.TransactionStatus{api.StatusRefused, api.StatusErrored} {
		eng := &fakeEngine{result: &api.TransactionResult{Status: status, HostUnchanged: true}}
		rules := []*api.Rule{minimalRule("required"), minimalRule("direct"), minimalRule("indirect"), minimalRule("unrelated")}
		rules[1].DependsOn = []string{"required"}
		rules[2].DependsOn = []string{"direct"}
		rules[3].DependsOn = []string{"outside-selection"}
		result, err := scan.New(eng).Remediate(context.Background(), tp, rules)
		if err != nil || eng.runs != 2 || len(result.Transactions) != 4 || len(result.Outcomes) != 4 {
			t.Fatalf("%s: runs %d, result %+v, error %v", status, eng.runs, result, err)
		}
		for _, i := range []int{1, 2} {
			txn := result.Transactions[i]
			if txn.Status != api.StatusErrored || !txn.HostUnchanged || txn.Error == nil || !strings.Contains(txn.Error.Error(), rules[i-1].ID) || result.Outcomes[i].Status != api.ComplianceError {
				t.Errorf("%s: unexpected dependent result %+v", rules[i].ID, txn)
			}
		}
	}
}

func TestPassingPrerequisiteAllowsDependent(t *testing.T) {
	required := minimalRule("required")
	child := minimalRule("child")
	child.DependsOn = []string{required.ID}
	tr := &fakeTransport{results: map[string]api.CommandResult{check.SysctlReadCommand("net.ipv4.ip_forward"): {Stdout: "1"}}}
	eng := &fakeEngine{}
	result, err := scan.New(eng).Remediate(context.Background(), tr, []*api.Rule{required, child})
	if err != nil || eng.runs != 2 || len(result.Transactions) != 2 {
		t.Fatalf("passing prerequisite blocked dependent: %v %v", result, err)
	}
}

type prerequisiteTransport struct {
	fakeTransport
	reads     map[string]int
	onRecheck func() (*api.CommandResult, error)
}

func (p *prerequisiteTransport) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	p.reads[cmd]++
	if cmd == check.SysctlReadCommand("test.required") {
		if p.reads[cmd] == 1 {
			return &api.CommandResult{Stdout: "0"}, nil
		}
		return p.onRecheck()
	}
	return p.fakeTransport.Run(ctx, cmd)
}

// @spec handler-package-present
// @ac AC-09
func TestPrerequisiteAfterChange(t *testing.T) {
	for _, mode := range []string{"direct", "indirect", "parent committed", "error", "cancel", "still passes"} {
		t.Run(mode, func(t *testing.T) {
			t.Log("// @spec handler-package-present\n// @ac AC-09")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			tr := &prerequisiteTransport{reads: map[string]int{}, onRecheck: func() (*api.CommandResult, error) {
				switch mode {
				case "cancel":
					cancel()
				case "error":
					return nil, errors.New("read failed")
				case "still passes":
					return &api.CommandResult{Stdout: "0"}, nil
				}
				return &api.CommandResult{Stdout: "1"}, nil
			}}
			tr.results = map[string]api.CommandResult{check.SysctlReadCommand("test.middle"): {Stdout: "0"}}
			required, middle, change, child := minimalRule("required"), minimalRule("middle"), minimalRule("change"), minimalRule("child")
			required.Implementations[0].Check.Params["key"] = "test.required"
			middle.Implementations[0].Check.Params["key"] = "test.middle"
			child.Implementations[0].Check.Params["key"] = "test.child"
			middle.DependsOn = []string{required.ID}
			child.DependsOn = []string{required.ID}
			if mode == "parent committed" {
				change.DependsOn = []string{required.ID}
				child.DependsOn = []string{change.ID}
			}
			if mode == "indirect" {
				child.DependsOn = []string{middle.ID}
			}
			eng := &fakeEngine{}
			result, err := scan.New(eng).Remediate(ctx, tr, []*api.Rule{required, middle, change, child, minimalRule("unrelated")})
			reads := tr.reads[check.SysctlReadCommand("test.child")]
			if mode == "cancel" {
				if err != context.Canceled || eng.runs != 1 || reads != 0 || len(result.Outcomes) != 3 || len(result.Transactions) != 3 || result.Outcomes[0].Status != api.ComplianceError {
					t.Fatalf("canceled gate: runs %d reads %d result %+v err %v", eng.runs, reads, result, err)
				}
				return
			}
			if err != nil || len(result.Outcomes) != 5 || len(result.Transactions) != 5 {
				t.Fatalf("result %+v err %v", result, err)
			}
			if mode == "still passes" {
				if eng.runs != 3 || tr.reads[check.SysctlReadCommand("test.required")] != 3 || reads == 0 || result.Outcomes[0].Status != api.CompliancePass {
					t.Fatalf("valid prerequisite: %+v", result)
				}
				return
			}
			want := api.ComplianceFail
			if mode == "error" {
				want = api.ComplianceError
			}
			txn := result.Transactions[3]
			if eng.runs != 2 || reads != 0 || txn.Status != api.StatusErrored || !txn.HostUnchanged ||
				txn.Error == nil || !strings.Contains(txn.Error.Error(), required.ID) ||
				result.Outcomes[3].Status != api.ComplianceError || result.Outcomes[0].Status != want ||
				result.Transactions[4].Status != api.StatusCommitted {
				t.Fatalf("runs %d reads %d result %+v", eng.runs, reads, result)
			}
		})
	}
}

// @spec handler-package-present
// @ac AC-09
func TestSkippedOrStagedPrerequisite(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-09")
	for _, skip := range []bool{true, false} {
		required, child := minimalRule("required"), minimalRule("child")
		child.DependsOn = []string{required.ID}
		want, runs := api.ComplianceFail, 1
		if skip {
			required.Implementations[0].Default = false
			required.Implementations[0].When = "a_capability_this_host_does_not_have"
			want, runs = api.ComplianceSkipped, 0
		}
		eng := &fakeEngine{result: &api.TransactionResult{Status: api.StatusStaged}}
		tp := &fakeTransport{results: map[string]api.CommandResult{check.SysctlReadCommand("net.ipv4.ip_forward"): {Stdout: "1\n"}}}
		result, err := scan.New(eng).Remediate(context.Background(), tp, []*api.Rule{required, child})
		if err != nil || eng.runs != runs || result.Outcomes[0].Status != want || result.Outcomes[1].Status != api.ComplianceError || !result.Transactions[1].HostUnchanged {
			t.Fatalf("skip %v: runs %d result %+v err %v", skip, eng.runs, result, err)
		}
	}
}

// TestInitialNonPassPreventsReads distinguishes an unattempted dependent
// from one that probed the host but never reached the engine.
// @spec handler-package-present
// @ac AC-09
func TestInitialNonPassPreventsReads(t *testing.T) {
	for _, mode := range []string{"refused", "errored", "skipped", "staged"} {
		t.Run(mode, func(t *testing.T) {
			t.Log("// @spec handler-package-present\n// @ac AC-09")
			parent, child, leaf := minimalRule("parent"), minimalRule("child"), minimalRule("leaf")
			child.DependsOn = []string{parent.ID}
			leaf.DependsOn = []string{child.ID}
			child.Implementations[0].Check.Params["key"] = "test.child"
			leaf.Implementations[0].Check.Params["key"] = "test.leaf"
			expectedRuns := 1
			status := api.StatusRefused
			switch mode {
			case "errored":
				status = api.StatusErrored
			case "staged":
				status = api.StatusStaged
			case "skipped":
				expectedRuns = 0
				parent.Implementations[0].Default = false
				parent.Implementations[0].When = "a_capability_this_host_does_not_have"
			}
			tr := &prerequisiteTransport{reads: map[string]int{}}
			eng := &fakeEngine{result: &api.TransactionResult{Status: status, HostUnchanged: status != api.StatusStaged}}
			result, err := scan.New(eng).Remediate(context.Background(), tr, []*api.Rule{parent, child, leaf})
			if err != nil || eng.runs != expectedRuns || len(result.Transactions) != 3 {
				t.Fatalf("runs %d result %+v err %v", eng.runs, result, err)
			}
			for i, key := range []string{"test.child", "test.leaf"} {
				if n := tr.reads[check.SysctlReadCommand(key)]; n != 0 {
					t.Errorf("blocked %s read %d times", key, n)
				}
				tx := result.Transactions[i+1]
				if tx.Status != api.StatusErrored || !tx.HostUnchanged {
					t.Errorf("unexpected transaction for %s: %+v", key, tx)
				}
			}
		})
	}
}
