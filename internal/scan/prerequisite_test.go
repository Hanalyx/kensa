package scan_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/scan"
)

// TestRefusedPrerequisiteStopsOnlyDependents exercises selected dependencies.
// @spec handler-package-present
// @ac AC-09
func TestRefusedPrerequisiteStopsOnlyDependents(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-09")
	tp := &fakeTransport{results: map[string]api.CommandResult{"sysctl -n 'net.ipv4.ip_forward'": {Stdout: "1"}}}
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
	tr := &fakeTransport{results: map[string]api.CommandResult{"sysctl -n 'net.ipv4.ip_forward'": {Stdout: "1"}}}
	eng := &fakeEngine{}
	result, err := scan.New(eng).Remediate(context.Background(), tr, []*api.Rule{required, child})
	if err != nil || eng.runs != 2 || len(result.Transactions) != 2 {
		t.Fatalf("passing prerequisite blocked dependent: %v %v", result, err)
	}
}
