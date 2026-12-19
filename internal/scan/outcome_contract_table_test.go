package scan_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/scan"
)

// childTransport answers each child's command with the outcome that child
// stands for. The lost command gets no answer: its transport call returns an
// error wrapping ErrConnectionLost. Every other command, including the
// detection probes, succeeds with empty output, so no platform gate applies.
// It counts the calls for each command, so a test can see that every child ran.
type childTransport struct{ calls map[string]int }

func (c *childTransport) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	c.calls[cmd]++
	switch cmd {
	case "child-fail":
		return &api.CommandResult{ExitCode: 1}, nil
	case "child-error":
		return &api.CommandResult{ExitCode: 1, Stderr: "read failed"}, nil
	case "child-na":
		return &api.CommandResult{ExitCode: 3, Stdout: "manual control"}, nil
	case "child-lost":
		return nil, fmt.Errorf("run %q: %w", cmd, completion.ErrConnectionLost)
	}
	return &api.CommandResult{ExitCode: 0}, nil
}

func (*childTransport) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (*childTransport) Get(context.Context, string, string) error              { return nil }
func (*childTransport) Close() error                                           { return nil }
func (*childTransport) ControlChannelSensitive() bool                          { return false }

// One child check per outcome. Each reaches its outcome through a real check
// method: pass and fail through the command exit code, error through a
// set_compare whose observing command failed, not assessable through a
// command's not_assessable_exit, and not observed through a transport error.
var contractChildren = []struct {
	name  string
	cmd   string
	check api.Check
}{
	{"pass", "child-pass", api.Check{Method: "command", Params: api.Params{"run": "child-pass"}}},
	{"fail", "child-fail", api.Check{Method: "command", Params: api.Params{"run": "child-fail"}}},
	{"error", "child-error", api.Check{Method: "set_compare", Params: api.Params{"observed_command": "child-error", "authorized": "a"}}},
	{"not_assessable", "child-na", api.Check{Method: "command", Params: api.Params{"run": "child-na", "not_assessable_exit": 3}}},
	{"not_observed", "child-lost", api.Check{Method: "command", Params: api.Params{"run": "child-lost"}}},
}

// contractMultiStatus is the multi-check order: the first row that matches
// any child wins.
func contractMultiStatus(a, b string) api.ComplianceStatus {
	has := func(o string) bool { return a == o || b == o }
	switch {
	case has("not_observed"):
		return api.ComplianceError
	case has("fail"):
		return api.ComplianceFail
	case has("error"):
		return api.ComplianceError
	case has("not_assessable"):
		return api.ComplianceSkipped
	}
	return api.CompliancePass
}

func contractRule(chk api.Check) *api.Rule {
	return &api.Rule{
		ID: "outcome-contract-multi", Severity: "medium",
		Implementations: []api.Implementation{{Default: true, Check: chk}},
	}
}

// Every ordered pair of child outcomes, scanned through the real scan loop,
// gives the status the multi-check order names, and every child's command
// runs whatever the other child gave. A lost connection stands for "not
// observed". A plain transport error is not covered here.
//
// @spec check-outcome-contract
// @ac AC-11
func TestOutcomeContract_MultiCheckTable(t *testing.T) {
	t.Run("check-outcome-contract/AC-11", func(t *testing.T) {
		pairs := 0
		for _, a := range contractChildren {
			for _, b := range contractChildren {
				pairs++
				chk := api.Check{Checks: []api.Check{a.check, b.check}}
				tr := &childTransport{calls: map[string]int{}}
				res, err := scan.New(&fakeEngine{}).Scan(context.Background(), tr, []*api.Rule{contractRule(chk)})
				if err != nil {
					t.Fatalf("%s+%s: scan error %v", a.name, b.name, err)
				}
				if len(res.Outcomes) != 1 {
					t.Fatalf("%s+%s: %d outcomes, want 1", a.name, b.name, len(res.Outcomes))
				}
				// Every child runs: no outcome short-circuits the other child.
				wantCalls := map[string]int{a.cmd: 1}
				wantCalls[b.cmd]++
				for cmd, n := range wantCalls {
					if tr.calls[cmd] != n {
						t.Errorf("%s+%s: %q ran %d times, want %d", a.name, b.name, cmd, tr.calls[cmd], n)
					}
				}
				o := res.Outcomes[0]
				want := contractMultiStatus(a.name, b.name)
				if o.Status != want {
					t.Errorf("%s+%s: status %s, want %s", a.name, b.name, o.Status, want)
				}
				// Err is set exactly on an error, and a skip is never one.
				if (o.Status == api.ComplianceError) != (o.Err != nil) {
					t.Errorf("%s+%s: status %s with Err %v", a.name, b.name, o.Status, o.Err)
				}
				lost := a.name == "not_observed" || b.name == "not_observed"
				if lost && !errors.Is(o.Err, completion.ErrConnectionLost) {
					t.Errorf("%s+%s: Err %v, want it to wrap ErrConnectionLost", a.name, b.name, o.Err)
				}
				// not_assessable_exit carries no reason (scan-compliance-outcome C-10).
				if o.Status == api.ComplianceSkipped && o.SkipReason != api.SkipUnspecified {
					t.Errorf("%s+%s: skip reason %q, want unspecified for not_assessable_exit", a.name, b.name, o.SkipReason)
				}
			}
		}
		if pairs != len(contractChildren)*len(contractChildren) {
			t.Fatalf("covered %d pairs, want %d", pairs, len(contractChildren)*len(contractChildren))
		}
	})
}
