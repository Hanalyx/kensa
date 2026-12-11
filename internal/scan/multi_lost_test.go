package scan_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/scan"
)

// listingThenLost answers the audit listing ambiguously and loses the
// probe child's command, as a connection lost between two children of one
// check. Every other command succeeds with empty output.
type listingThenLost struct{}

func (listingThenLost) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	switch {
	case cmd == "auditctl -l":
		return &api.CommandResult{Stdout: "-w /etc/passwd -p wa -k identity", ExitCode: 0}, nil
	case strings.Contains(cmd, "/etc/kensa-probe"):
		return nil, fmt.Errorf("run %q: %w", cmd, completion.ErrConnectionLost)
	}
	return &api.CommandResult{ExitCode: 0}, nil
}

func (listingThenLost) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (listingThenLost) Get(context.Context, string, string) error              { return nil }
func (listingThenLost) Close() error                                           { return nil }
func (listingThenLost) ControlChannelSensitive() bool                          { return false }

// A remediate pre-check with one ambiguous child and one child whose
// connection was lost reports ERROR, as a lost connection does, not the
// ambiguous skip: the lost child's state was never read. Both orders.
//
// @spec no-answer
// @ac AC-06
func TestRemediateReportsALostChildBeforeAnAmbiguousOne(t *testing.T) {
	lostChild := api.Check{Method: "file_exists", Params: api.Params{"path": "/etc/kensa-probe"}}
	for name, chk := range map[string]api.Check{
		"ambiguous first": {Checks: []api.Check{ambiguousChild, lostChild}},
		"lost first":      {Checks: []api.Check{lostChild, ambiguousChild}},
	} {
		t.Run("no-answer/AC-06/"+name, func(t *testing.T) {
			eng := &fakeEngine{}
			sink := &recordingSink{}
			res, err := scan.New(eng, scan.WithProgress(sink)).Remediate(context.Background(), listingThenLost{}, []*api.Rule{multiRule(chk)})
			if err != nil {
				t.Fatal(err)
			}
			if eng.runs != 0 {
				t.Errorf("engine.Run reached %d times", eng.runs)
			}
			tr := res.Transactions[0]
			if !errors.Is(tr.Error, completion.ErrConnectionLost) || !tr.HostUnchanged || tr.Status != api.StatusErrored {
				t.Errorf("record: status=%s error=%v unchanged=%v", tr.Status, tr.Error, tr.HostUnchanged)
			}
			rows := checkedRows(sink)
			if len(rows) != 1 || !rows[0].Errored || rows[0].Skipped {
				t.Errorf("streamed rows: %+v, want one ERROR row, not a skip", rows)
			}
		})
	}
}
