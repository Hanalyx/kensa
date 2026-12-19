package scan_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/internal/check"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/progress"
	"github.com/Hanalyx/kensa/internal/scan"
)

// precheckFails answers like a Rocky 9 host, except that every sysctl read,
// the rule's pre-check, fails with err (with a nil err, it returns neither a
// result nor an error).
type precheckFails struct{ err error }

func (f precheckFails) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	switch {
	case strings.Contains(cmd, "/etc/os-release"):
		r := osReleaseResult("rocky", "9.8")
		return &r, nil
	case strings.HasPrefix(cmd, check.SysctlReadPrefix):
		return nil, f.err
	}
	return &api.CommandResult{}, nil
}

func (precheckFails) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (precheckFails) Get(context.Context, string, string) error              { return nil }
func (precheckFails) Close() error                                           { return nil }
func (precheckFails) ControlChannelSensitive() bool                          { return false }

// checkedRows returns the RuleChecked updates in sink.
func checkedRows(sink *recordingSink) []progress.Update {
	var rows []progress.Update
	for _, u := range sink.got {
		if u.Kind == progress.RuleChecked {
			rows = append(rows, u)
		}
	}
	return rows
}

// A remediate pre-check that got no answer applies nothing for the rule: its
// state was never read, and applying would change a host that may already
// comply. It is reported ERROR, recorded errored with the host unchanged, and
// the engine is never run.
//
// @spec no-answer
// @ac AC-06
func TestRemediateAppliesNothingWhenThePreCheckGotNoAnswer(t *testing.T) {
	t.Run("no-answer/AC-06", func(t *testing.T) {
		lost := fmt.Errorf("run %q: %w", "sysctl -n", completion.ErrConnectionLost)
		eng := &fakeEngine{}
		sink := &recordingSink{}
		res, err := scan.New(eng, scan.WithProgress(sink)).Remediate(context.Background(), precheckFails{err: lost}, []*api.Rule{minimalRule("lost-precheck")})
		if err != nil {
			t.Fatal(err)
		}
		if eng.runs != 0 {
			t.Errorf("engine.Run reached %d times after a pre-check with no answer", eng.runs)
		}
		if len(res.Transactions) != 1 {
			t.Fatalf("transactions: %+v", res.Transactions)
		}
		tr := res.Transactions[0]
		if tr.Status != api.StatusErrored || !tr.HostUnchanged || !errors.Is(tr.Error, completion.ErrConnectionLost) || tr.CommittedAt != nil {
			t.Errorf("record: status=%s error=%v unchanged=%v committed=%v", tr.Status, tr.Error, tr.HostUnchanged, tr.CommittedAt)
		}
		rows := checkedRows(sink)
		if len(rows) != 1 || rows[0].OK || !rows[0].Errored || rows[0].Skipped || rows[0].Fixed {
			t.Errorf("streamed rows: %+v, want one ERROR row", rows)
		}
		if len(res.Outcomes) != 1 || res.Outcomes[0].Status != api.ComplianceError || !errors.Is(res.Outcomes[0].Err, completion.ErrConnectionLost) {
			t.Errorf("outcomes: %+v, want one error outcome wrapping ErrConnectionLost", res.Outcomes)
		}
	})
	// A transport that returns neither a result nor an error gave no answer
	// either, so the pre-check must not apply the rule.
	t.Run("no-answer/AC-06/neither a result nor an error", func(t *testing.T) {
		eng := &fakeEngine{}
		sink := &recordingSink{}
		var (
			res *api.RemediationResult
			err error
		)
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("remediate panicked on a pre-check with no result: %v", r)
				}
			}()
			res, err = scan.New(eng, scan.WithProgress(sink)).Remediate(context.Background(), precheckFails{}, []*api.Rule{minimalRule("nil-precheck")})
		}()
		if err != nil {
			t.Fatal(err)
		}
		if eng.runs != 0 {
			t.Errorf("engine.Run reached %d times after a pre-check with no result", eng.runs)
		}
		if len(res.Transactions) != 1 {
			t.Fatalf("transactions: %+v", res.Transactions)
		}
		tr := res.Transactions[0]
		if tr.Status != api.StatusErrored || !tr.HostUnchanged || !errors.Is(tr.Error, completion.ErrConnectionLost) || tr.CommittedAt != nil {
			t.Errorf("record: status=%s error=%v unchanged=%v committed=%v", tr.Status, tr.Error, tr.HostUnchanged, tr.CommittedAt)
		}
		rows := checkedRows(sink)
		if len(rows) != 1 || rows[0].OK || !rows[0].Errored || rows[0].Skipped || rows[0].Fixed {
			t.Errorf("streamed rows: %+v, want one ERROR row", rows)
		}
		if len(res.Outcomes) != 1 || res.Outcomes[0].Status != api.ComplianceError || !errors.Is(res.Outcomes[0].Err, completion.ErrConnectionLost) {
			t.Errorf("outcomes: %+v, want one error outcome wrapping ErrConnectionLost", res.Outcomes)
		}
	})
}

// A pre-check that errored for another reason, such as a tool failure, still
// goes to the engine. The streamed row is ERROR, not FAIL, unless the
// transaction commits and its re-check verifies the rule: the rule's state
// was never read, so only that proof makes it fixed. The remediation-outcome
// spec owns this rule (C-02 and C-04); this test cross-checks it.
//
// @spec no-answer
// @ac AC-07
func TestAnErroredPreCheckStreamsAsErrorUnlessFixed(t *testing.T) {
	toolFailure := errors.New("sysctl: induced tool failure")
	for _, c := range []struct {
		name     string
		status   api.TransactionStatus
		verified bool
		errored  bool
		fixed    bool
	}{
		{"rolled back", api.StatusRolledBack, false, true, false},
		{"rollback failed", api.StatusRollbackFailed, false, true, false},
		{"committed unverified", api.StatusCommitted, false, true, false},
		{"committed", api.StatusCommitted, true, false, true},
	} {
		t.Run("no-answer/AC-07/"+c.name, func(t *testing.T) {
			eng := &fakeEngine{result: &api.TransactionResult{Status: c.status, Verified: c.verified}}
			sink := &recordingSink{}
			if _, err := scan.New(eng, scan.WithProgress(sink)).Remediate(context.Background(), precheckFails{err: toolFailure}, []*api.Rule{minimalRule("errored-precheck")}); err != nil {
				t.Fatal(err)
			}
			if eng.runs != 1 {
				t.Fatalf("engine.Run reached %d times, want 1: only a pre-check with no answer stops the rule", eng.runs)
			}
			rows := checkedRows(sink)
			if len(rows) != 1 || rows[0].Errored != c.errored || rows[0].Fixed != c.fixed || rows[0].Skipped {
				t.Errorf("streamed rows: %+v, want errored=%v fixed=%v", rows, c.errored, c.fixed)
			}
		})
	}
}
