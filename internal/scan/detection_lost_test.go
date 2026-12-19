package scan_test

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/internal/check"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/progress"
	"github.com/Hanalyx/kensa/internal/scan"
)

// errRefused stands in for a session the transport could not open, such as
// one sshd refused at its MaxSessions limit while the master stays usable.
// It is a plain Go error: detection fails closed on any transport error.
var errRefused = errors.New("session refused")

// refusingTransport answers like a Rocky 9 host, except that it fails every
// command containing refuse with errRefused. Each later command still works,
// as it does when sshd refuses one session and accepts the next.
type refusingTransport struct {
	refuse string
	ran    []string
}

func (f *refusingTransport) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	f.ran = append(f.ran, cmd)
	if strings.Contains(cmd, f.refuse) {
		return nil, errRefused
	}
	switch {
	case strings.Contains(cmd, "/etc/os-release"):
		r := osReleaseResult("rocky", "9.8")
		return &r, nil
	case strings.HasPrefix(cmd, check.SysctlReadPrefix):
		// Every check fails, so remediate would hand each rule to the engine.
		return &api.CommandResult{Stdout: "1"}, nil
	}
	return &api.CommandResult{ExitCode: 0}, nil
}

func (f *refusingTransport) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (f *refusingTransport) Get(context.Context, string, string) error              { return nil }
func (f *refusingTransport) Close() error                                           { return nil }
func (f *refusingTransport) ControlChannelSensitive() bool                          { return false }

// osReadFailsTransport answers like refusingTransport, except that the
// os-release read exits 1, as it does when sudo refuses or the file cannot
// be read: an answer that is not the file's content.
type osReadFailsTransport struct{ refusingTransport }

func (f *osReadFailsTransport) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if strings.Contains(cmd, "/etc/os-release") {
		f.ran = append(f.ran, cmd)
		return &api.CommandResult{ExitCode: 1, Stderr: "sudo: a password is required"}, nil
	}
	return f.refusingTransport.Run(ctx, cmd)
}

// detectionRules is an Ubuntu-only rule, which must never run on Rocky, a
// rule gated on a capability with no default, and an ungated rule.
func detectionRules() []*api.Rule {
	ubuntu := minimalRule("ubuntu-only")
	ubuntu.Platforms = []api.Platform{{Family: "ubuntu", MinVersion: 22}}
	gated := minimalRule("needs-authselect")
	gated.Implementations[0].Default = false
	gated.Implementations[0].When = "authselect"
	return []*api.Rule{ubuntu, gated, minimalRule("any-os")}
}

// recordedTransport is a transport that lists the commands it ran.
type recordedTransport interface {
	api.Transport
	commands() []string
}

// detectionFailure is one detection read that got no answer. cause is what
// each rule's error must wrap, or nil when only an error is required.
type detectionFailure struct {
	name  string
	tp    func() recordedTransport
	cause error
}

// detectionFailures are a refused os-release read, a refused capability
// probe, and an os-release read that exited nonzero.
func detectionFailures() []detectionFailure {
	return []detectionFailure{
		{"os-release refused", func() recordedTransport { return &refusingTransport{refuse: "/etc/os-release"} }, errRefused},
		{"capability probe refused", func() recordedTransport { return &refusingTransport{refuse: "command -v authselect"} }, errRefused},
		{"os-release exit 1", func() recordedTransport { return &osReadFailsTransport{refusingTransport{refuse: "\x00"}} }, nil},
	}
}

func (f *refusingTransport) commands() []string { return f.ran }

// A detection read that got no answer is not an answer. A failed os-release
// read must not turn platform gating off, and a refused capability probe
// must not read as "capability absent": a scan reports every rule ERROR with
// the cause, streams each row as ERROR, and runs no check.
//
// @spec no-answer
// @ac AC-03
func TestDetectionThatCannotRunIsNeverAnAnswer(t *testing.T) {
	for _, c := range detectionFailures() {
		t.Run("no-answer/AC-03/"+c.name, func(t *testing.T) {
			tp := c.tp()
			sink := &recordingSink{}
			res, err := scan.New(nil, scan.WithProgress(sink)).Scan(context.Background(), tp, detectionRules())
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Outcomes) != 3 {
				t.Fatalf("outcomes: %+v", res.Outcomes)
			}
			for _, o := range res.Outcomes {
				if o.Status != api.ComplianceError || o.Err == nil || (c.cause != nil && !errors.Is(o.Err, c.cause)) {
					t.Errorf("%s: status=%s err=%v detail=%q, want ERROR wrapping the failure", o.RuleID, o.Status, o.Err, o.Detail)
				}
			}
			// The streamed table shows each rule as ERROR, not FAIL or SKIP.
			checked := 0
			for _, u := range sink.got {
				if u.Kind != progress.RuleChecked {
					continue
				}
				checked++
				if u.OK || !u.Errored || u.Skipped {
					t.Errorf("%s streamed ok=%v errored=%v skipped=%v, want ERROR", u.RuleID, u.OK, u.Errored, u.Skipped)
				}
			}
			if checked != 3 {
				t.Errorf("streamed %d rule rows, want 3", checked)
			}
			for _, cmd := range tp.commands() {
				if strings.HasPrefix(cmd, "sysctl") {
					t.Errorf("a check ran after detection failed: %q", cmd)
				}
			}
		})
	}
}

// Remediate refuses the whole run when a detection read got no answer,
// before any rule is checked or handed to the engine, and says so.
//
// @spec no-answer
// @ac AC-04
func TestRemediateRefusesWhenDetectionCannotRun(t *testing.T) {
	for _, c := range detectionFailures() {
		t.Run("no-answer/AC-04/"+c.name, func(t *testing.T) {
			tp := c.tp()
			eng := &fakeEngine{}
			res, err := scan.New(eng).Remediate(context.Background(), tp, detectionRules())
			if err == nil || (c.cause != nil && !errors.Is(err, c.cause)) {
				t.Fatalf("remediate after a failed detection: result=%+v err=%v", res, err)
			}
			if !strings.Contains(err.Error(), "no rule was checked or changed") {
				t.Errorf("the refusal does not say nothing changed: %v", err)
			}
			if eng.runs != 0 {
				t.Errorf("the engine ran %d transaction(s) after detection failed", eng.runs)
			}
			for _, cmd := range tp.commands() {
				if strings.HasPrefix(cmd, "sysctl") {
					t.Errorf("a check ran after detection failed: %q", cmd)
				}
			}
		})
	}
}

// The control: a host whose /etc/os-release is absent (the read answers so,
// with exit 0) still gates nothing, as before, so an Ubuntu-only rule is
// judged on it.
//
// @spec no-answer
// @ac AC-05
func TestMissingOSReleaseStillGatesNothing(t *testing.T) {
	t.Run("no-answer/AC-05", func(t *testing.T) {
		tp := &absentOSRelease{}
		rules := detectionRules()[:1]
		res, err := scan.New(nil).Scan(context.Background(), tp, rules)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Outcomes) != 1 || res.Outcomes[0].Status != api.CompliancePass {
			t.Fatalf("outcomes: %+v", res.Outcomes)
		}
		eng := &fakeEngine{}
		if _, err := scan.New(eng).Remediate(context.Background(), &absentOSRelease{sysctl: "1"}, rules); err != nil || eng.runs != 1 {
			t.Fatalf("remediate on a host with no os-release: runs=%d err=%v", eng.runs, err)
		}
	})
}

// absentOSRelease answers the os-release read as a host without the file
// does, with exit 0, and every sysctl read with sysctl (default "0").
type absentOSRelease struct{ sysctl string }

func (f *absentOSRelease) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	switch {
	case strings.Contains(cmd, "/etc/os-release"):
		return &api.CommandResult{Stdout: "KENSA_OSRELEASE_ABSENT\n"}, nil
	case strings.HasPrefix(cmd, check.SysctlReadPrefix):
		out := f.sysctl
		if out == "" {
			out = "0"
		}
		return &api.CommandResult{Stdout: out}, nil
	}
	return &api.CommandResult{}, nil
}

func (f *absentOSRelease) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (f *absentOSRelease) Get(context.Context, string, string) error              { return nil }
func (f *absentOSRelease) Close() error                                           { return nil }
func (f *absentOSRelease) ControlChannelSensitive() bool                          { return false }
