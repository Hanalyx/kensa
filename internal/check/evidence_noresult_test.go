package check

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
)

// The wire values api.CheckEvidence documents for a command with no result.
// They are spelled out here, not taken from the package's constants, so a
// change to either constant fails this test.
const (
	noResultExitCode = -1
	noResultPrefix   = "kensa: the transport returned no result: "
)

// noResultTransport returns no result and an error for every command, as a
// transport does when its connection is lost.
type noResultTransport struct{ err error }

func (t noResultTransport) Run(context.Context, string) (*api.CommandResult, error) {
	return nil, t.err
}
func (noResultTransport) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (noResultTransport) Get(context.Context, string, string) error              { return nil }
func (noResultTransport) Close() error                                           { return nil }
func (noResultTransport) ControlChannelSensitive() bool                          { return false }

// A command the transport returned no result for is recorded as such: exit
// -1 and the transport's error, never an exit of 0 with empty output.
//
// @spec no-answer
// @ac AC-09
func TestEvidenceRecordsACommandWithNoResult(t *testing.T) {
	t.Run("no-answer/AC-09", func(t *testing.T) { testEvidenceRecordsACommandWithNoResult(t) })
}

func testEvidenceRecordsACommandWithNoResult(t *testing.T) {
	lost := errors.New("run: the connection was lost")
	res, err := Run(context.Background(), noResultTransport{err: lost}, api.Check{Method: "sysctl_value", Params: api.Params{"key": "net.ipv4.ip_forward", "expected": "0"}})
	if !errors.Is(err, lost) {
		t.Fatalf("Run error = %v", err)
	}
	if len(res.Evidence) != 1 {
		t.Fatalf("evidence: %+v", res.Evidence)
	}
	ev := res.Evidence[0]
	if ev.ExitCode != noResultExitCode || !strings.HasPrefix(ev.Stderr, noResultPrefix) || !strings.Contains(ev.Stderr, lost.Error()) || ev.Stdout != "" {
		t.Errorf("evidence for a command with no result: %+v", ev)
	}
}

// pairTransport returns the same result and error for every command.
type pairTransport struct {
	res *api.CommandResult
	err error
}

func (t pairTransport) Run(context.Context, string) (*api.CommandResult, error) {
	return t.res, t.err
}
func (pairTransport) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (pairTransport) Get(context.Context, string, string) error              { return nil }
func (pairTransport) Close() error                                           { return nil }
func (pairTransport) ControlChannelSensitive() bool                          { return false }

// A result returned together with an error, and neither a result nor an
// error, are recorded as no answer too: the check reads neither as the
// command's exit status, so the evidence must not either. The second pair
// reaches the check as an error, never as a missing result it would read.
//
// @spec no-answer
// @ac AC-09
func TestEvidenceRecordsEveryPairWithoutAnAnswer(t *testing.T) {
	chk := api.Check{Method: "sysctl_value", Params: api.Params{"key": "net.ipv4.ip_forward", "expected": "0"}}
	broken := errors.New("start failed")
	// What came back with the error is kept after it, so the record shows
	// it without reading it as the command's answer.
	for _, c := range []struct {
		name   string
		tr     pairTransport
		want   string
		stdout string
	}{
		{"result with an error", pairTransport{res: &api.CommandResult{ExitCode: 0, Stdout: "0", Stderr: "partial"}, err: broken}, broken.Error() + "; stderr returned with the error: partial", "0"},
		{"neither", pairTransport{}, "neither a result nor an error", ""},
	} {
		t.Run("no-answer/AC-09/"+c.name, func(t *testing.T) {
			var (
				res Result
				err error
			)
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("Run panicked: %v", r)
					}
				}()
				res, err = Run(context.Background(), c.tr, chk)
			}()
			if err == nil || res.Passed {
				t.Fatalf("Run = %+v, %v; want an error", res, err)
			}
			if len(res.Evidence) != 1 {
				t.Fatalf("evidence: %+v", res.Evidence)
			}
			ev := res.Evidence[0]
			if ev.ExitCode != noResultExitCode || !strings.HasPrefix(ev.Stderr, noResultPrefix) || !strings.Contains(ev.Stderr, c.want) || ev.Stdout != c.stdout {
				t.Errorf("evidence: %+v", ev)
			}
		})
	}
}

// keyedTransport answers each sysctl key from its own entry; a missing key
// gets no result and lost.
type keyedTransport struct {
	answers map[string]string
	lost    error
}

func (t keyedTransport) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	for key, out := range t.answers {
		if strings.Contains(cmd, key) {
			return &api.CommandResult{Stdout: out}, nil
		}
	}
	return nil, t.lost
}
func (keyedTransport) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (keyedTransport) Get(context.Context, string, string) error              { return nil }
func (keyedTransport) Close() error                                           { return nil }
func (keyedTransport) ControlChannelSensitive() bool                          { return false }

// A composite check one of whose children lost its connection reports the
// lost connection, even when another child cleanly failed: a check that lost
// its connection is ERROR, never PASS or FAIL.
//
// @spec no-answer
// @ac AC-08
func TestMultiCheckSurfacesALostChild(t *testing.T) {
	t.Run("no-answer/AC-08", func(t *testing.T) { testMultiCheckSurfacesALostChild(t) })
}

func testMultiCheckSurfacesALostChild(t *testing.T) {
	lost := fmt.Errorf("run: %w", completion.ErrConnectionLost)
	tr := keyedTransport{answers: map[string]string{"net.ipv4.ip_forward": "1"}, lost: lost}
	chk := api.Check{Checks: []api.Check{
		{Method: "sysctl_value", Params: api.Params{"key": "net.ipv4.ip_forward", "expected": "0"}},
		{Method: "sysctl_value", Params: api.Params{"key": "kernel.randomize_va_space", "expected": "2"}},
	}}
	res, err := Run(context.Background(), tr, chk)
	if !errors.Is(err, completion.ErrConnectionLost) || res.Passed {
		t.Fatalf("Run = %+v, %v; want the lost connection", res, err)
	}
	if len(res.Evidence) != 2 {
		t.Errorf("evidence of both children: %+v", res.Evidence)
	}
}

// A result returned together with an error keeps its stdout after the
// no-result record, and when that stdout is cut at the evidence cap the
// record says so.
//
// @spec no-answer
// @ac AC-09
func TestEvidenceMarksATruncatedResultReturnedWithAnError(t *testing.T) {
	t.Run("no-answer/AC-09/truncated stdout with an error", func(t *testing.T) {
		long := strings.Repeat("x", maxEvidenceFieldBytes+7*1024)
		tr := pairTransport{res: &api.CommandResult{Stdout: long}, err: errors.New("start failed")}
		chk := api.Check{Method: "sysctl_value", Params: api.Params{"key": "net.ipv4.ip_forward", "expected": "0"}}
		res, err := Run(context.Background(), tr, chk)
		if err == nil || len(res.Evidence) != 1 {
			t.Fatalf("Run = %+v, %v", res, err)
		}
		ev := res.Evidence[0]
		if ev.ExitCode != noResultExitCode || len(ev.Stdout) != maxEvidenceFieldBytes || !ev.Truncated {
			t.Errorf("evidence: exit=%d stdout=%d bytes truncated=%v, want -1, %d and true", ev.ExitCode, len(ev.Stdout), ev.Truncated, maxEvidenceFieldBytes)
		}
	})
}

// A composite check with a child whose command got neither a result nor an
// error reports the no-answer error even when another child cleanly failed,
// in either order: the missing result is no answer, not the child's FAIL.
//
// @spec no-answer
// @ac AC-08
func TestMultiCheckSurfacesAChildWithNoResult(t *testing.T) {
	failing := api.Check{Method: "sysctl_value", Params: api.Params{"key": "net.ipv4.ip_forward", "expected": "0"}}
	noResult := api.Check{Method: "sysctl_value", Params: api.Params{"key": "kernel.randomize_va_space", "expected": "2"}}
	tr := keyedTransport{answers: map[string]string{"net.ipv4.ip_forward": "1"}}
	for name, children := range map[string][]api.Check{
		"failing first":   {failing, noResult},
		"no result first": {noResult, failing},
	} {
		t.Run("no-answer/AC-08/"+name, func(t *testing.T) {
			var (
				res Result
				err error
			)
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("Run panicked: %v", r)
					}
				}()
				res, err = Run(context.Background(), tr, api.Check{Checks: children})
			}()
			if !errors.Is(err, completion.ErrConnectionLost) || res.Passed {
				t.Fatalf("Run = %+v, %v; want the no-answer error", res, err)
			}
		})
	}
}
