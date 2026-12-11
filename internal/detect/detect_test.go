package detect

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
)

// fakeTransport is a test double for [api.Transport] that maps exact
// command strings to [api.CommandResult] values. Commands not present
// in the map return exit code 1 by default.
type fakeTransport struct {
	// results maps a command string to the exit code to return.
	results map[string]int
	// errOn maps a command string to a transport-level error.
	errOn map[string]error
}

func (f *fakeTransport) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	if err, ok := f.errOn[cmd]; ok {
		return nil, err
	}
	code := 1
	if c, ok := f.results[cmd]; ok {
		code = c
	}
	return &api.CommandResult{
		ExitCode: code,
		Duration: time.Millisecond,
	}, nil
}

func (f *fakeTransport) Put(_ context.Context, _, _ string, _ fs.FileMode) error { return nil }
func (f *fakeTransport) Get(_ context.Context, _, _ string) error                { return nil }
func (f *fakeTransport) ControlChannelSensitive() bool                           { return false }
func (f *fakeTransport) Close() error                                            { return nil }

// allZeroResults builds a results map with exit code 0 for every
// known probe command.
func allZeroResults() map[string]int {
	m := make(map[string]int, len(probes))
	for _, p := range probes {
		m[p.cmd] = 0
	}
	return m
}

// TestDetect_AllPresent verifies that a host returning exit 0 for
// every probe produces a full capability set with all values true.
func TestDetect_AllPresent(t *testing.T) {
	ft := &fakeTransport{results: allZeroResults()}
	caps, err := Detect(context.Background(), ft)
	if err != nil {
		t.Fatalf("Detect returned unexpected error: %v", err)
	}
	for _, p := range probes {
		if !caps[p.name] {
			t.Errorf("expected capability %q to be true, got false", p.name)
		}
	}
}

// TestDetect_OneFalse verifies that a host returning exit 1 for one
// probe has exactly that capability set to false while all others
// remain true.
func TestDetect_OneFalse(t *testing.T) {
	target := probes[0] // sshd_config_d
	results := allZeroResults()
	results[target.cmd] = 1

	ft := &fakeTransport{results: results}
	caps, err := Detect(context.Background(), ft)
	if err != nil {
		t.Fatalf("Detect returned unexpected error: %v", err)
	}
	if caps[target.name] {
		t.Errorf("expected capability %q to be false after exit 1, got true", target.name)
	}
	// All others must still be true.
	for _, p := range probes[1:] {
		if !caps[p.name] {
			t.Errorf("expected capability %q to be true, got false", p.name)
		}
	}
}

// TestDetect_TransportErrorIsReturned verifies that a probe the transport
// could not run is returned as an error that names the probe, never read as
// "capability absent": that reading would skip or misselect every rule gated
// on the capability. A nonzero exit is still an answer (TestDetect_OneFalse).
//
// @spec no-answer
// @ac AC-01
func TestDetect_TransportErrorIsReturned(t *testing.T) {
	t.Run("no-answer/AC-01", func(t *testing.T) {
		errTarget := probes[2]
		ft := &fakeTransport{
			results: allZeroResults(),
			errOn:   map[string]error{errTarget.cmd: context.DeadlineExceeded},
		}
		caps, err := Detect(context.Background(), ft)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Detect = %v, %v; want the probe's transport error", caps, err)
		}
		if !strings.Contains(err.Error(), errTarget.name) {
			t.Errorf("the error does not name the probe: %v", err)
		}
		if caps != nil {
			t.Errorf("Detect returned capabilities with its error: %v", caps)
		}
	})
}

// nilProbeTransport answers every probe with exit 0, except one that gets
// neither a result nor an error.
type nilProbeTransport struct {
	fakeTransport
	nilOn string
}

func (f *nilProbeTransport) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if cmd == f.nilOn {
		return nil, nil
	}
	return f.fakeTransport.Run(ctx, cmd)
}

// TestDetect_ProbeWithNoResultIsAnError verifies that a probe the transport
// returned neither a result nor an error for is an error, not an answer.
//
// @spec no-answer
// @ac AC-01
func TestDetect_ProbeWithNoResultIsAnError(t *testing.T) {
	t.Run("no-answer/AC-01", func(t *testing.T) {
		target := probes[1]
		ft := &nilProbeTransport{fakeTransport: fakeTransport{results: allZeroResults()}, nilOn: target.cmd}
		var (
			caps api.CapabilitySet
			err  error
		)
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Detect panicked on a probe with no result: %v", r)
				}
			}()
			caps, err = Detect(context.Background(), ft)
		}()
		if err == nil || !strings.Contains(err.Error(), target.name) {
			t.Fatalf("Detect = %v, %v; want an error naming %s", caps, err, target.name)
		}
		if caps != nil {
			t.Errorf("Detect returned capabilities with its error: %v", caps)
		}
	})
}

// TestDetect_AllAbsent verifies that a host returning exit 1 for
// every probe produces a full capability set with all values false.
func TestDetect_AllAbsent(t *testing.T) {
	ft := &fakeTransport{results: map[string]int{}} // all default to 1
	caps, err := Detect(context.Background(), ft)
	if err != nil {
		t.Fatalf("Detect returned unexpected error: %v", err)
	}
	for _, p := range probes {
		if caps[p.name] {
			t.Errorf("expected capability %q to be false, got true", p.name)
		}
	}
}

// TestDetect_CapabilitySetLength verifies the returned set contains
// exactly one entry per known probe.
func TestDetect_CapabilitySetLength(t *testing.T) {
	ft := &fakeTransport{results: allZeroResults()}
	caps, err := Detect(context.Background(), ft)
	if err != nil {
		t.Fatalf("Detect returned unexpected error: %v", err)
	}
	if len(caps) != len(probes) {
		t.Errorf("expected %d capabilities, got %d", len(probes), len(caps))
	}
}

// TestProbe_PamTally2Registered guards the legacy-lockout fallback probe
// against accidental removal and verifies its command actually looks for
// pam_tally2 (CLI or module .so). pam_tally2 is the pre-faillock account
// lockout mechanism on older Debian/Ubuntu + RHEL 7; rules gate on it
// when pam_faillock is absent.
func TestProbe_PamTally2Registered(t *testing.T) {
	var found *probe
	for i := range probes {
		if probes[i].name == "pam_tally2" {
			found = &probes[i]
			break
		}
	}
	if found == nil {
		t.Fatal("pam_tally2 probe not registered in detect.probes")
	}
	if !strings.Contains(found.cmd, "pam_tally2") {
		t.Errorf("pam_tally2 probe command must look for pam_tally2; got %q", found.cmd)
	}
}
