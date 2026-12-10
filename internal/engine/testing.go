package engine

import (
	"context"
	"io/fs"
	"strings"
	"sync"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/restoration"
	"github.com/Hanalyx/kensa/internal/targetid"
)

// FakeTargetIdentity is the identity every [NewFakeTransport] reports to the
// target-identity probe unless a test sets [FakeTransport.Identity]. Two
// fakes are therefore the same machine by default.
var FakeTargetIdentity = api.TargetIdentity{
	InstanceID:     "00000000-0000-4000-8000-00000000fa4e",
	MachineID:      "fa4efa4efa4efa4efa4efa4efa4efa4e",
	HostKeysSHA256: "fa4e",
}

// FakeTransport is an in-memory [api.Transport] for engine tests.
// It records commands and returns programmable results so tests can
// drive the engine through every code path without a real host.
type FakeTransport struct {
	mu      sync.Mutex
	Runs    []string
	Results map[string]*api.CommandResult // command → result
	// CCSensitive is returned by [FakeTransport.ControlChannelSensitive].
	CCSensitive bool
	// Respond, when set, answers a command that Results does not hold, for
	// commands a test cannot spell out in advance. Returning false falls
	// back to the default result.
	Respond func(cmd string) (*api.CommandResult, bool)
	// Identity answers the target-identity probe. Nil answers as a target
	// with no instance marker that cannot create one.
	Identity *api.TargetIdentity
	// IdentityResult, when non-nil, is returned verbatim for every
	// target-identity probe (for unknown and cannot-hold outcomes).
	IdentityResult *api.CommandResult
	// IdentityErr, when non-nil, is returned for every probe.
	IdentityErr error
	// ProbeRuns records target-identity probes separately from Runs, so
	// tests that count host commands are not coupled to the probe.
	ProbeRuns []string
	// BootID answers the boot id read ([targetid.BootIDTag]); empty answers
	// as a target whose boot id cannot be read. BootRuns records those
	// reads apart from Runs and ProbeRuns.
	BootID   string
	BootRuns []string
	closed   bool
}

// FakeBootID is the boot id [NewFakeTransport] answers.
const FakeBootID = "0b1d2c3e-4f50-4617-8293-a4b5c6d7e8f9"

// NewFakeTransport returns a transport whose [api.CommandResult] for
// any unmatched command is exit-0 with empty stdout/stderr.
func NewFakeTransport() *FakeTransport {
	id := FakeTargetIdentity
	return &FakeTransport{Results: make(map[string]*api.CommandResult), Identity: &id, BootID: FakeBootID}
}

// Run records cmd and returns the programmed result, or a default
// success result if no programming exists for cmd.
func (f *FakeTransport) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.Contains(cmd, targetid.ProbeTag) {
		f.ProbeRuns = append(f.ProbeRuns, cmd)
		return f.probeResult(cmd), f.IdentityErr
	}
	if strings.Contains(cmd, targetid.BootIDTag) {
		f.BootRuns = append(f.BootRuns, cmd)
		if f.BootID == "" {
			return &api.CommandResult{ExitCode: 1, Stderr: "head: cannot open '" + targetid.BootIDPath + "'"}, nil
		}
		return &api.CommandResult{Stdout: f.BootID}, nil
	}
	f.Runs = append(f.Runs, cmd)
	if r, ok := f.Results[cmd]; ok {
		return r, nil
	}
	if f.Respond != nil {
		if r, ok := f.Respond(cmd); ok {
			return r, nil
		}
	}
	return &api.CommandResult{ExitCode: 0}, nil
}

// Put is a no-op for tests; returns nil.
func (f *FakeTransport) Put(_ context.Context, _, _ string, _ fs.FileMode) error { return nil }

// Get is a no-op for tests; returns nil.
func (f *FakeTransport) Get(_ context.Context, _, _ string) error { return nil }

// ControlChannelSensitive returns f.CCSensitive.
func (f *FakeTransport) ControlChannelSensitive() bool { return f.CCSensitive }

// Close marks the transport closed; subsequent Run calls succeed
// (tests may need to inspect Runs after Close).
func (f *FakeTransport) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

// IsClosed reports whether [FakeTransport.Close] was called.
func (f *FakeTransport) IsClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

// FakeHandler is a programmable [api.Handler] for engine tests. Every
// behavior — capturable flag, apply outcome, capture outcome, rollback
// outcome — is independently controllable so tests can drive the
// engine through every branch.
type FakeHandler struct {
	HandlerName     string
	IsCapturable    bool
	ApplyErr        error
	ApplyResult     *api.StepResult
	CaptureErr      error
	CapturePreState *api.PreState
	RollbackErr     error
	RollbackResult  *api.RollbackResult
	// RollbackRunningStateOnly makes Rollback say, as a real handler does
	// at such a partial, that the step's state on disk is restored and
	// only running state is left (package restoration).
	RollbackRunningStateOnly bool
	// RollbackOutputsKept and RollbackDiskNotRestored make Rollback mark
	// the other two records of package restoration.
	RollbackOutputsKept     bool
	RollbackDiskNotRestored bool

	mu            sync.Mutex
	ApplyCalls    int
	CaptureCalls  int
	RollbackCalls int
}

// Name returns the configured handler name.
func (f *FakeHandler) Name() string { return f.HandlerName }

// Capturable returns the configured capturable flag.
func (f *FakeHandler) Capturable() bool { return f.IsCapturable }

// Apply records the call and returns the configured outcome.
func (f *FakeHandler) Apply(_ context.Context, _ api.Transport, _ api.Params, _ *api.PreState) (*api.StepResult, error) {
	f.mu.Lock()
	f.ApplyCalls++
	f.mu.Unlock()
	if f.ApplyErr != nil {
		return nil, f.ApplyErr
	}
	if f.ApplyResult != nil {
		return f.ApplyResult, nil
	}
	return &api.StepResult{Success: true}, nil
}

// Capture records the call and returns the configured outcome. Only
// invoked when IsCapturable is true.
func (f *FakeHandler) Capture(_ context.Context, _ api.Transport, _ api.Params) (*api.PreState, error) {
	f.mu.Lock()
	f.CaptureCalls++
	f.mu.Unlock()
	if f.CaptureErr != nil {
		return nil, f.CaptureErr
	}
	if f.CapturePreState != nil {
		return f.CapturePreState, nil
	}
	return &api.PreState{Data: map[string]interface{}{"fake": true}}, nil
}

// Rollback records the call and returns the configured outcome. Only
// invoked when IsCapturable is true and Apply succeeded.
func (f *FakeHandler) Rollback(ctx context.Context, _ api.Transport, _ *api.PreState) (*api.RollbackResult, error) {
	f.mu.Lock()
	f.RollbackCalls++
	f.mu.Unlock()
	if f.RollbackRunningStateOnly {
		restoration.RunningStateOnly(ctx)
	}
	if f.RollbackOutputsKept {
		restoration.OutputsKept(ctx)
	}
	if f.RollbackDiskNotRestored {
		restoration.DiskNotRestored(ctx)
	}
	if f.RollbackErr != nil {
		return nil, f.RollbackErr
	}
	if f.RollbackResult != nil {
		return f.RollbackResult, nil
	}
	return &api.RollbackResult{Success: true}, nil
}

func (f *FakeTransport) probeResult(cmd string) *api.CommandResult {
	if f.IdentityErr != nil {
		return nil
	}
	if f.IdentityResult != nil {
		return f.IdentityResult
	}
	return FakeProbeResult(cmd, f.Identity)
}

// FakeProbeResult is the command result a target with identity id returns
// to probe command cmd. A nil id is a target without a marker: the PREPARE
// probe reports cannot-hold and the read probe reports no instance_id.
func FakeProbeResult(cmd string, id *api.TargetIdentity) *api.CommandResult {
	prepare := strings.Contains(cmd, targetid.ProbeTag+" prepare")
	if id == nil && prepare {
		return &api.CommandResult{ExitCode: targetid.CannotHoldExit}
	}
	var b strings.Builder
	if id != nil {
		if id.InstanceID != "" {
			b.WriteString("instance_id=" + id.InstanceID + "\n")
		}
		b.WriteString("machine_id=" + id.MachineID + "\n")
		if id.HostKeysSHA256 != "" {
			b.WriteString("hostkey=fake-" + id.HostKeysSHA256 + " AAAA\n")
		}
		if id.HostKeysUnreadable {
			b.WriteString(targetid.HostKeysUnreadableLine + "\n")
		}
	} else {
		b.WriteString("machine_id=\n")
	}
	b.WriteString(targetid.Sentinel)
	return &api.CommandResult{Stdout: b.String()}
}

// FakeObservedIdentity is the identity the probe parses from a fake target
// whose [FakeTransport.Identity] is id. Use it to seed a journal entry or
// record "as if" PREPARE had probed that target.
func FakeObservedIdentity(id api.TargetIdentity) *api.TargetIdentity {
	got, _ := targetid.Parse(FakeProbeResult(targetid.ProbeTag+" read", &id).Stdout)
	return got
}
