package engine

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/handlers/mountoptionset"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"github.com/Hanalyx/kensa/internal/transport/ssh"
)

// mountRollback captures a fixed /tmp pre-state, as mount_option_set's
// Capture does, and rolls back with the real mount_option_set handler.
type mountRollback struct {
	*FakeHandler
	real *mountoptionset.Handler
}

func (h *mountRollback) Rollback(ctx context.Context, tr api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	h.mu.Lock()
	h.RollbackCalls++
	h.mu.Unlock()
	return h.real.Rollback(ctx, tr, pre)
}

// fstabHost answers mount_option_set's shell rollback: the fstab restore
// command runs and is acknowledged. Its findmnt read back goes to closed,
// a real ssh transport already closed, unless live is set, when it answers
// with those options.
type fstabHost struct {
	closed *ssh.Transport
	live   string
	cmds   []string
}

func (h *fstabHost) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	h.cmds = append(h.cmds, cmd)
	if strings.HasPrefix(cmd, "findmnt ") && h.live == "" {
		return h.closed.Run(ctx, cmd)
	}
	completion.Acknowledge(ctx)
	if strings.HasPrefix(cmd, "findmnt ") {
		return &api.CommandResult{Stdout: h.live}, nil
	}
	return &api.CommandResult{}, nil
}

func (h *fstabHost) Put(ctx context.Context, l, r string, m fs.FileMode) error {
	return h.closed.Put(ctx, l, r, m)
}
func (h *fstabHost) Get(ctx context.Context, r, l string) error { return h.closed.Get(ctx, r, l) }
func (h *fstabHost) ControlChannelSensitive() bool              { return false }
func (h *fstabHost) Close() error                               { return nil }
func (h *fstabHost) BeginTransactionCall(ctx context.Context) (context.Context, func() (bool, error)) {
	return h.closed.BeginTransactionCall(ctx)
}

// The real mount_option_set rollback restores fstab, and its read back of
// the live options is refused by a closed ssh transport before any ssh
// process starts. The handler says only running state is left and returns
// a partial; the step reads failed, the rollback is neither a success nor
// a partial, no runtime residue is recorded, a rollback of an older
// transaction still waits for it, and a retry restores it.
//
// @spec engine-transaction
// @ac AC-58
func TestARealRollbackWhoseReadBackIsRefusedIsNotRuntimeResidue(t *testing.T) {
	t.Run("engine-transaction/AC-58", func(t *testing.T) {})
	f := newGateFixture(t, "fake_cap")
	pre := &api.PreState{Data: map[string]interface{}{"mount_point": "/tmp", "prior_line": "tmpfs /tmp tmpfs rw,nodev,nosuid 0 0", "option": "noexec"}}
	h := &mountRollback{FakeHandler: &FakeHandler{HandlerName: "mount_option_set", IsCapturable: true, CapturePreState: pre}, real: mountoptionset.New()}
	f.e.registry.Register(h)
	older := f.commit(t, "web1", "fake_cap")
	newer := f.commit(t, "web1", "mount_option_set")

	// Close with no ssh on PATH, so closing starts no process.
	t.Setenv("PATH", t.TempDir())
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	closed := &ssh.Transport{}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	host := &fstabHost{closed: closed}

	ctx, report := rollbackoutcome.Begin(f.ctx)
	res, err := f.e.RollbackTransaction(ctx, host, newer)
	if err != nil {
		t.Fatal(err)
	}
	if len(host.cmds) != 2 || !strings.Contains(host.cmds[0], "/etc/fstab") || !strings.HasPrefix(host.cmds[1], "findmnt ") {
		t.Fatalf("fixture: the handler did not restore fstab and then read back: %q", host.cmds)
	}
	if !strings.Contains(res.Detail, "fstab restored for /tmp but runtime not reconciled") || !strings.Contains(res.Detail, "transport is closed") {
		t.Fatalf("fixture: the handler did not return its running-state partial after the refusal: %q", res.Detail)
	}
	if !strings.HasPrefix(res.Detail, "the handler reported: mount_option_set: fstab restored for /tmp") || !strings.HasSuffix(res.Detail, "; a command of this rollback was refused before it was sent, so that report is not confirmed") {
		t.Errorf("the detail does not name the handler's report as not confirmed: %q", res.Detail)
	}
	steps := report.Steps()
	if len(steps) != 1 || steps[0].Class != rollbackoutcome.Failed {
		t.Fatalf("steps %+v, want one failed", steps)
	}
	if res.Success || res.PartialRestore {
		t.Errorf("the rollback reads success %v, partial %v: %+v", res.Success, res.PartialRestore, res)
	}
	if standing, err := f.s.RuntimeResidueStanding(f.ctx, newer.ID); err != nil || standing {
		t.Errorf("runtime residue recorded = %v (%v), want none", standing, err)
	}

	calls := f.handlers["fake_cap"].RollbackCalls
	_, err = f.e.RollbackTransaction(f.ctx, host, older)
	var ne *NewerTransactionError
	if !errors.As(err, &ne) || f.handlers["fake_cap"].RollbackCalls != calls {
		t.Errorf("the older rollback did not wait for the newer one: %v", err)
	}

	host.live = "rw,nodev,nosuid,relatime"
	res, err = f.e.RollbackTransaction(f.ctx, host, newer)
	if err != nil || !res.Success || h.RollbackCalls != 2 {
		t.Errorf("a retry of the newer rollback was refused or did not restore: %+v, %v", res, err)
	}
}
