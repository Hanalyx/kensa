//go:build linux

package systemd

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/agent/ownedexec"
)

func ownedFixture(t *testing.T, script string) func(context.Context) (*Response, error) {
	t.Helper()
	t.Cleanup(withEUID(0)) // exercise direct argv without invoking sudo
	notice, err := ownedexec.Probe()
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("KENSA_OWNED_LIVE_NO_PIDFD") == "1" && !strings.Contains(notice, "subreaper fallback") {
		t.Fatalf("expected subreaper fallback, got %q", notice)
	}
	// Pass a fixed script as a single argument. This works with noexec
	// temporary storage and exercises the real launcher without sudo.
	return func(ctx context.Context) (*Response, error) {
		return NewWithPath("/bin/sh").invoke(ctx, "-c", script)
	}
}

const helperOK = `echo '{"schema_version":1,"helper_version":"dev","op":"enable","unit":"x.service","success":true}'`
const helperFailed = `echo '{"schema_version":1,"helper_version":"dev","op":"enable","unit":"x.service","success":false,"error":{"code":"refused"}}'; exit 1`

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnedHelperProtocol(t *testing.T) {
	ctx := ownedexec.Context(t.Context())
	call := ownedFixture(t, helperOK)
	r, err := call(ctx)
	if err != nil || !r.Success {
		t.Fatalf("argv or response changed: %v %v", r, err)
	}
	if _, err := ownedFixture(t, helperFailed)(ctx); !errors.Is(err, ErrHelperFailed) {
		t.Fatalf("lost structured exit: %v", err)
	}
	// A malformed-output error also echoes the script, including "exit 2".
	const usage = "systemd: helper rejected invocation (exit 2): "
	if _, err := ownedFixture(t, "exit 2")(ctx); err == nil || err.Error() != usage ||
		errors.Is(err, ErrHelperOutputMalformed) || errors.Is(err, ErrHelperUnavailable) {
		t.Fatalf("lost usage exit: %v", err)
	}
	var exit *exec.ExitError
	if _, err := ownedFixture(t, helperOK+"; kill -KILL $$")(ctx); !errors.As(err, &exit) || exit.Exited() || errors.Is(err, ErrHelperUnavailable) {
		t.Fatalf("signaled helper accepted as an ordinary exit: %v", err)
	}
	if _, err := NewWithPath(filepath.Join(t.TempDir(), "absent")).Enable(ctx, "x.service"); !errors.Is(err, ErrHelperUnavailable) || !errors.Is(err, ErrHelperNotFound) {
		t.Fatalf("missing helper fallback: %v", err)
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnedHelperQueue(t *testing.T) {
	call := ownedFixture(t, helperOK)
	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, _, err := ownedexec.RunRecovery(t.Context(), 0, func() { close(started); <-release }, nil, "/bin/true")
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("slot holder failed: %v", err)
	case <-started:
	}
	defer func() {
		close(release)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	ctx, cancel := context.WithTimeout(ownedexec.Context(t.Context()), 200*time.Millisecond)
	defer cancel()
	if _, err := call(ctx); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrHelperUnavailable) {
		t.Fatalf("bypassed owned queue or permitted fallback: %v", err)
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnedHelperCancellation(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "started")
	t.Setenv("HELPER_READY", marker)
	call := ownedFixture(t, `sleep 10 &
echo ready > "$HELPER_READY"
wait`)
	ctx, cancel := context.WithCancel(ownedexec.Context(t.Context()))
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := call(ctx); done <- err }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("helper failed to start: %v", err)
		case <-time.After(5 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("helper never ready: %v", <-done)
		}
	}
	cancel()
	start := time.Now()
	err := <-done
	if time.Since(start) > 5*time.Second || !errors.Is(err, context.Canceled) || errors.Is(err, ErrHelperUnavailable) {
		t.Fatalf("lost cancellation or failed to stop tree: %v", err)
	}
}

// @spec agent-stdio-subcommand
// @ac AC-13
func TestOwnedHelperWaitFailure(t *testing.T) {
	// The adopted child holds the output pipe, exits unsuccessfully,
	// and must not disappear behind the helper's ordinary exit 1.
	call := ownedFixture(t, "(sleep 0.1; exit 7) &\n"+helperFailed)
	_, err := call(ownedexec.Context(t.Context()))
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(err.Error(), "adopted command descendant") || errors.Is(err, ErrHelperUnavailable) || errors.Is(err, ErrHelperFailed) {
		t.Fatalf("lost wait accounting: %v", err)
	}
}
