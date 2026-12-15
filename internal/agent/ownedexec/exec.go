// Package ownedexec retains the lifetime of commands started by the agent.
// It is an in-process wait boundary, not a separate supervisor. Unknown
// descendants keep the boundary unresolved; they never authorize continuation.
package ownedexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"time"

	"github.com/Hanalyx/kensa/internal/agent/diagnostic"
)

type contextKey struct{}

// Context marks handler execution that belongs to the agent lifecycle.
func Context(ctx context.Context) context.Context { return context.WithValue(ctx, contextKey{}, true) }

// IsOwned reports whether local commands must participate in lifecycle joins.
func IsOwned(ctx context.Context) bool { return ctx.Value(contextKey{}) == true }

var execution = make(chan struct{}, 1)

func acquire(ctx context.Context, waiting func()) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case execution <- struct{}{}:
	default:
		if waiting != nil {
			waiting()
		}
		select {
		case execution <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		<-execution
		return err
	}
	return nil
}
func release() { <-execution }

type mode int

const (
	modeUnset mode = iota
	modePidfd
	modeSubreaper
)

var (
	probeOnce   sync.Once
	probed      mode
	probeNotice string
	probeErr    error
)

// Probe selects the process-ownership mode once per agent process. It reads
// kernel facts only; Prepare sets the subreaper bit when work is admitted. The
// notice is non-empty only when the agent runs in the subreaper fallback.
func Probe() (string, error) {
	probeOnce.Do(func() { probed, probeNotice, probeErr = selectMode() })
	return probeNotice, probeErr
}

// ownership is the mode Probe selected, or modeUnset before a successful Probe.
func ownership() mode {
	if _, err := Probe(); err != nil {
		return modeUnset
	}
	return probed
}

// refusal names the cause and the direct-SSH escape. Agent mode refuses
// before admitting work when it cannot bind signals to process identity.
func refusal(cause error) error {
	return fmt.Errorf("ownedexec: process ownership unavailable (%w); rerun with KENSA_NO_AGENT=1 to use direct SSH", cause)
}

var initialize sync.Once
var initializeErr error

// Prepare enables accounting before an operation can admit mutation or recovery.
func Prepare() error {
	initialize.Do(func() { initializeErr = prepare() })
	return initializeErr
}

// Quiesce waits for all agent-owned children, including adopted descendants.
// A returned handler or parent shell is not a quiescence proof.
// Callers must exclude native exec.Cmd waits not owned by this package. The
// agent dispatcher retains Capture until those waits join; direct concurrent
// calls with untracked children are not supported by this process-wide reaper.
func Quiesce() error {
	if err := acquire(context.Background(), nil); err != nil {
		return err
	}
	defer release()
	if err := Prepare(); err != nil {
		return err
	}
	return quiesce()
}

// StartError identifies a failed Cmd.Start. Only this failure allows an
// unavailable helper to be replaced by a different command. Accounting and
// cancellation errors must not trigger another attempt at the mutation.
type StartError struct{ Err error }

func (e *StartError) Error() string { return e.Err.Error() }
func (e *StartError) Unwrap() error { return e.Err }

// Run executes one command, and does not return until its owned work settles.
// Commands share this boundary so a timed-out predecessor cannot overlap the
// next command. Cancellation signals only identity-bound known descendants;
// unknown adopted work is joined rather than guessed at or silently abandoned.
func Run(ctx context.Context, name string, args ...string) (string, string, error) {
	return run(ctx, 0, nil, nil, name, args...)
}

// RunRecovery excludes queue/quiescence time from the unchanged execution
// budget. Started runs only after successful Start; Waiting observes a held
// execution slot without owning it. The helper invokes callbacks without holding a lifecycle lock.
func RunRecovery(ctx context.Context, budget time.Duration, started, waiting func(), name string, args ...string) (string, string, error) {
	return run(ctx, budget, started, waiting, name, args...)
}

func run(ctx context.Context, budget time.Duration, started, waiting func(), name string, args ...string) (string, string, error) {
	if err := acquire(ctx, waiting); err != nil {
		return "", "", err
	}
	defer release()
	if err := Prepare(); err != nil {
		return "", "", err
	}
	if err := quiesce(); err != nil {
		return "", "", err
	}
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	if budget > 0 {
		executionCtx, cancel := context.WithTimeout(ctx, budget)
		defer cancel()
		ctx = executionCtx
	}
	cmd := exec.Command(name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		return "", "", &StartError{Err: err}
	}
	if started != nil {
		started()
	}
	root, err := bindRoot(cmd.Process)
	if err != nil {
		// Start succeeded, so an accounting failure cannot release ownership.
		diagnostic.Println("kensa agent: unresolved command identity; joining owned work")
		waitErr := cmd.Wait()
		return stdout.String(), stderr.String(), errors.Join(err, waitErr, quiesce())
	}
	defer root.close()
	waitErr, stopErr := root.wait(ctx, cmd)
	joinErr := quiesce()
	if ctx.Err() == nil && stopErr == nil && joinErr == nil {
		// Preserve ordinary command exit status separately from ownership failure.
		return stdout.String(), stderr.String(), waitErr
	}
	return stdout.String(), stderr.String(), errors.Join(waitErr, ctx.Err(), stopErr, joinErr)
}

// wait returns command status separately from ownership errors.
func (p *process) wait(ctx context.Context, cmd *exec.Cmd) (error, error) {
	finished := make(chan error, 1)
	if ownership() == modePidfd {
		// A concurrent reap cannot redirect a pidfd signal.
		go func() { finished <- cmd.Wait() }()
		// Cmd.Wait includes copying output. Check the original pidfd for
		// root exit without consuming status or starting another waiter.
		// Keep cancellation active even after the diagnostic fires.
		check := time.NewTicker(100 * time.Millisecond)
		defer check.Stop()
		var warning <-chan time.Time
		var uncertainSince time.Time
		for {
			select {
			case err := <-finished:
				return err, nil
			case <-ctx.Done():
				stopErr := p.stopTree()
				if warning == nil {
					warning = time.After(time.Second)
				}
				return joinCommand(finished, warning), stopErr
			case now := <-check.C:
				exited, known := p.rootExited()
				switch {
				case exited:
					check.Stop()
					warning = time.After(time.Second)
				case known:
					uncertainSince = time.Time{}
				case uncertainSince.IsZero():
					// Retry interruptions and other poll faults on the next
					// tick without blocking cancellation or assuming exit.
					uncertainSince = now
				case now.Sub(uncertainSince) >= time.Second:
					check.Stop()
					diagnostic.Println("kensa agent: UNRESOLVED pidfd observation; retaining lifetime until joined")
				}
			case <-warning:
				warnUnresolvedJoin()
			}
		}
	}

	// A numeric root signal requires exclusive ownership of the reap.
	// Only the non-reaping observer may overlap cancellation.
	observed := make(chan error, 1)
	go func() { observed <- p.observeExit() }()
	var stopErr error
	var warning <-chan time.Time
	select {
	case stopErr = <-observed:
		warning = time.After(time.Second)
	case <-ctx.Done():
		stopErr = p.stopTree()
		// A failed signal can leave the root alive and the observer
		// blocked. Wait for it before allowing Cmd.Wait to reap.
		warning = time.After(time.Second)
		stopErr = errors.Join(stopErr, joinCommand(observed, warning))
	}

	// No signals from here on, even if observation failed or a descendant
	// retains an output pipe after root exit. Keep the slot through EOF.
	go func() { finished <- cmd.Wait() }()
	return joinCommand(finished, warning), stopErr
}

func warnUnresolvedJoin() {
	diagnostic.Println("kensa agent: UNRESOLVED command or output pipe; retaining lifetime until joined")
}

// Use the same one-shot timer through observation and output EOF. Once
// consumed, the timer channel stays silent for the rest of the join.
func joinCommand(finished <-chan error, warning <-chan time.Time) error {
	select {
	case err := <-finished:
		return err
	case <-warning:
		warnUnresolvedJoin()
		return <-finished
	}
}

func quiesce() error {
	return quiesceWith(reapChildren)
}

// A broken proc mount may keep polling alive indefinitely. Keep the first
// and most recent error of each kind without growing a chain on every poll.
type failureHistory struct {
	first, latest error
}

func (h *failureHistory) record(err error) {
	if h.first == nil {
		h.first = err
	} else {
		h.latest = err
	}
}

func quiesceWith(scan func(*failureHistory) (bool, bool, error)) error {
	warned := false
	// A reaped status cannot be recovered on a later scan. Keep it
	// independently of errors reading proc or waiting for other children.
	var children, scans failureHistory
	for {
		pending, live, err := scan(&children)
		if err != nil {
			scans.record(err)
		} else if !pending {
			return errors.Join(children.first, children.latest, scans.first, scans.latest)
		}
		// Warn only for a child still running or a scan that could not
		// finish, not for a scan that merely reaped an exited child.
		if live && !warned {
			diagnostic.Println("kensa agent: UNRESOLVED owned child/wait; retaining lifetime until quiescent")
			warned = true
		}
		time.Sleep(10 * time.Millisecond)
	}
}
