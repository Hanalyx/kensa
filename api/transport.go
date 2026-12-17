package api

import (
	"context"
	"io/fs"
	"time"
)

// NOTE: The AtomicTransport capability interface previously
// lived here. It has been moved to
// `internal/agent/fsatomic` as `fsatomic.Transport` —
// atomicity is an agent-side capability and OpenWatch (the
// primary external `api.Transport` implementer) is not
// expected to provide it. See the package doc at
// `internal/agent/fsatomic/transport.go` for the rationale.

// Transport is the abstraction over how the engine reaches a target host.
//
// The primary implementation (internal/transport/ssh) wraps the system
// OpenSSH client with ControlMaster multiplexing. Reasons for using the
// system binary rather than a Go SSH library: FIPS via RHEL's certified
// OpenSSH, ~/.ssh/config support, system crypto-policy compliance, and
// a smaller supply chain.
//
// Kensa also ships a local implementation, which the agent uses to run
// commands on its own host. An embedder may supply its own.
//
// Every command of one transaction, a checked rollback or a recovery must
// reach the machine the first command reached. An implementation must not
// open a new connection to the host's name or address during that work
// after its connection is lost, because the name may now reach another
// machine; it must fail that call instead.
//
// A call that did not run, or whose answer was lost, must return a non-nil
// Go error. Kensa reads every returned CommandResult as the remote
// command's own answer, whatever its exit code, so a lost connection
// reported as an exit code (such as 255) instead of an error can make a
// check pass or fail on it.
//
// A Go error from Run, or neither a result nor an error, is no answer. A
// capability probe or the /etc/os-release read that gets no answer stops
// the run: a scan reports every rule ERROR and a remediate changes nothing.
// A single check that gets no answer reports ERROR, and its evidence
// records the command with exit code -1. The /etc/os-release read is the
// exception to reading a result as the answer: a nonzero exit there is an
// error, and only an exit-0 answer that the file is absent, or a file with
// no ID line or an empty one, turns off the platform gate.
//
// Three decisions act only on Kensa's internal no-answer error, which an
// embedder's transport cannot return; Kensa uses it itself for a call that
// returned neither a result nor an error, and the OpenSSH transport returns
// it (below). A remediate pre-check that gets an embedder's Go error is read
// as a failing check, and the rule is applied. A composite check with a
// child that gets one, beside a child that failed cleanly, reports FAIL. A
// post-apply re-check that gets one commits the change unverified and
// cancels the deadman. With the no-answer error instead, the pre-check
// applies nothing for the rule, the composite check reports the error, and
// the re-check does not commit: the inline rollback runs, and a deadman with
// a durable leg is kept.
//
// The OpenSSH transport meets both requirements: it forbids a client of its
// ControlMaster to connect on its own, and it returns ssh's exit code of
// 255, a signal or a missing client result as an error that wraps the
// no-answer error. A closed transport or a failure to start ssh means
// the command was never sent. A missing status after startup leaves
// completion unknown.
type Transport interface {
	// Run executes a command on the target host and returns the
	// outcome. When the transport is configured with sudo enabled,
	// the command is wrapped in `sudo -n sh -c`.
	Run(ctx context.Context, cmd string) (*CommandResult, error)

	// Put uploads a local file to remotePath on the target host with
	// the specified mode.
	Put(ctx context.Context, localPath, remotePath string, mode fs.FileMode) error

	// Get downloads a file at remotePath on the target host to
	// localPath.
	Get(ctx context.Context, remotePath, localPath string) error

	// ControlChannelSensitive reports whether this transport considers
	// itself at risk of being disrupted by the in-flight change. The
	// deadman-timer subsystem sets this to true when a transaction
	// includes mechanisms that affect SSH, networking, PAM, or
	// firewall state.
	ControlChannelSensitive() bool

	// Close releases transport resources. For SSH, check the returned
	// error before assuming the master stopped and its socket and
	// directory were removed. A replacement socket belongs to its owner.
	Close() error
}

// CommandResult is the structured outcome of [Transport.Run].
type CommandResult struct {
	// ExitCode is the command's exit status. Zero means success.
	ExitCode int
	// Stdout is the captured standard output, with the trailing
	// newline removed.
	Stdout string
	// Stderr is the captured standard error, with the trailing
	// newline removed.
	Stderr string
	// Duration is the wall-clock time the command took on the host.
	Duration time.Duration
}

// OK reports whether the command exited successfully (exit code zero).
func (r *CommandResult) OK() bool { return r.ExitCode == 0 }
