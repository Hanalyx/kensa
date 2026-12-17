package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/detect"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/internal/targetid"
	"github.com/Hanalyx/kensa/internal/transport/ssh"
)

// remediateNotStarted is what a refused agent-mode remediation binding
// leaves before any marker write: no change and no agent.
const remediateNotStarted = "nothing was changed and the agent was not started"

// remediateAfterMark is what a binding refused after it wrote Kensa's
// instance marker leaves: the marker is Kensa's own bookkeeping file, not
// host state, and nothing outside its directory changed.
const remediateAfterMark = "nothing on the host was changed outside Kensa's own directory " + targetid.MarkerDir + ": only Kensa's instance marker (" + targetid.MarkerPath + "), the directory itself if it was missing, and, if the write was cut off, a temporary " + targetid.MarkerDir + "/.instance-id.* file; the agent was not started"

// connectIdentity opens the connection agent-mode remediation reads the
// target's identity over, and writes Kensa's instance marker over when the
// target has none. It has its own master, as every Connect does, apart from
// the agent's and the transactions' connections; the tag labels the socket.
var connectIdentity = func(ctx context.Context, hostCfg api.HostConfig) (api.Transport, error) {
	return ssh.Factory{SocketTag: "identity"}.Connect(ctx, hostCfg)
}

// detectRemediationTarget runs the capability and OS reads that gate
// remediation. bindRemediateAgent runs it on the identity connection, and
// both reads must answer there before the marker write or any agent setup.
// Its results are not kept: the run detects again on its own connection
// after setup, and a lost answer there is not covered by this check.
func detectRemediationTarget(ctx context.Context, transport api.Transport) error {
	if _, err := detect.Detect(ctx, transport); err != nil {
		return fmt.Errorf("detect capabilities: %w", err)
	}
	if _, err := detect.DetectOS(ctx, transport); err != nil {
		return fmt.Errorf("detect the OS: %w", err)
	}
	return nil
}

// Test seam. Production always uses detectRemediationTarget.
var detectBeforeAgent = detectRemediationTarget

// bindRemediateAgent establishes, before the agent is copied or started,
// that a connection like the transactions' and the agent's bootstrap
// connection reach one machine, that capability and OS detection complete
// before any marker or agent setup, and that new work on host is admitted
// on it. Each resolves the host name on its own. A target with no instance
// marker is marked first, by the write the first PREPARE would make (only
// when absent, never replacing a marker, read back); a write that fails
// refuses, with no unmarked binding. All three identity parts must then
// match over the agent's connection, so two machines made from one image,
// each with its own marker, are told apart. The admission check is the one
// each transaction makes, judged against that observation: retained
// deadman work, then unfinished transactions, with gate clearances. It
// refuses the whole run, rules that already pass included. The marker is
// the only thing it may write on the target. It returns the observation the
// engine binds each PREPARE to (engine.WithTargetBinding).
func bindRemediateAgent(ctx context.Context, dbPath string, hostCfg api.HostConfig, host string, bootstrap api.Transport) (*api.TargetIdentity, error) {
	idConn, err := connectIdentity(ctx, hostCfg)
	if err != nil {
		return nil, fmt.Errorf("agent mode: connect to host to read its identity: %w; %s", err, remediateNotStarted)
	}
	defer func() { _ = idConn.Close() }()
	outcome, observed, perr := targetid.Probe(ctx, idConn, false)
	if err := unboundRemediationTarget(host, outcome, observed, perr); err != nil {
		return nil, err
	}
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		return nil, fmt.Errorf("agent mode: open store for the admission check: %w; %s", err, remediateNotStarted)
	}
	defer func() { _ = s.Close() }()
	admit := func(observed *api.TargetIdentity, done string) error {
		if err := engine.New(engine.WithStore(s), engine.WithStorePath(printedStorePath(dbPath))).NewWorkRefusal(ctx, bootstrap, host, hostCfg.HostUUID, observed); err != nil {
			return fmt.Errorf("agent mode: %w. This refuses the whole remediation, rules that already pass included, because the agent is bound before any rule is checked; %s; kensa check runs the checks without the agent", err, done)
		}
		return nil
	}
	done := remediateNotStarted
	detected := false
	if observed.InstanceID == "" {
		// A refusal the store alone decides comes before the marker write,
		// so a host with unfinished or retained work is refused with
		// nothing written. A gate clearance admits only a marked machine,
		// so the unmarked observation loses nothing here.
		if err := admit(observed, remediateNotStarted); err != nil {
			return nil, err
		}
		if err := detectBeforeAgent(ctx, idConn); err != nil {
			return nil, fmt.Errorf("agent mode: detect target before agent setup: %w; no rule was checked or changed; %s", err, remediateNotStarted)
		}
		detected = true
		// Mark first, then bind: the write the first PREPARE makes, made
		// now, so the agent is bound by all three parts. A write that fails
		// refuses; there is no unmarked binding.
		marked, merr := targetid.MarkWith(ctx, idConn, observed, uuid.New(), "; the write may have created "+targetid.MarkerPath+", its directory "+targetid.MarkerDir+" and a temporary "+targetid.MarkerDir+"/.instance-id.* file")
		if errors.Is(merr, targetid.ErrMarkerMalformed) {
			return nil, fmt.Errorf("agent mode: target %s cannot be bound to one machine for the agent: %v; once you have checked it is not another tool's file, remove it by hand, or, if it is this machine's own damaged Kensa marker, write back the instance id its earlier transactions recorded (kensa history --txn shows it for a transaction with an outcome), because a new id makes those transactions a marker mismatch that can no longer be rolled back or recovered; or %s; %s", host, merr, remediateNoAgentRoute, remediateNotStarted)
		}
		if merr != nil {
			// Privilege helps only when the target could not hold the
			// marker; another writer's marker, a changed machine, or an
			// unconfirmed write are not fixed by --sudo.
			next := "run it again; if it names a machine-id or SSH host-key change, find out what changed on the target first"
			if errors.Is(merr, targetid.ErrCannotHoldMarker) {
				next = "if the write was denied, run it again with --sudo, or as root"
			}
			return nil, fmt.Errorf("agent mode: target %s cannot be bound to one machine for the agent: Kensa could not write and read back its instance marker %s, which binds the agent to one machine (%v); %s; %s; %s", host, targetid.MarkerPath, merr, next, remediateAfterMark, remediateNoAgentRoute)
		}
		observed, done = marked, remediateAfterMark
	}
	if err := checkAgentChannelFor(ctx, bootstrap, targetid.Observed, observed, done); err != nil {
		return nil, err
	}
	if err := admit(observed, done); err != nil {
		return nil, err
	}
	if !detected {
		if err := detectBeforeAgent(ctx, idConn); err != nil {
			return nil, fmt.Errorf("agent mode: detect target before agent setup: %w; no rule was checked or changed; %s", err, remediateNotStarted)
		}
	}
	return observed, nil
}

// remediateNoAgentRoute is the way through a refused binding.
const remediateNoAgentRoute = "KENSA_NO_AGENT=1 runs the remediation without the agent, over the shell handlers, with no agent deadman leg"

// unboundRemediationTarget refuses, before any marker write and before the
// agent connection is read, a first observation the agent cannot be bound
// to: an identity read that failed, or an instance marker that cannot be
// read. Each refusal names host, the reason and the way through; nothing
// was changed.
func unboundRemediationTarget(host string, outcome targetid.Outcome, observed *api.TargetIdentity, perr error) error {
	var reason string
	switch {
	case outcome == targetid.MarkerUnreadable:
		reason = "its instance marker " + targetid.MarkerPath + " is present but cannot be read by this account (run it again with --sudo, or as the account that remediated)"
	case outcome != targetid.Observed || observed == nil:
		reason = "its identity could not be read (" + outcome.String() + errSuffix(perr) + ")"
	default:
		return nil
	}
	return fmt.Errorf("agent mode: target %s cannot be bound to one machine for the agent: %s; %s; %s", host, reason, remediateNotStarted, remediateNoAgentRoute)
}
