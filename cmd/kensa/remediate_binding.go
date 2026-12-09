package main

import (
	"context"
	"fmt"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/internal/targetid"
	"github.com/Hanalyx/kensa/internal/transport/ssh"
)

// remediateNotStarted is what a refused agent-mode remediation binding
// leaves: no change and no agent.
const remediateNotStarted = "nothing was changed and the agent was not started"

// connectIdentity opens the read-only connection agent-mode remediation
// reads the target's identity over. Its own SocketTag keeps it apart from
// the agent's master connection and the transactions' connection.
var connectIdentity = func(ctx context.Context, hostCfg api.HostConfig) (api.Transport, error) {
	return ssh.Factory{SocketTag: "identity"}.Connect(ctx, hostCfg)
}

// bindRemediateAgent establishes, before the agent is copied or started,
// that a read-only connection like the transactions' and the agent's
// bootstrap connection reach one machine, and that new work on host is
// admitted on it. Each resolves the host name on its own. With an instance
// marker on that machine all three identity parts must match; without one,
// the machine-id and the complete SSH host-key digest must, which cannot
// tell apart machines made from one image. The admission check is the one
// each transaction makes, judged against that observation: retained
// deadman work, then unfinished transactions, with gate clearances. It
// refuses the whole run, rules that already pass included. Nothing is
// written on the target. It returns the observation the engine binds each
// PREPARE to (engine.WithTargetBinding).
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
	if observed.InstanceID != "" {
		err = checkAgentChannelFor(ctx, bootstrap, outcome, observed, remediateNotStarted)
	} else {
		err = checkAgentChannelByMachineFor(ctx, bootstrap, observed, remediateNotStarted)
	}
	if err != nil {
		return nil, err
	}
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		return nil, fmt.Errorf("agent mode: open store for the admission check: %w; %s", err, remediateNotStarted)
	}
	defer func() { _ = s.Close() }()
	if err := engine.New(engine.WithStore(s)).NewWorkRefusal(ctx, bootstrap, host, observed); err != nil {
		return nil, fmt.Errorf("agent mode: %w. This refuses the whole remediation, rules that already pass included, because the agent is bound before any rule is checked; %s; kensa check runs the checks without the agent", err, remediateNotStarted)
	}
	return observed, nil
}

// remediateNoAgentRoute is the way through a refused binding.
const remediateNoAgentRoute = "KENSA_NO_AGENT=1 runs the remediation without the agent, over the shell handlers, with no agent deadman leg"

// unboundRemediationTarget refuses, before the agent connection is read, a
// first observation the agent cannot be bound to: an identity read that
// failed, an instance marker that cannot be read, or, without a marker, a
// missing machine-id or an incomplete SSH host-key digest. Each refusal
// names host, the reason and the way through; nothing was changed.
func unboundRemediationTarget(host string, outcome targetid.Outcome, observed *api.TargetIdentity, perr error) error {
	var reason string
	switch {
	case outcome == targetid.MarkerUnreadable:
		reason = "its instance marker " + targetid.MarkerPath + " is present but cannot be read by this account (run it again with --sudo, or as the account that remediated)"
	case outcome != targetid.Observed || observed == nil:
		reason = "its identity could not be read (" + outcome.String() + errSuffix(perr) + ")"
	case observed.InstanceID == "" && (observed.MachineID == "" || observed.HostKeysSHA256 == "" || observed.HostKeysUnreadable):
		reason = "it has no instance marker yet, and its identity (" + targetid.Describe(observed) + ") lacks a machine-id or a complete SSH host-key digest"
	default:
		return nil
	}
	return fmt.Errorf("agent mode: target %s cannot be bound to one machine for the agent: %s; %s; %s", host, reason, remediateNotStarted, remediateNoAgentRoute)
}
