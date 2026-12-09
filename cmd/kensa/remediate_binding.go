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
	switch {
	case outcome == targetid.Observed && observed != nil && observed.InstanceID != "":
		err = checkAgentChannelFor(ctx, bootstrap, outcome, observed, remediateNotStarted)
	case outcome == targetid.Observed && observed != nil:
		err = checkAgentChannelByMachineFor(ctx, bootstrap, observed, remediateNotStarted)
	default:
		err = checkAgentChannelFor(ctx, bootstrap, outcome, observed, remediateNotStarted)
		if perr != nil {
			err = fmt.Errorf("%w (%v)", err, perr)
		}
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
