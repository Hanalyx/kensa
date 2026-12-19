package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/dispatcher"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/shellword"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/internal/targetid"
	"github.com/Hanalyx/kensa/internal/transport/ssh"
)

// checkAgentChannel refuses when the agent bootstrap connection reaches a
// different machine from the one this run observed, read-only, before it:
// the restoration connection's observation for recover, the precheck's for
// rollback. Each connection resolves the host name on its own, so the
// bootstrap connection is read again here. All three identity parts must be
// equal and the instance marker present on both sides. It runs before the
// agent is started, and on a refusal nothing was restored or started.
func checkAgentChannel(ctx context.Context, bootstrap api.Transport, outcome targetid.Outcome, observed *api.TargetIdentity) error {
	return checkAgentChannelFor(ctx, bootstrap, outcome, observed, restoreNotStarted)
}

// checkAgentChannelFor is checkAgentChannel with the run's consequence
// stated in each refusal.
func checkAgentChannelFor(ctx context.Context, bootstrap api.Transport, outcome targetid.Outcome, observed *api.TargetIdentity, done string) error {
	if outcome != targetid.Observed || observed == nil || observed.InstanceID == "" {
		hint := ""
		if outcome != targetid.Unknown {
			hint = "; KENSA_NO_AGENT=1 runs without the agent, over the shell handlers"
		}
		return fmt.Errorf("agent mode: the target's identity, read before the agent starts, is %s (%s), so the agent connection cannot be shown to reach the same machine; %s%s", identityState(outcome, observed), targetid.Describe(observed), done, hint)
	}
	bootOutcome, viaBootstrap, err := targetid.Probe(ctx, bootstrap, false)
	if bootOutcome != targetid.Observed {
		return fmt.Errorf("agent mode: the agent connection's target identity is %s (checked machine: %s); %s%s", bootOutcome, targetid.Describe(observed), done, errSuffix(err))
	}
	if !targetid.SameMachine(observed, viaBootstrap) {
		return fmt.Errorf("agent mode: the agent connection reached a different machine from the one whose identity was checked (checked: %s; agent connection: %s); %s", targetid.Describe(observed), targetid.Describe(viaBootstrap), done)
	}
	return nil
}

// checkAgentChannelByMachine binds the agent bootstrap connection, for a
// target that cannot hold Kensa's instance marker, to the observation read
// before it by the machine-id and a complete host-key digest: both must be
// present in that observation, and the bootstrap connection must read the
// same machine-id, the same complete digest and the same instance marker
// state. Machines from one image share these parts, so this binding cannot
// tell such machines apart.
func checkAgentChannelByMachine(ctx context.Context, bootstrap api.Transport, observed *api.TargetIdentity) error {
	return checkAgentChannelByMachineFor(ctx, bootstrap, observed, restoreNotStarted)
}

// checkAgentChannelByMachineFor is checkAgentChannelByMachine with the run's
// consequence stated in each refusal.
func checkAgentChannelByMachineFor(ctx context.Context, bootstrap api.Transport, observed *api.TargetIdentity, done string) error {
	if observed == nil || observed.MachineID == "" || observed.HostKeysSHA256 == "" || observed.HostKeysUnreadable {
		return fmt.Errorf("agent mode: this target cannot hold Kensa's instance marker, and its identity read before the agent starts (%s) lacks a machine-id or a complete SSH host-key digest, so the agent connection cannot be shown to reach the same machine; %s; KENSA_NO_AGENT=1 runs without the agent, over the shell handlers", targetid.Describe(observed), done)
	}
	bootOutcome, viaBootstrap, err := targetid.Probe(ctx, bootstrap, false)
	if bootOutcome != targetid.Observed || viaBootstrap == nil {
		return fmt.Errorf("agent mode: the agent connection's target identity is %s (checked machine: %s); %s%s", bootOutcome, targetid.Describe(observed), done, errSuffix(err))
	}
	if viaBootstrap.InstanceID != observed.InstanceID || viaBootstrap.MachineID != observed.MachineID ||
		viaBootstrap.HostKeysSHA256 != observed.HostKeysSHA256 || viaBootstrap.HostKeysUnreadable {
		return fmt.Errorf("agent mode: the agent connection reached a different machine from the one whose identity was checked (checked: %s; agent connection: %s); %s", targetid.Describe(observed), targetid.Describe(viaBootstrap), done)
	}
	return nil
}

// restoreNotStarted is what a refused recover or rollback agent binding
// leaves: no restoration ran and no agent started.
const restoreNotStarted = "nothing was restored and the agent was not started"

// openAgent starts the on-host agent over the bootstrap connection. It is the
// only caller of dispatcher.OpenAgent, and it supplies the binary to push:
// the one that is running (runningBinary) unless opts names one.
var openAgent = func(ctx context.Context, bootstrap api.Transport, host string, opts dispatcher.Options) (engine.AgentClient, func(), error) {
	if opts.LocalBinary == "" {
		bin, err := runningBinary()
		if err != nil {
			return nil, nil, err
		}
		opts.LocalBinary = bin
	}
	c, cleanup, err := dispatcher.OpenAgent(ctx, bootstrap, host, opts)
	if err != nil {
		return nil, nil, err
	}
	return c, cleanup, nil
}

// acceptedTarget is what an agent-mode run binds after a token accepted
// the target: the observation the agent connection must match, the token
// the engine is given, and whether Kensa wrote, or tried to write, its
// instance marker first.
type acceptedTarget struct {
	outcome  targetid.Outcome
	observed *api.TargetIdentity
	accept   string
	// written: the marker was written, and observed carries it.
	written bool
	// byMachine: the target cannot hold the marker; the agent connection
	// is bound by machine-id and host-key digest, and the token is kept.
	byMachine bool
	// malformed: the marker write found a marker that is not a valid
	// instance id, and left it unchanged.
	malformed bool
}

// markAcceptedTarget gives an unmarked target whose observation a token
// accepted an identity of its own before the agent binds to it. When
// accept is the token of txnID's refusal for that observation (Observed,
// no instance marker), it runs preWrite with the observation the write
// will produce, which refuses before anything is written; then it writes
// a new marker over tr, the connection whose observation the engine
// checks, and returns the marked observation with the token for it. A
// target that cannot hold the marker keeps the observation and the token,
// and is bound by machine. Any other case returns the input unchanged.
func markAcceptedTarget(ctx context.Context, tr api.Transport, txnID uuid.UUID, recorded *api.TargetIdentity, outcome targetid.Outcome, observed *api.TargetIdentity, accept string, preWrite func(wouldBe *api.TargetIdentity) error) (acceptedTarget, error) {
	in := acceptedTarget{outcome: outcome, observed: observed, accept: accept}
	if accept == "" || outcome != targetid.Observed || observed == nil || observed.InstanceID != "" {
		return in, nil
	}
	if refusal := targetid.Compare(txnID, recorded, outcome, observed); refusal == nil || refusal.Token == "" || refusal.Token != accept {
		return in, nil
	}
	newID := uuid.New()
	wouldBe := *observed
	wouldBe.InstanceID = newID.String()
	if err := preWrite(&wouldBe); err != nil {
		return in, err
	}
	marked, err := targetid.MarkAccepted(ctx, tr, observed, newID)
	if errors.Is(err, targetid.ErrCannotHoldMarker) {
		in.byMachine = true
		in.malformed = errors.Is(err, targetid.ErrMarkerMalformed)
		return in, nil
	}
	if err != nil {
		return in, fmt.Errorf("target identity: %w", err)
	}
	return acceptedTarget{outcome: targetid.Observed, observed: marked, accept: targetid.Token(txnID, recorded, marked), written: true}, nil
}

// bindAgent checks the agent bootstrap connection against the accepted
// target.
func (a acceptedTarget) bindAgent(ctx context.Context, bootstrap api.Transport) error {
	if a.byMachine {
		return checkAgentChannelByMachine(ctx, bootstrap, a.observed)
	}
	return checkAgentChannel(ctx, bootstrap, a.outcome, a.observed)
}

// note adds to an error after the marker write what that write left.
func (a acceptedTarget) note(err error) error {
	switch {
	case err == nil:
		return nil
	case a.written:
		// Named by the marked observation, not "this machine": a refusal
		// of another machine reached later would read as that one marked.
		return fmt.Errorf("%w; before this failure, Kensa wrote its instance marker %s with the value %s to the machine its first identity read reached (%s); this run marked no other machine", err, targetid.MarkerPath, a.observed.InstanceID, targetid.Describe(a.observed))
	case a.byMachine && a.malformed:
		return fmt.Errorf("%w; the file at the marker path %s on the machine its first identity read reached (%s) is present but does not hold a valid instance id, and Kensa left it unchanged", err, targetid.MarkerPath, targetid.Describe(a.observed))
	case a.byMachine:
		return fmt.Errorf("%w; the attempt to write Kensa's instance marker %s before this failure, on the machine its first identity read reached (%s), may have created it, its directory or a temporary %s/.instance-id.* file", err, targetid.MarkerPath, targetid.Describe(a.observed), targetid.MarkerDir)
	}
	return err
}

func identityState(outcome targetid.Outcome, observed *api.TargetIdentity) string {
	if outcome == targetid.Observed && (observed == nil || observed.InstanceID == "") {
		return "without an instance marker"
	}
	return outcome.String()
}

func errSuffix(err error) string {
	if err == nil {
		return ""
	}
	return ": " + err.Error()
}

// commandContext is what a printed command must repeat: the connection the
// operator used and a store path other than the default.
type commandContext struct {
	Host   api.HostConfig
	DBPath string
	// Acknowledge says the command being answered acknowledged quiescence,
	// so a recover command printed to accept a token repeats
	// --acknowledge-quiescence and acts as that command did.
	Acknowledge bool
	// AcceptUnrestorable is the --accept-unrestorable set of the rollback
	// --txn being answered, which the rollback command printed to accept a
	// token repeats, so the two acceptances do not drop each other.
	AcceptUnrestorable []uuid.UUID
	// AcceptKeptOutputs is the --accept-kept-outputs id of the rollback
	// --txn being answered, which the rollback command printed to accept a
	// token repeats, as it does AcceptUnrestorable.
	AcceptKeptOutputs uuid.UUID
}

// directSSH reports whether this run is in direct SSH mode
// (KENSA_NO_AGENT=1), with no on-host agent. In that mode an accepted token
// writes no instance marker; a run's PREPARE probe and a gate clearance still
// write one.
func directSSH() bool { return os.Getenv("KENSA_NO_AGENT") == "1" }

// directSSHLimits says what a restore over direct SSH does not give.
const directSSHLimits = "direct SSH restores without the agent: file writes are not crash-atomic, and a handler whose implementation needs the agent falls back to shell commands that are not exact inverses (an audit_rule_set rollback runs augenrules --load, which leaves /etc/audit/audit.rules.prev behind)"

// connectionCommand is "kensa [--db PATH] VERB --host HOST" followed by every
// non-secret connection flag the operator gave. A password or sudo password
// is never printed, so a command that used one needs it supplied again. In
// direct SSH mode it begins with KENSA_NO_AGENT=1, because a token it prints
// was computed for that mode.
func connectionCommand(verb string, cc commandContext) string {
	cmd := "kensa"
	if directSSH() {
		cmd = "KENSA_NO_AGENT=1 kensa"
	}
	if cc.DBPath != "" && cc.DBPath != defaultDBPath {
		cmd += " --db " + shellWord(cc.DBPath)
	}
	h := cc.Host
	cmd += " " + verb + " --host " + shellWord(h.Hostname)
	if h.Port != 0 && h.Port != 22 {
		cmd += fmt.Sprintf(" --port %d", h.Port)
	}
	if h.User != "" {
		cmd += " --user " + shellWord(h.User)
	}
	if h.KeyPath != "" {
		cmd += " --key " + shellWord(h.KeyPath)
	}
	if h.Sudo {
		cmd += " --sudo"
	}
	if h.StrictHostKeys {
		cmd += " --strict-host-keys"
	}
	return cmd
}

// targetCommand is the single-transaction command that accepts a refusal's
// token, with the operator's non-secret connection flags.
func targetCommand(verb string, cc commandContext, id uuid.UUID, token string) string {
	cmd := connectionCommand(verb, cc) + " --txn " + id.String()
	if cc.Acknowledge && verb == "recover" {
		cmd += " --acknowledge-quiescence"
	}
	cmd += " --accept-target " + token
	if verb == "rollback" && len(cc.AcceptUnrestorable) > 0 {
		cmd += " --accept-unrestorable=" + joinIDs(cc.AcceptUnrestorable)
	}
	if verb == "rollback" && cc.AcceptKeptOutputs != uuid.Nil {
		cmd += " --accept-kept-outputs=" + cc.AcceptKeptOutputs.String()
	}
	return cmd
}

// joinIDs is ids, sorted, joined with commas.
func joinIDs(ids []uuid.UUID) string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, id.String())
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// shellWord quotes s for a POSIX shell when it holds anything beyond a
// conservative set of safe characters.
func shellWord(s string) string { return shellword.Quote(s) }

// printTargetRefusal explains one target-identity refusal and, when a token
// is offered, the exact command that accepts it.
func printTargetRefusal(w io.Writer, tie *api.TargetIdentityError, verb string, cc commandContext) {
	printTargetRefusalWithoutCommand(w, tie)
	if tie.Token == "" {
		fmt.Fprintln(w, "    no override is available for this finding")
		return
	}
	fmt.Fprintln(w, "    if you have confirmed this is the machine the transaction changed, accept it for this transaction only:")
	fmt.Fprintf(w, "      %s\n", targetCommand(verb, cc, tie.TransactionID, tie.Token))
	if cc.Host.Password != "" || cc.Host.SudoPassword != "" {
		fmt.Fprintln(w, "    (passwords are not printed; supply them again as you did for this command)")
	}
}

// printTargetRefusalWithoutCommand states one refusal and both identities.
func printTargetRefusalWithoutCommand(w io.Writer, tie *api.TargetIdentityError) {
	fmt.Fprintf(w, "  %s %s: %s\n", tie.Class, tie.TransactionID, tie.Reason)
	fmt.Fprintf(w, "    recorded: %s\n    observed: %s\n", describeIdentity(tie.Recorded), describeIdentity(tie.Observed))
}

func describeIdentity(id *api.TargetIdentity) string {
	if id == nil {
		return "none"
	}
	keys := orNone(id.HostKeysSHA256)
	if id.HostKeysUnreadable {
		keys = "unreadable"
	}
	return "instance_id=" + orNone(id.InstanceID) + " machine_id=" + orNone(id.MachineID) + " host_keys_sha256=" + keys
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// rollbackPrecheck is the precheck's observation and its connection,
// which the caller closes.
type rollbackPrecheck struct {
	outcome  targetid.Outcome
	observed *api.TargetIdentity
	records  []*api.TransactionRecord
	tr       api.Transport
}

// precheckRollbackTargets reads each transaction's record and the target's
// identity, read-only, over one fresh connection, before any agent bootstrap
// or inverse. It refuses when any transaction fails the comparison; accept
// applies only when one transaction is checked. Refusals are printed with
// their single-transaction command. It returns the observation, which the
// agent connection must match before the agent starts. sessID names the
// session being rolled back, or is uuid.Nil.
func precheckRollbackTargets(ctx context.Context, dbPath string, hostCfg api.HostConfig, ids []uuid.UUID, accept string, sessID uuid.UUID) (targetid.Outcome, *api.TargetIdentity, error) {
	pc, err := precheckRollbackConn(ctx, dbPath, hostCfg, ids, accept, sessID)
	if pc.tr != nil {
		_ = pc.tr.Close()
	}
	return pc.outcome, pc.observed, err
}

// precheckRollbackConn is precheckRollbackTargets that also returns its
// records and its connection, open, for the caller to close; the
// connection is nil when it could not be set up.
func precheckRollbackConn(ctx context.Context, dbPath string, hostCfg api.HostConfig, ids []uuid.UUID, accept string, sessID uuid.UUID) (rollbackPrecheck, error) {
	pc := rollbackPrecheck{outcome: targetid.Unknown}
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		return pc, fmt.Errorf("open store: %w", err)
	}
	records := make([]*api.TransactionRecord, 0, len(ids))
	for _, id := range ids {
		rec, err := s.Get(ctx, id, api.WithoutEnvelope(), api.WithoutPreStates())
		if err != nil {
			_ = s.Close()
			return pc, err
		}
		records = append(records, rec)
	}
	if err := s.Close(); err != nil {
		return pc, err
	}
	pc.records = records
	tr, err := ssh.Factory{}.Connect(ctx, hostCfg)
	if err != nil {
		// The identity was never read: the connection could not be set up,
		// for a reason Connect names (sudo needing a password, a refused
		// key, an unreachable host). Report that reason, not a read that
		// failed on an unhealthy connection.
		return pc, fmt.Errorf("rollback refused: could not connect to read the target identity, so nothing was rolled back: %w", err)
	}
	pc.tr = tr
	outcome, observed, probeErr := targetid.Probe(ctx, tr, false)
	pc.outcome, pc.observed = outcome, observed
	cc := commandContext{Host: hostCfg, DBPath: dbPath}
	if sessID == uuid.Nil {
		// A single --txn: its printed command keeps the operator's
		// --accept-unrestorable. A session's commands do not take the
		// session's set: each transaction's own refusal names its own.
		cc.AcceptUnrestorable = api.AcceptedUnrestorable(ctx)
		cc.AcceptKeptOutputs, _ = engine.KeptOutputsAcceptedID(ctx)
	}
	refusals := make([]*api.TargetIdentityError, len(records))
	refused, tokenless := 0, 0
	for i, rec := range records {
		refusal := targetid.Compare(rec.ID, rec.TargetIdentity, outcome, observed)
		if refusal == nil {
			continue
		}
		if len(ids) == 1 && accept != "" && refusal.Token != "" && accept == refusal.Token {
			continue
		}
		if probeErr != nil {
			refusal.Reason += " (" + probeErr.Error() + ")"
		}
		if accept != "" {
			refusal.Reason += targetid.SuppliedTokenNote(refusal)
		}
		if len(ids) == 1 {
			printTargetRefusal(os.Stderr, refusal, "rollback", cc)
			return pc, refusal
		}
		refusals[i] = refusal
		refused++
		if refusal.Token == "" {
			tokenless++
		}
	}
	if refused == 0 {
		return pc, nil
	}
	// A session: each refusal is explained without its own command, and
	// the commands that roll the session back one transaction at a time
	// are listed, newest first. They are listed only when every refusal
	// offers a token: a transaction that offers none cannot be rolled
	// back on this machine, so neither can the session. On a machine
	// without an instance marker only the first is listed in agent mode:
	// running it can write the marker, which changes the observation the
	// other tokens accept, so the session is listed again after it.
	for _, refusal := range refusals {
		if refusal != nil {
			printTargetRefusalWithoutCommand(os.Stderr, refusal)
		}
	}
	if tokenless > 0 {
		return pc, fmt.Errorf("rollback refused: %d of %d transaction(s) in the session failed the target-identity check, so nothing was rolled back; %d of them offer no override, so the session cannot be rolled back on this machine", refused, len(ids), tokenless)
	}
	if outcome == targetid.NoIdentity && !directSSH() {
		// No marker can be written to a host that answers without an
		// identity, and the agent cannot be bound to it: in agent mode
		// every printed command would be refused before anything runs.
		return pc, fmt.Errorf("rollback refused: %d of %d transaction(s) in the session failed the target-identity check, so nothing was rolled back; this host answered the identity read without an identity, so Kensa cannot bind its on-host agent to it and lists no command for agent mode; run this command again with KENSA_NO_AGENT=1 to list the commands for direct SSH; %s", refused, len(ids), directSSHLimits)
	}
	// Only in agent mode does an accepted token write a marker, so only there
	// can a printed command change the other tokens.
	if outcome == targetid.Observed && observed != nil && observed.InstanceID == "" && !directSSH() {
		printSessionFirstCommand(os.Stderr, records, refusals, cc, sessID)
		return pc, fmt.Errorf("rollback refused: %d of %d transaction(s) in the session failed the target-identity check, so nothing was rolled back; once you have confirmed this is the machine they changed, run the command listed above, then the kensa rollback --start command after it again", refused, len(ids))
	}
	printSessionTxnCommands(os.Stderr, records, refusals, cc)
	return pc, fmt.Errorf("rollback refused: %d of %d transaction(s) in the session failed the target-identity check, so nothing was rolled back; once you have confirmed this is the machine they changed, run the commands listed above one at a time, in the order shown", refused, len(ids))
}

// sessionTxnCommand is the rollback --txn command of records[i], with the
// token of its refusal when it was refused.
func sessionTxnCommand(records []*api.TransactionRecord, refusals []*api.TargetIdentityError, cc commandContext, i int) string {
	if refusals[i] != nil {
		return targetCommand("rollback", cc, records[i].ID, refusals[i].Token)
	}
	return fmt.Sprintf("%s --txn %s", connectionCommand("rollback", cc), records[i].ID)
}

// printSessionTxnCommands lists one rollback --txn command per transaction
// of a refused session, carrying the token of each transaction that was
// refused, in the order of records: the order --start undoes the session
// in, newest first (see sessionRollbackPlan). Run in that order, no command
// is refused for a newer transaction of the session.
func printSessionTxnCommands(w io.Writer, records []*api.TransactionRecord, refusals []*api.TargetIdentityError, cc commandContext) {
	fmt.Fprintln(w, "  to roll back this session one transaction at a time, newest first; each token accepts this observation for its one transaction only:")
	for i := range records {
		fmt.Fprintf(w, "      %s\n", sessionTxnCommand(records, refusals, cc, i))
	}
	if cc.Host.Password != "" || cc.Host.SudoPassword != "" {
		fmt.Fprintln(w, "    (passwords are not printed; supply them again as you did for this command)")
	}
}

// printSessionFirstCommand is printSessionTxnCommands for a machine without
// an instance marker: only the first transaction's command, the newest,
// then the --start command that lists the rest again.
func printSessionFirstCommand(w io.Writer, records []*api.TransactionRecord, refusals []*api.TargetIdentityError, cc commandContext, sessID uuid.UUID) {
	fmt.Fprintln(w, "  to roll back this session one transaction at a time, newest first, run the newest transaction's command; its token accepts this observation for that one transaction only:")
	fmt.Fprintf(w, "      %s\n", sessionTxnCommand(records, refusals, cc, 0))
	fmt.Fprintln(w, "  this machine has no Kensa instance marker; in agent mode that command can write Kensa's instance marker first, which changes the tokens of the others (a machine that cannot hold the marker keeps them); after it, list the rest of the session again with:")
	fmt.Fprintf(w, "      %s\n", connectionCommand("rollback --start "+sessID.String(), cc))
	if cc.Host.Password != "" || cc.Host.SudoPassword != "" {
		fmt.Fprintln(w, "    (passwords are not printed; supply them again as you did for this command)")
	}
}
