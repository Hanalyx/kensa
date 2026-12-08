package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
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
	if outcome != targetid.Observed || observed == nil || observed.InstanceID == "" {
		hint := ""
		if outcome != targetid.Unknown {
			hint = "; KENSA_NO_AGENT=1 runs without the agent, over the shell handlers"
		}
		return fmt.Errorf("agent mode: the target's identity, read before the agent starts, is %s (%s), so the agent connection cannot be shown to reach the same machine; nothing was restored and the agent was not started%s", identityState(outcome, observed), targetid.Describe(observed), hint)
	}
	bootOutcome, viaBootstrap, err := targetid.Probe(ctx, bootstrap, false)
	if bootOutcome != targetid.Observed {
		return fmt.Errorf("agent mode: the agent connection's target identity is %s (checked machine: %s); nothing was restored and the agent was not started%s", bootOutcome, targetid.Describe(observed), errSuffix(err))
	}
	if !targetid.SameMachine(observed, viaBootstrap) {
		return fmt.Errorf("agent mode: the agent connection reached a different machine from the one whose identity was checked (checked: %s; agent connection: %s); nothing was restored and the agent was not started", targetid.Describe(observed), targetid.Describe(viaBootstrap))
	}
	return nil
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
}

// connectionCommand is "kensa [--db PATH] VERB --host HOST" followed by every
// non-secret connection flag the operator gave. A password or sudo password
// is never printed, so a command that used one needs it supplied again.
func connectionCommand(verb string, cc commandContext) string {
	cmd := "kensa"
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
	return cmd + " --accept-target " + token
}

// shellWord quotes s for a POSIX shell when it holds anything beyond a
// conservative set of safe characters.
func shellWord(s string) string {
	safe := s != ""
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("@%+=:,./_-", r)) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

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

// precheckRollbackTargets reads each transaction's record and the target's
// identity, read-only, over one fresh connection, before any agent bootstrap
// or inverse. It refuses when any transaction fails the comparison; accept
// applies only when one transaction is checked. Refusals are printed with
// their single-transaction command. It returns the observation, which the
// agent connection must match before the agent starts.
func precheckRollbackTargets(ctx context.Context, dbPath string, hostCfg api.HostConfig, ids []uuid.UUID, accept string) (targetid.Outcome, *api.TargetIdentity, error) {
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		return targetid.Unknown, nil, fmt.Errorf("open store: %w", err)
	}
	records := make([]*api.TransactionRecord, 0, len(ids))
	for _, id := range ids {
		rec, err := s.Get(ctx, id, api.WithoutEnvelope(), api.WithoutPreStates())
		if err != nil {
			_ = s.Close()
			return targetid.Unknown, nil, err
		}
		records = append(records, rec)
	}
	if err := s.Close(); err != nil {
		return targetid.Unknown, nil, err
	}
	tr, err := ssh.Factory{}.Connect(ctx, hostCfg)
	if err != nil {
		// The identity was never read: the connection could not be set up,
		// for a reason Connect names (sudo needing a password, a refused
		// key, an unreachable host). Report that reason, not a read that
		// failed on an unhealthy connection.
		return targetid.Unknown, nil, fmt.Errorf("rollback refused: could not connect to read the target identity, so nothing was rolled back: %w", err)
	}
	defer func() { _ = tr.Close() }()
	outcome, observed, probeErr := targetid.Probe(ctx, tr, false)
	cc := commandContext{Host: hostCfg, DBPath: dbPath}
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
			return outcome, observed, refusal
		}
		refusals[i] = refusal
		refused++
		if refusal.Token == "" {
			tokenless++
		}
	}
	if refused == 0 {
		return outcome, observed, nil
	}
	// A session: each refusal is explained without its own command, and
	// the commands that roll the session back one transaction at a time
	// are listed together, newest first, because a newer transaction's
	// inverse runs before an older one's. They are listed only when every
	// refusal offers a token: a transaction that offers none cannot be
	// rolled back on this machine, so neither can the session.
	for _, refusal := range refusals {
		if refusal != nil {
			printTargetRefusalWithoutCommand(os.Stderr, refusal)
		}
	}
	if tokenless > 0 {
		return outcome, observed, fmt.Errorf("rollback refused: %d of %d transaction(s) in the session failed the target-identity check, so nothing was rolled back; %d of them offer no override, so the session cannot be rolled back on this machine", refused, len(ids), tokenless)
	}
	printSessionTxnCommands(os.Stderr, records, refusals, cc)
	return outcome, observed, fmt.Errorf("rollback refused: %d of %d transaction(s) in the session failed the target-identity check, so nothing was rolled back; once you have confirmed this is the machine they changed, run the commands listed above one at a time, in the order shown", refused, len(ids))
}

// printSessionTxnCommands lists one rollback --txn command per transaction
// of a refused session, newest first, carrying the token of each
// transaction that was refused.
func printSessionTxnCommands(w io.Writer, records []*api.TransactionRecord, refusals []*api.TargetIdentityError, cc commandContext) {
	order := make([]int, len(records))
	for i := range order {
		order[i] = len(records) - 1 - i
	}
	sort.SliceStable(order, func(a, b int) bool {
		return records[order[a]].StartedAt.After(records[order[b]].StartedAt)
	})
	fmt.Fprintln(w, "  to roll back this session one transaction at a time, newest first; each token accepts this observation for its one transaction only:")
	for _, i := range order {
		if refusals[i] != nil {
			fmt.Fprintf(w, "      %s\n", targetCommand("rollback", cc, records[i].ID, refusals[i].Token))
		} else {
			fmt.Fprintf(w, "      %s --txn %s\n", connectionCommand("rollback", cc), records[i].ID)
		}
	}
	if cc.Host.Password != "" || cc.Host.SudoPassword != "" {
		fmt.Fprintln(w, "    (passwords are not printed; supply them again as you did for this command)")
	}
}
