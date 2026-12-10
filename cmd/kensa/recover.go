package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/google/uuid"
	"github.com/spf13/pflag"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/dispatcher"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/engine/deadman"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/internal/targetid"
	"github.com/Hanalyx/kensa/internal/transport/ssh"
)

// runRecover implements `kensa recover` — compensate transactions interrupted
// before they reached a terminal status, using the durable crash-recovery
// journal. It takes the EXCLUSIVE recover.lock to fence against a live engine
// and other recovery runs, reconnects to the host, and rolls each open
// transaction back from its captured pre-state.
func runRecover(ctx context.Context, dbPath string, args []string) error {
	fs := pflag.NewFlagSet("recover", pflag.ContinueOnError)
	fs.SortFlags = false
	fs.SetOutput(io.Discard)

	var (
		showHelp, sudo, strictHostKeys, quiet bool
		host, user, keyPath, sudoPassword     string
		port                                  int
		txnText, acceptTarget                 string
		acknowledge                           bool
	)
	fs.BoolVarP(&showHelp, "help", ShortHelp, false, "show this help and exit")
	fs.StringVarP(&host, "host", ShortHost, "", "scope recovery to this host (also the SSH target)")
	fs.StringVarP(&user, "user", ShortUser, "", "SSH user (default: current user)")
	fs.IntVarP(&port, "port", ShortPort, 22, "SSH port")
	fs.StringVar(&keyPath, "key", "", "SSH private key path")
	fs.BoolVar(&sudo, "sudo", false, "wrap commands in sudo")
	fs.StringVar(&sudoPassword, "sudo-password", "", "sudo password for non-NOPASSWD hosts (or KENSA_SUDO_PASSWORD)")
	fs.BoolVar(&strictHostKeys, "strict-host-keys", false, "verify SSH host keys; reject unknown")
	fs.BoolVarP(&quiet, "quiet", ShortQuiet, false, "suppress default output")

	fs.StringVar(&txnText, "txn", "", "act on one transaction; requires --acknowledge-quiescence, --accept-target, or both")
	fs.BoolVar(&acknowledge, "acknowledge-quiescence", false, store.QuiescenceAcknowledgmentPrecondition)
	fs.StringVar(&acceptTarget, "accept-target", "", "accept one target-identity refusal for --txn, by the token that refusal printed")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			printRecoverUsage(os.Stdout)
			return nil
		}
		return WrapUsageError("try 'kensa recover --help'", err)
	}
	if showHelp {
		printRecoverUsage(os.Stdout)
		return nil
	}
	// Paired flags are checked before opening files, prompting, or connecting.
	// --txn needs --acknowledge-quiescence, --accept-target, or both; each of
	// those needs --txn. The token overrides target identity only.
	selecting := fs.Changed("txn")
	if selecting != (acknowledge || fs.Changed("accept-target")) {
		return NewUsageError("--txn requires --acknowledge-quiescence, --accept-target, or both, and each of those requires --txn")
	}
	if fs.Changed("accept-target") && acceptTarget == "" {
		return NewUsageError("--accept-target requires the token a target-identity refusal printed")
	}
	var selected uuid.UUID
	if selecting {
		var err error
		selected, err = uuid.Parse(txnText)
		if err != nil || selected == uuid.Nil {
			return NewUsageError("--txn requires one nonzero transaction UUID")
		}
	}
	if host == "" && !selecting {
		return NewUsageError("kensa recover requires --host: recovery reconnects to the target to compensate the interrupted transaction")
	}

	// Fence FIRST: take the exclusive recover lock before touching the store,
	// so two recoveries cannot race and recovery cannot act under a live engine.
	lock, err := store.AcquireRecoverLock(store.RecoverLockPath(dbPath), true)
	if err != nil {
		if errors.Is(err, store.ErrRecoverLocked) {
			return fmt.Errorf("the store is in use by a live kensa or another recover run; retry when it finishes")
		}
		return err
	}
	defer func() { _ = lock.Release() }()

	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = s.Close() }()

	var recorded *api.TargetIdentity
	if selecting {
		entry, readErr := s.LoadJournalEntry(ctx, selected)
		if readErr != nil {
			return namedFault(selected, fmt.Errorf("resolve transaction: %w", readErr))
		}
		if host != "" && entry.HostID != "" && entry.HostID != host {
			return errors.New("selected transaction belongs to another host")
		}
		recorded = entry.TargetIdentity
		record, readErr := s.Get(ctx, selected)
		if readErr != nil && !errors.Is(readErr, sql.ErrNoRows) {
			return namedFault(selected, fmt.Errorf("read selected transaction: %w", readErr))
		}
		marker, markerErr := s.LoadResolution(ctx, selected)
		if markerErr != nil {
			return namedFault(selected, fmt.Errorf("read selected transaction's safety record: %w", markerErr))
		}
		// Recorded legs are canceled on the host, and an unfinished
		// recovery resumes there: both need a connection.
		needsHost := marker != nil && len(marker.DeadmanLegs) > 0
		resumable := readErr == nil && engine.ResumableRestoration(record, marker)
		if resumable {
			needsHost = true
		}
		if readErr == nil && !acknowledge && !resumable {
			// Only --accept-target: a token overrides the identity check of
			// a restoration, and a finished transaction has none to run.
			return fmt.Errorf("transaction %s already has a terminal outcome, and recover never restores a finished transaction; use kensa rollback --txn, which takes --accept-target", selected)
		}
		switch {
		case readErr == nil && !needsHost:
			// A finished transaction with nothing to cancel or resume needs
			// no connection: only its flag is acknowledged.
			report, clearErr := engine.New(engine.WithStore(s), engine.WithStorePath(printedStorePath(dbPath))).RecoverAcknowledged(ctx, nil, host, selected)
			if clearErr != nil {
				return clearErr
			}
			return renderAcknowledgedReport(bodyOut(quiet), os.Stderr, report, selected, entry.HostID)
		case readErr == nil:
			// Its recorded legs are canceled, and an unfinished recovery
			// resumes, over a connection to the host.
			if host == "" {
				host = entry.HostID
			}
			if host == "" {
				return NewUsageError("the transaction has retained deadman legs or pending restoration and no stored host; pass --host so recovery can act there")
			}
		default:
			if entry.HostID == "" {
				return NewUsageError("the interrupted entry has no stored host; a supplied host cannot establish the restoration target")
			}
			if host == "" {
				host = entry.HostID
			}
		}
	}
	resolvedSudoPwd, err := resolveSudoPasswordFor(fs, sudoPassword, sudo, os.Stdin, os.Stderr)
	if err != nil {
		return err
	}
	hostCfg := api.HostConfig{
		Hostname: host, User: user, Port: port, KeyPath: keyPath,
		StrictHostKeys: strictHostKeys, Sudo: sudo, SudoPassword: resolvedSudoPwd,
	}
	if hostCfg.SudoPassword != "" && !sudoRequiresPassword(ctx, hostCfg) {
		hostCfg.SudoPassword = ""
	}

	// The restoration connection comes first: its target identity decides
	// whether any work may follow, including the agent bootstrap.
	transport, err := ssh.Factory{}.Connect(ctx, hostCfg)
	if err != nil {
		return fmt.Errorf("connect: %w; %s", err, unreachableRecovery)
	}
	defer func() { _ = transport.Close() }()

	// Agent mode (default): recovery rolls back kernel-IO handlers, which need
	// the on-host agent — mirror the remediate spawn. KENSA_NO_AGENT=1 opts out.
	cc := commandContext{Host: hostCfg, DBPath: dbPath}
	opts := engine.RecoverOptions{AcknowledgeQuiescence: acknowledge, AcceptTarget: acceptTarget}
	render := func(report *engine.RecoveryReport) error {
		if acknowledge {
			return renderAcknowledgedReportFor(bodyOut(quiet), os.Stderr, report, selected, cc)
		}
		return renderRecoverReportFor(bodyOut(quiet), os.Stderr, report, cc)
	}
	engineOpts := []engine.Option{engine.WithStore(s), engine.WithStorePath(printedStorePath(dbPath)), engine.WithDeadman(deadman.New(0, nil))}
	var accepted acceptedTarget
	if os.Getenv("KENSA_NO_AGENT") != "1" {
		// Agent mode: whether or not the agent starts below, the engine
		// never restores an entry through the shell handlers in its place.
		engineOpts = append(engineOpts, engine.WithAgentRequired())
		// One read-only observation of the restoration connection's target
		// decides both whether the agent starts and whether the agent's
		// connection reaches that machine.
		outcome, observed, _ := targetid.Probe(ctx, transport, false)
		start, err := agentWorthStarting(ctx, s, host, selected, acceptTarget, outcome, observed)
		if err != nil {
			return err
		}
		if start {
			accepted = acceptedTarget{outcome: outcome, observed: observed, accept: acceptTarget}
			if selecting {
				// A token that accepted a machine without an instance marker
				// gives it one, over the restoration connection the engine
				// checks, before the agent binds to it.
				accepted, err = markAcceptedTarget(ctx, transport, selected, recorded, outcome, observed, acceptTarget, func(wouldBe *api.TargetIdentity) error {
					report, err := engine.New(engine.WithStore(s), engine.WithStorePath(printedStorePath(dbPath))).RecoverPreWriteCheck(ctx, transport, host, selected, opts, wouldBe)
					if err != nil || report == nil {
						return err
					}
					return render(report)
				})
				if err != nil {
					return err
				}
				opts.AcceptTarget = accepted.accept
			}
			// Private ControlMaster; see the remediate path for why the tag matters.
			bootstrap, err := ssh.Factory{SocketTag: "agent"}.Connect(ctx, hostCfg)
			if err != nil {
				return accepted.note(fmt.Errorf("connect for agent bootstrap: %w; %s", err, unreachableRecovery))
			}
			defer func() { _ = bootstrap.Close() }()
			if err := accepted.bindAgent(ctx, bootstrap); err != nil {
				return accepted.note(err)
			}
			agentClient, cleanup, err := openAgent(ctx, bootstrap, host, dispatcher.Options{
				User: user, Sudo: hostCfg.Sudo, SudoPassword: hostCfg.SudoPassword, Stderr: os.Stderr,
			})
			if err != nil {
				return accepted.note(fmt.Errorf("agent mode: %w", err))
			}
			defer cleanup()
			engineOpts = append(engineOpts, engine.WithAgentClient(agentClient))
		}
	}

	e := engine.New(engineOpts...)
	var report *engine.RecoveryReport
	if selecting {
		report, err = e.RecoverSelected(ctx, transport, host, selected, opts)
	} else {
		report, err = e.RecoverReport(ctx, transport, host)
	}
	if err != nil {
		return accepted.note(err)
	}
	return accepted.note(render(report))
}

// agentWorthStarting reports whether any entry this run would restore
// matches the given observation of the connected target. When none does,
// every entry will be refused on target identity, so the agent is not
// bootstrapped onto a machine that may not be the one recorded; with no
// matching entries at all there is nothing to restore. When the observation
// is unknown it returns true, so that checkAgentChannel refuses the run. A
// store read error refuses. It reads only; the engine still decides each
// entry.
func agentWorthStarting(ctx context.Context, s *store.SQLite, host string, selected uuid.UUID, accept string, outcome targetid.Outcome, observed *api.TargetIdentity) (bool, error) {
	var entries []api.JournalEntry
	if selected != uuid.Nil {
		entry, err := s.LoadJournalEntry(ctx, selected)
		if err != nil {
			return false, fmt.Errorf("read transaction %s before agent bootstrap: %w", selected, err)
		}
		entries = []api.JournalEntry{entry}
	} else {
		// The entries default recovery acts on: open ones, and finished
		// ones whose restoration did not finish.
		recoverable, err := s.LoadRecoverableJournalEntries(ctx)
		if err != nil {
			return false, fmt.Errorf("read recoverable journal entries before agent bootstrap: %w", err)
		}
		for _, en := range recoverable {
			if en.HostID == host {
				entries = append(entries, en)
			}
		}
	}
	if len(entries) == 0 {
		return false, nil
	}
	if outcome == targetid.Unknown {
		return true, nil
	}
	for _, en := range entries {
		refusal := targetid.Compare(en.TxnID, en.TargetIdentity, outcome, observed)
		if refusal == nil || (en.TxnID == selected && refusal.Token != "" && refusal.Token == accept) {
			return true, nil
		}
	}
	return false, nil
}

func printQuiescenceReceipt(w io.Writer, report *engine.RecoveryReport, selected uuid.UUID, host string) {
	for _, id := range report.Acknowledged {
		if id == selected {
			target := host
			if target == "" {
				target = "host identity not stored"
			}
			fmt.Fprintf(w, "operator quiescence acknowledgment recorded for %s (%s); unsigned timestamp only, no restoration proof\n", id, target)
			return
		}
	}
}

func acknowledgedIn(report *engine.RecoveryReport, id uuid.UUID) bool {
	for _, a := range report.Acknowledged {
		if a == id {
			return true
		}
	}
	return false
}

// namedFault names transaction id when a stored value cannot be decoded
// and only id's record was read, so the by-hand route says which
// transaction to restore. A refusal from a check of every transaction on
// the host (an unfinished transaction or retained deadman work) reads
// every transaction's record, id's own included, and cannot tell whose
// value failed, so it is returned as it is and names none, even when the
// value is in id's own safety record or journal entry; so is any other
// error, or one that already names id.
func namedFault(id uuid.UUID, err error) error {
	var unfinished *engine.UnfinishedTransactionError
	var retained *engine.RetainedDeadmanError
	if !errors.Is(err, store.ErrUndecodable) || strings.Contains(err.Error(), id.String()) ||
		errors.As(err, &unfinished) || errors.As(err, &retained) {
		return err
	}
	return fmt.Errorf("transaction %s: %w", id, err)
}

// unreachableRecovery is what a recovery that cannot reach its host did.
const unreachableRecovery = "the host could not be reached, so nothing was recovered or acknowledged, no retained deadman leg was canceled, and any retained-deadman gate on the host stays"

// renderRecoverReport prints what a recovery run did and turns any refusal
// into a non-nil error, so the command exits non-zero. Compensated entries
// go to out (suppressed by --quiet); refusals always go to errOut, because
// an operator has to act on them.
func renderRecoverReport(out, errOut io.Writer, report *engine.RecoveryReport, host string) error {
	return renderRecoverReportFor(out, errOut, report, commandContext{Host: api.HostConfig{Hostname: host}})
}

// renderRecoverReportFor is renderRecoverReport with the connection, so a
// target-identity refusal can print the exact single-transaction command.
func renderRecoverReportFor(out, errOut io.Writer, report *engine.RecoveryReport, cc commandContext) error {
	printLegLines(errOut, report)
	return renderRecoverBody(out, errOut, report, cc)
}

// renderAcknowledgedReport prints an acknowledgment run in the order it
// happened: what was found of the recorded legs, then the receipt, then
// the outcome.
func renderAcknowledgedReport(out, errOut io.Writer, report *engine.RecoveryReport, selected uuid.UUID, host string) error {
	return renderAcknowledgedReportFor(out, errOut, report, selected, commandContext{Host: api.HostConfig{Hostname: host}})
}

// renderAcknowledgedReportFor is renderAcknowledgedReport with the
// connection. A command it prints to accept a target-identity refusal
// repeats the acknowledgment, so it acts as this run did.
func renderAcknowledgedReportFor(out, errOut io.Writer, report *engine.RecoveryReport, selected uuid.UUID, cc commandContext) error {
	printLegLines(errOut, report)
	printQuiescenceReceipt(errOut, report, selected, cc.Host.Hostname)
	cc.Acknowledge = true
	return renderRecoverBody(out, errOut, report, cc)
}

// printLegLines says what recovery found of each transaction's recorded
// deadman legs.
func printLegLines(errOut io.Writer, report *engine.RecoveryReport) {
	for _, id := range report.Fired {
		fmt.Fprintf(errOut, "kensa recover: the deadman rollback of %s ran on the host (its fired marker is present); its legs are not reported as canceled, and any pending step recovery restores is written back from the state captured before the change\n", id)
	}
	for _, r := range report.AgentLegsAfterReboot {
		if acknowledgedIn(report, r.TransactionID) {
			fmt.Fprintf(errOut, "kensa recover: the deadman legs of %s held by the kensa agent process can no longer fire: the target the identity check accepted reports a boot id other than the one recorded when they were armed (%s, now %s); they may have run before the boot id changed, so nothing says whether the host was restored\n", r.TransactionID, r.ArmedBootID, r.BootIDNow)
		}
	}
	for _, id := range report.LegsCanceled {
		fmt.Fprintf(errOut, "kensa recover: the recorded deadman legs of %s were confirmed gone on the host this connection reached, which passed the target-identity check, or was accepted by --accept-target, before any leg was canceled\n", id)
	}
}

// renderRecoverBody prints the outcomes and refusals and turns any refusal
// into a non-nil error.
func renderRecoverBody(out, errOut io.Writer, report *engine.RecoveryReport, cc commandContext) error {
	host := cc.Host.Hostname
	if len(report.Results) == 0 && len(report.Refusals) == 0 {
		if len(report.Acknowledged) > 0 {
			for _, id := range report.Acknowledged {
				fmt.Fprintf(out, "kensa recover: acknowledged %s; no restoration performed; original outcome retained; kensa rollback --txn restores eligible steps and reports any pending indices\n", id)
			}
			return nil
		}
		fmt.Fprintf(out, "kensa recover: no interrupted transactions found for %s\n", host)
		return nil
	}
	failed := 0
	for _, r := range report.Results {
		ruleID := ""
		if r.Envelope != nil {
			ruleID = r.Envelope.RuleID
		}
		label := "recovery-result"
		// A resumed recovery completes the way a manual rollback does, and
		// its record reads rolled_back.
		if (r.Status == api.StatusRecovered || r.Status == api.StatusRolledBack) && r.HostUnchanged && r.Error == nil {
			label = "recovered"
		} else {
			failed++
		}
		fmt.Fprintf(out, "  %s %s  rule=%s  status=%s  host_unchanged=%v\n", label, r.TransactionID, ruleID, r.Status, r.HostUnchanged)
		// A step whose restoration ran and failed is named with its cause,
		// so the operator can fix the host before resuming it. A step whose
		// restoration completion was lost is not: whether it restored is
		// not known, and the cut text below names it and the acknowledgment
		// that resumes it.
		unconfirmed := map[int]bool{}
		for _, index := range report.Unconfirmed[r.TransactionID] {
			unconfirmed[index] = true
		}
		classes := map[int]rollbackoutcome.Class{}
		for _, st := range report.StepOutcomes[r.TransactionID] {
			classes[st.Index] = st.Class
		}
		for _, rr := range r.RollbackResults {
			if (!rr.Success || rr.PartialRestore) && !unconfirmed[rr.StepIndex] {
				what := "was not restored"
				if c, ok := classes[rr.StepIndex]; ok {
					what = c.Words()
				}
				fmt.Fprintf(errOut, "  transaction %s: step %d (%s) %s: %s\n", r.TransactionID, rr.StepIndex, rr.Mechanism, what, rr.Detail)
			}
		}
		if r.Error != nil {
			fmt.Fprintf(errOut, "  transaction %s: %v\n", r.TransactionID, r.Error)
		}
		// A recovered or resumed transaction whose step Kensa cannot
		// restore may have run is not reported unchanged; say which step,
		// since no rollback result names it.
		if (r.Status == api.StatusRecovered || r.Status == api.StatusRolledBack) && !r.HostUnchanged {
			for _, p := range r.PreStates {
				if !p.Capturable && store.IsHostUnrestorable(p.Mechanism) {
					fmt.Fprintf(errOut, "  transaction %s: step %d (%s) may have run before the run was cut off, and no rollback restores it\n", r.TransactionID, p.StepIndex, p.Mechanism)
				}
			}
		}
	}
	if len(report.Results) > 0 {
		fmt.Fprintf(out, "kensa recover: compensated %d interrupted transaction(s); %d failed or require attention on %s\n", len(report.Results)-failed, failed, host)
	}
	if len(report.Refusals) == 0 {
		if failed > 0 {
			return fmt.Errorf("%d recovery outcome(s) failed or require attention", failed)
		}
		return nil
	}
	for _, id := range report.ClearedWithoutRestore {
		fmt.Fprintf(errOut, "  gate clearance recorded for %s for the connected machine; nothing was restored (its refusal below says what the clearance does and keeps)\n", id)
	}
	// On a machine without an instance marker, a printed token command can
	// write one in agent mode, which changes every other token printed with
	// it. Only the first (newest) is printed with its command, then the
	// recovery to run again.
	first, tokens := -1, 0
	for i, rf := range report.Refusals {
		if rf.Target != nil && rf.Target.Token != "" {
			tokens++
			if first < 0 {
				first = i
			}
		}
	}
	oneAtATime := tokens > 1 && !directSSH() && report.Refusals[first].Target.Observed != nil && report.Refusals[first].Target.Observed.InstanceID == ""
	retryable := false
	for i, rf := range report.Refusals {
		fmt.Fprintf(errOut, "  refused %s  rule=%s  (nothing was restored; the entry stays open)\n",
			rf.TransactionID, rf.RuleID)
		if rf.Target != nil {
			// The acknowledgment is repeated only for an entry it applies
			// to; on any other it can only be refused.
			rcc := cc
			rcc.Acknowledge = cc.Acknowledge && rf.Acknowledgeable
			if oneAtATime && i != first && rf.Target.Token != "" {
				printTargetRefusalWithoutCommand(errOut, rf.Target)
				fmt.Fprintln(errOut, "    its command is printed by the recovery run again below, after the command above")
			} else {
				printTargetRefusal(errOut, rf.Target, "recover", rcc)
				if rf.NeedsAcknowledgment && !cc.Acknowledge && rf.Target.Token != "" {
					fmt.Fprintln(errOut, "    recovery refuses this entry without --acknowledge-quiescence (its quiescence is unknown), so the command above is refused as printed; add the flag once you have confirmed the host is quiescent")
				}
			}
			retryable = true
			continue
		}
		undecodable := false
		for _, f := range rf.Findings {
			fmt.Fprintf(errOut, "    %s  step=%d  mechanism=%q  %s\n", f.Code, f.StepIndex, f.Mechanism, f.Detail)
			undecodable = undecodable || f.Undecodable
		}
		if undecodable {
			fmt.Fprintf(errOut, "    transaction %s%s\n", rf.TransactionID, engine.UndecodableRoute)
		} else {
			retryable = true
		}
	}
	if !retryable {
		return fmt.Errorf("refused %d interrupted transaction(s) on %s: a stored record of each cannot be decoded; restore by hand as printed above",
			len(report.Refusals), host)
	}
	if oneAtATime {
		fmt.Fprintf(errOut, "  this machine has no Kensa instance marker; in agent mode the command printed for %s can write Kensa's instance marker first, which changes the tokens of the others (a machine that cannot hold the marker keeps them); after it, run recovery again with:\n", report.Refusals[first].TransactionID)
		fmt.Fprintf(errOut, "      %s\n", connectionCommand("recover", cc))
	}
	fmt.Fprintln(errOut, "  Before running recovery again for a refused transaction, check whether the host")
	fmt.Fprintln(errOut, "  changed since the interruption: recovery restores the state captured before it,")
	fmt.Fprintln(errOut, "  and crash-open replay retains that inherited risk. Terminal entries are never replayed;")
	fmt.Fprintln(errOut, "  a recovery that did not finish resumes only its pending steps.")
	return fmt.Errorf("refused %d interrupted transaction(s) on %s; inspect the identity or quiescence findings",
		len(report.Refusals), host)
}

func printRecoverUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: kensa recover [flags]

Compensate only interrupted transactions without a terminal record, using the
durable recovery journal. Terminal outcomes are never automatically restored,
with one exception: a recovery that did not finish, such as one whose
connection was lost, resumes its pending steps, and only those.
Default recovery refuses detected unknown quiescence. After confirming on the
host that remote work stopped and every listed timer either completed its
rollback or is gone without running, use --txn UUID with
--acknowledge-quiescence to clear one flag and its host-admission gate.
Retained deadman legs are canceled on the host first, and the clearance is
refused unless each one is confirmed gone; this needs the host reachable.
Legs held by the kensa agent process cannot be canceled: the acknowledgment
releases them only when the target reports a boot id other than the one
recorded at their arm, and otherwise refuses.
For a recovery that did not finish, the acknowledgment then resumes its
pending steps. For any other terminal transaction it only records an unsigned
clearance timestamp: no inverse runs. Then use kensa rollback --txn UUID as a
separate operator action; it returns non-success and retains the original
status while pending indices remain.
The paired acknowledgment resolves by UUID even when the stored host is empty.
A conflicting known host is refused; this does not repair missing host wiring.

Open transactions are restored from captured pre-state under the exclusive lock.
A failed restoration is reported as failed, never as a successful recovered host.

Before restoring anything, recover checks that each transaction's journal and
captured pre-states agree step for step, and that this kensa has a handler for
every mechanism named. A transaction that fails the check is refused whole:
nothing is restored for it, no result is recorded, and its journal entry stays
open. Other transactions are still recovered. The command exits 1 if any
transaction was refused, after listing each one and why.

Before it restores a transaction, cancels its recorded deadman legs or resumes
its restoration, recover checks that the connected target is the machine the
transaction changed. Kensa records the machine's identity when a transaction
starts: a marker it writes once to /var/lib/kensa/instance-id, the machine-id,
and the SSH host keys. A different machine reached under the same hostname, or
a target that cannot be verified, is refused, and nothing is canceled,
restored or recorded for that transaction. In agent mode the agent is started
only when the target matches, or a token accepts it for, a transaction this run
acts on, and only when the agent's own connection reaches that same machine.
Where the evidence still points to the same machine (no identity was recorded,
the SSH host keys were rotated, or a recorded part cannot be read now) the
refusal prints a token; --txn UUID --accept-target TOKEN accepts that one
observation for that one transaction. The token overrides the identity check
only, never quiescence or a retained-deadman gate. In agent mode, a token that
accepts a machine with no instance marker writes one first, once the store's
refusals for that transaction are checked, and binds the agent to it; the
marker stays if the run fails after that. KENSA_NO_AGENT=1 writes none.
An interrupted transaction whose machine is gone stays open, and recover --host
exits 1 while it remains. When the refusal is a different machine with no
override, --txn UUID --acknowledge-quiescence without --accept-target, run
against that machine, records a gate clearance for it: work under the host
name is then admitted on that machine only, beside the transaction. The
clearance restores, cancels and resolves nothing: the transaction keeps its
flags, timers and pending steps, it is still refused there, and the command
exits 1. On a machine with no instance marker the acknowledgment writes one
first. A target is told apart only when its instance marker differs, the
transaction recorded a machine-id and all of the SSH host keys, and both are
read now and different; a part read empty, or host keys not all readable, does
not differ. When the transaction recorded no machine-id or not all of the host
keys, no clearance applies on any machine. An acknowledgment on the recorded
machine drops the clearance. Any other identity refusal clears nothing.

A refused transaction stays open. Before running recovery for it again,
including with an upgraded kensa, check whether the host changed since the
interruption: recovery restores the state captured before it, over any later
change to the same settings.

  -H, --host string            SSH target for restoration; optional for terminal-ID clearance
  -u, --user string            SSH user (default: current user)
  -P, --port int               SSH port (default 22)
      --key string             SSH private key path
      --sudo                   wrap commands in sudo
      --sudo-password string   sudo password for non-NOPASSWD hosts
      --strict-host-keys       verify SSH host keys; reject unknown
      --txn UUID               act on one transaction; requires --acknowledge-quiescence, --accept-target, or both
      --acknowledge-quiescence  confirm on the host that remote work has stopped and every listed timer either completed its rollback or is gone without running
      --accept-target TOKEN    with --txn: accept one target-identity refusal, by the token it printed
  -q, --quiet                  suppress default output
  -D, --db string              SQLite transaction-log path (default: .kensa/results.db)

Run after a crash, when no live kensa is operating the host.`)
}
