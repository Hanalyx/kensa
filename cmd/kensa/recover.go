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
	"github.com/Hanalyx/kensa/internal/store"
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
		txnText                               string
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

	fs.StringVar(&txnText, "txn", "", "recover one transaction after checking remote quiescence; requires --acknowledge-quiescence")
	fs.BoolVar(&acknowledge, "acknowledge-quiescence", false, store.QuiescenceAcknowledgmentPrecondition)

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
	if fs.Changed("txn") != acknowledge {
		return NewUsageError("--txn and --acknowledge-quiescence must be used together")
	}
	var selected uuid.UUID
	if acknowledge {
		var err error
		selected, err = uuid.Parse(txnText)
		if err != nil || selected == uuid.Nil {
			return NewUsageError("--txn requires one nonzero transaction UUID")
		}
	}
	if host == "" && !acknowledge {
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

	if acknowledge {
		entry, readErr := s.LoadJournalEntry(ctx, selected)
		if readErr != nil {
			return namedFault(selected, fmt.Errorf("resolve transaction: %w", readErr))
		}
		if host != "" && entry.HostID != "" && entry.HostID != host {
			return errors.New("selected transaction belongs to another host")
		}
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
		if readErr == nil && engine.ResumableRestoration(record, marker) {
			needsHost = true
		}
		switch {
		case readErr == nil && !needsHost:
			// A finished transaction with nothing to cancel or resume needs
			// no connection: only its flag is acknowledged.
			report, clearErr := engine.New(engine.WithStore(s)).RecoverAcknowledged(ctx, nil, host, selected)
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

	// Agent mode (default): recovery rolls back kernel-IO handlers, which need
	// the on-host agent — mirror the remediate spawn. KENSA_NO_AGENT=1 opts out.
	engineOpts := []engine.Option{engine.WithStore(s), engine.WithDeadman(deadman.New(0, nil))}
	if os.Getenv("KENSA_NO_AGENT") != "1" {
		// Private ControlMaster; see the remediate path for why the tag matters.
		bootstrap, err := ssh.Factory{SocketTag: "agent"}.Connect(ctx, hostCfg)
		if err != nil {
			return fmt.Errorf("connect for agent bootstrap: %w; %s", err, unreachableRecovery)
		}
		defer func() { _ = bootstrap.Close() }()
		agentClient, cleanup, err := dispatcher.OpenAgent(ctx, bootstrap, host, dispatcher.Options{
			User: user, Sudo: hostCfg.Sudo, SudoPassword: hostCfg.SudoPassword, Stderr: os.Stderr,
		})
		if err != nil {
			return fmt.Errorf("agent mode: %w", err)
		}
		defer cleanup()
		engineOpts = append(engineOpts, engine.WithAgentClient(agentClient))
	}

	transport, err := ssh.Factory{}.Connect(ctx, hostCfg)
	if err != nil {
		return fmt.Errorf("connect: %w; %s", err, unreachableRecovery)
	}
	defer func() { _ = transport.Close() }()

	e := engine.New(engineOpts...)
	var report *engine.RecoveryReport
	if acknowledge {
		report, err = e.RecoverAcknowledged(ctx, transport, host, selected)
	} else {
		report, err = e.RecoverReport(ctx, transport, host)
	}
	if err != nil {
		return err
	}
	if acknowledge {
		return renderAcknowledgedReport(bodyOut(quiet), os.Stderr, report, selected, host)
	}
	return renderRecoverReport(bodyOut(quiet), os.Stderr, report, host)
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
	printLegLines(errOut, report)
	return renderRecoverBody(out, errOut, report, host)
}

// renderAcknowledgedReport prints an acknowledgment run in the order it
// happened: what was found of the recorded legs, then the receipt, then
// the outcome.
func renderAcknowledgedReport(out, errOut io.Writer, report *engine.RecoveryReport, selected uuid.UUID, host string) error {
	printLegLines(errOut, report)
	printQuiescenceReceipt(errOut, report, selected, host)
	return renderRecoverBody(out, errOut, report, host)
}

// printLegLines says what recovery found of each transaction's recorded
// deadman legs.
func printLegLines(errOut io.Writer, report *engine.RecoveryReport) {
	for _, id := range report.Fired {
		fmt.Fprintf(errOut, "kensa recover: the deadman rollback of %s ran on the host (its fired marker is present); its legs are not reported as canceled, and any pending step recovery restores is written back from the state captured before the change\n", id)
	}
	for _, id := range report.AgentLegsUnchecked {
		if acknowledgedIn(report, id) {
			fmt.Fprintf(errOut, "kensa recover: the deadman legs of %s held by the kensa agent process were not checked; the acknowledgment rests on your confirmation, which is safe only once the host has rebooted since the connection was lost, and the agent may run the inverses during that reboot's shutdown\n", id)
		}
	}
	for _, id := range report.LegsCanceled {
		fmt.Fprintf(errOut, "kensa recover: the recorded deadman legs of %s were confirmed gone on the host this connection reached; recovery does not check that it is the machine that armed them\n", id)
	}
}

// renderRecoverBody prints the outcomes and refusals and turns any refusal
// into a non-nil error.
func renderRecoverBody(out, errOut io.Writer, report *engine.RecoveryReport, host string) error {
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
		for _, rr := range r.RollbackResults {
			if (!rr.Success || rr.PartialRestore) && !unconfirmed[rr.StepIndex] {
				fmt.Fprintf(errOut, "  transaction %s: step %d (%s) was not restored: %s\n", r.TransactionID, rr.StepIndex, rr.Mechanism, rr.Detail)
			}
		}
		if r.Error != nil {
			fmt.Fprintf(errOut, "  transaction %s: %v\n", r.TransactionID, r.Error)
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
	retryable := false
	for _, rf := range report.Refusals {
		fmt.Fprintf(errOut, "  refused %s  rule=%s  (nothing was restored; the entry stays open)\n",
			rf.TransactionID, rf.RuleID)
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
Legs held by the kensa agent process are not checked: they rest on your
confirmation that the agent process has ended, for example after a reboot.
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
      --txn UUID               clear one unknown transaction by ID; requires acknowledgment
      --acknowledge-quiescence  confirm on the host that remote work has stopped and every listed timer either completed its rollback or is gone without running
  -q, --quiet                  suppress default output
  -D, --db string              SQLite transaction-log path (default: .kensa/results.db)

Run after a crash, when no live kensa is operating the host.`)
}
