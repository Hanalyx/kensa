package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/output"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/pkg/kensa"
)

// runRollbackList implements `kensa rollback --list` (C-049):
// surfaces sessions whose committed-transaction count is > 0.
// Read-only — does not require --host or any transport flags.
//
// `--detail` adds the per-rule rule_id + status breakdown for
// each session inline, which gets verbose on large fleets but
// is the right shape for "I want to see exactly what would
// revert" audits.
func runRollbackList(ctx context.Context, dbPath string, detail bool, format string, quiet bool) error {
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = s.Close() }()

	sessions, err := s.RollbackableSessions(ctx, 0)
	if err != nil {
		return err
	}

	out := bodyOut(quiet)
	if format == "json" {
		jw, _ := output.JSONValueWriterFor("json")
		envelope := struct {
			Sessions []listSessionRow `json:"sessions"`
		}{Sessions: toListSessionRows(ctx, s, sessions, detail)}
		return jw.WriteJSONValue(out, envelope)
	}
	writeRollbackListText(ctx, s, out, sessions, detail)
	return nil
}

// listSessionRow is the JSON shape for `--list`. When detail
// is set, Transactions is populated; otherwise it's omitted.
type listSessionRow struct {
	ID           string `json:"id"`
	StartedAt    string `json:"started_at"`
	Hostname     string `json:"hostname"`
	Subcommand   string `json:"subcommand"`
	TxnCommitted int    `json:"txn_committed"`
	// TxnStaged is the count of reboot-pending staged transactions — NOT in
	// txn_committed but still rollback-able (rollback --start reverts them).
	TxnStaged    int                 `json:"txn_staged"`
	TxnTotal     int                 `json:"txn_total"`
	Transactions []listSessionRowTxn `json:"transactions,omitempty"`
}

type listSessionRowTxn struct {
	RuleID string `json:"rule_id"`
	Status string `json:"status"`
	// FilesRestored marks a transaction whose rollback restored the files
	// it wrote and left running state not reconciled; its status is kept.
	FilesRestored bool `json:"files_restored,omitempty"`
}

func toListSessionRows(ctx context.Context, s *store.SQLite, sessions []*store.Session, detail bool) []listSessionRow {
	out := make([]listSessionRow, 0, len(sessions))
	for _, sess := range sessions {
		row := listSessionRow{
			ID:           sess.ID.String(),
			StartedAt:    sess.StartedAt.UTC().Format(time.RFC3339),
			Hostname:     sess.Hostname,
			Subcommand:   sess.Subcommand,
			TxnCommitted: sess.TxnCommitted,
			TxnStaged:    sess.TxnTotal - sess.TxnCommitted - sess.TxnRolled - sess.TxnFailed,
			TxnTotal:     sess.TxnTotal,
		}
		if detail {
			txns, err := s.TransactionsForSession(ctx, sess.ID)
			if err != nil {
				continue // best-effort; one session's load failure shouldn't abort the listing
			}
			for _, t := range txns {
				row.Transactions = append(row.Transactions, listSessionRowTxn{
					RuleID: t.RuleID, Status: t.Status, FilesRestored: t.FilesRestored,
				})
			}
		}
		out = append(out, row)
	}
	return out
}

// acceptedUnrestorableLabel marks, in the text displays, a transaction whose
// manual rollback ran with --accept-unrestorable: whatever its status says
// holds for its own steps only, while the newer changes it was accepted
// past may have been written over.
const acceptedUnrestorableLabel = "with --accept-unrestorable past changes no rollback restores"

// sessionTxnMarks is the parenthesized note after a transaction's status in
// the --info and --list --detail text: each recorded rollback outcome the
// status alone does not show, or nothing.
func sessionTxnMarks(t store.SessionTxn) string {
	var marks []string
	if t.FilesRestored {
		marks = append(marks, "files restored; running state not reconciled")
	}
	if t.AcceptedUnrestorable {
		marks = append(marks, acceptedUnrestorableLabel)
	}
	if t.NotRestored != "" {
		marks = append(marks, t.NotRestored+" not restored; no rollback restores it")
	}
	if t.KeptOutputsAccepted {
		marks = append(marks, keptOutputsLabel(t.KeptOutputs))
	}
	if len(marks) == 0 {
		return ""
	}
	return " (" + strings.Join(marks, "; ") + ")"
}

func writeRollbackListText(ctx context.Context, s *store.SQLite, w io.Writer, sessions []*store.Session, detail bool) {
	fmt.Fprintln(w, "kensa rollback --list")
	if len(sessions) == 0 {
		fmt.Fprintln(w, "  (no rollback-able sessions in the store — none have committed transactions)")
		return
	}
	fmt.Fprintf(w, "  %d rollback-able session(s)\n\n", len(sessions))
	fmt.Fprintln(w, "  started_at            hostname           committed  staged  session_id")
	fmt.Fprintln(w, "  --------------------  -----------------  ---------  ------  ------------------------------------")
	for _, sess := range sessions {
		host := sess.Hostname
		if host == "" {
			host = "(unknown)"
		}
		// staged transactions are rollback-able but not in the committed count;
		// show them so a staged-only session is not read as "committed: 0".
		staged := sess.TxnTotal - sess.TxnCommitted - sess.TxnRolled - sess.TxnFailed
		fmt.Fprintf(w, "  %-20s  %-17s  %9d  %6d  %s\n",
			sess.StartedAt.UTC().Format("2006-01-02 15:04:05"),
			host, sess.TxnCommitted, staged, sess.ID.String())
		if detail {
			txns, err := s.TransactionsForSession(ctx, sess.ID)
			if err != nil {
				fmt.Fprintf(w, "    (failed to load transactions: %v)\n", err)
				continue
			}
			for _, t := range txns {
				fmt.Fprintf(w, "    - %-40s %s%s\n", t.RuleID, t.Status, sessionTxnMarks(t))
			}
		}
	}
}

// runRollbackInfo implements `kensa rollback --info SESSION_ID`
// (C-049): single-session detail. Read-only.
func runRollbackInfo(ctx context.Context, dbPath string, sessID uuid.UUID, detail bool, format string, quiet bool) error {
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = s.Close() }()

	sess, err := s.GetSession(ctx, sessID)
	if err != nil {
		return cleanSessionLookupError(sessID, err, "try 'kensa rollback --list' or 'kensa list sessions'")
	}
	txns, err := s.TransactionsForSession(ctx, sessID)
	if err != nil {
		return err
	}

	out := bodyOut(quiet)
	if format == "json" {
		jw, _ := output.JSONValueWriterFor("json")
		envelope := struct {
			Session      listSessionRow      `json:"session"`
			Transactions []listSessionRowTxn `json:"transactions"`
		}{
			Session: listSessionRow{
				ID:           sess.ID.String(),
				StartedAt:    sess.StartedAt.UTC().Format(time.RFC3339),
				Hostname:     sess.Hostname,
				Subcommand:   sess.Subcommand,
				TxnCommitted: sess.TxnCommitted,
				TxnStaged:    sess.TxnTotal - sess.TxnCommitted - sess.TxnRolled - sess.TxnFailed,
				TxnTotal:     sess.TxnTotal,
			},
		}
		for _, t := range txns {
			envelope.Transactions = append(envelope.Transactions, listSessionRowTxn{
				RuleID: t.RuleID, Status: t.Status, FilesRestored: t.FilesRestored,
			})
		}
		return jw.WriteJSONValue(out, envelope)
	}
	writeRollbackInfoText(out, sess, txns, detail)
	return nil
}

func writeRollbackInfoText(w io.Writer, sess *store.Session, txns []store.SessionTxn, detail bool) {
	fmt.Fprintf(w, "Session: %s\n", sess.ID)
	host := sess.Hostname
	if host == "" {
		host = "(unknown)"
	}
	fmt.Fprintf(w, "  hostname:      %s\n", host)
	fmt.Fprintf(w, "  subcommand:    %s\n", sess.Subcommand)
	fmt.Fprintf(w, "  started_at:    %s\n", sess.StartedAt.UTC().Format(time.RFC3339))
	if !sess.FinishedAt.IsZero() && !sess.FinishedAt.Equal(sess.StartedAt) {
		fmt.Fprintf(w, "  finished_at:   %s\n", sess.FinishedAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(w, "  committed:     %d / %d total\n", sess.TxnCommitted, sess.TxnTotal)
	// Staged transactions are rollback-able (rollback --start reverts them) but
	// are NOT counted in committed/rolled/failed, so surface them explicitly —
	// otherwise a staged-only session reads as "committed: 0, nothing to roll
	// back" even though `rollback --start` will process it. staged is the only
	// status excluded from all three counters, so it is total minus the rest.
	if staged := sess.TxnTotal - sess.TxnCommitted - sess.TxnRolled - sess.TxnFailed; staged > 0 {
		fmt.Fprintf(w, "  staged:        %d (reboot-pending; rollback-able)\n", staged)
	}
	fmt.Fprintf(w, "  rolled_back:   %d\n", sess.TxnRolled)
	if sess.TxnFailed > 0 {
		fmt.Fprintf(w, "  failed:        %d\n", sess.TxnFailed)
	}
	if len(txns) == 0 {
		fmt.Fprintln(w, "\n  (no transactions attached)")
		return
	}
	if detail {
		fmt.Fprintln(w, "\n  transactions (per-rule, latest first):")
	} else {
		fmt.Fprintln(w, "\n  transactions:")
	}
	for _, t := range txns {
		fmt.Fprintf(w, "    %-40s %s%s\n", t.RuleID, t.Status, sessionTxnMarks(t))
	}
}

// rollbackStartResult is the JSON shape returned by --start.
type rollbackStartResult struct {
	SessionID string `json:"session_id"`
	// Attempted counts the rollbacks --start ran.
	Attempted int `json:"attempted"`
	Succeeded int `json:"succeeded"`
	// Partial counts the rollbacks that ran partial and also the members
	// --start did not roll back that may have changed the host and are not
	// known to be restored, which Attempted does not count (see
	// [addOutsideMembers]).
	Partial int                     `json:"partial"`
	Failed  int                     `json:"failed"`
	PerTxn  []rollbackStartTxnEntry `json:"per_txn"`
	// Order is what the newest-first order was taken from: "start_order",
	// or "start_time" for a session holding a transaction with start order
	// 0 (recorded before the start order existed). Empty when nothing is
	// left to roll back.
	Order string `json:"order,omitempty"`
	// NotAttempted lists, newest first, the transactions left in place
	// because a newer one's rollback did not complete.
	NotAttempted []rollbackStartSkipped `json:"not_attempted,omitempty"`
	// FilesRestored lists the session's transactions an earlier rollback
	// already restored the files of, leaving running state not reconciled.
	// They are not rolled back again.
	FilesRestored []rollbackStartSkipped `json:"files_restored,omitempty"`
	// outside counts the members of Partial that --start did not roll back
	// because they are not in its plan (see [addOutsideMembers]).
	outside int
	// unfinishedOnly counts the members of outside named only because their
	// run is unfinished on the host.
	unfinishedOnly int
	// KeptOutputsAccepted lists the session's transactions whose partial
	// rollback, which kept the audit outputs, the operator accepted as
	// final. They are not rolled back again. Text output only.
	KeptOutputsAccepted []rollbackStartSkipped `json:"-"`
}

// rollbackStartSkipped is a transaction --start did not attempt.
type rollbackStartSkipped struct {
	RuleID        string `json:"rule_id"`
	TransactionID string `json:"transaction_id"`
}

type rollbackStartTxnEntry struct {
	RuleID  string `json:"rule_id"`
	Success bool   `json:"success"`
	// TransactionID and NotRestored name, in the text output only, what is
	// not restored, one line each: a partial rollback's steps left in place
	// because no rollback restores them, or what the record of a member
	// --start did not roll back shows. The JSON output carries them in
	// warning.
	TransactionID string   `json:"-"`
	NotRestored   []string `json:"-"`
	// Partial marks a rollback that ran without error but did NOT fully revert
	// the host (RollbackResult.PartialRestore) — e.g. a staged audit rule the
	// host loaded after a reboot cannot be unloaded until the next reboot. The
	// on-disk change is reverted; the running state is not yet.
	Partial bool `json:"partial,omitempty"`
	// RuntimePending marks a partial rollback recorded as runtime residue:
	// the files the change wrote are restored, running state is not, and
	// --start went on to the older transactions.
	RuntimePending bool `json:"runtime_pending,omitempty"`
	// AcceptedUnrestorable marks a partial rollback recorded as restored past
	// newer changes no rollback restores, which --accept-unrestorable named:
	// its saved state is restored, it may have written over those changes
	// (Warning names them), and --start went on to the older transactions.
	AcceptedUnrestorable bool   `json:"accepted_unrestorable,omitempty"`
	Error                string `json:"error,omitempty"`
	// Warning carries a best-effort-recording notice: the host was reverted
	// but the rollback outcome could not be written to the transaction log; or,
	// for a partial restore, the reason the revert is incomplete.
	Warning string `json:"warning,omitempty"`
	// Steps says what became of each step's inverse. It is text only: the
	// JSON keeps its shape.
	Steps []rollbackoutcome.Step `json:"-"`
}

// validateRollbackStart rejects a session that must not be rolled back and
// returns its revertible transactions, newest first, and the members outside
// them that may have changed the host and are not known to be restored.
//
// It runs BEFORE any host connection is opened, and deliberately opens its own
// short-lived store handle to do so. A usage error (wrong subcommand, missing
// or mismatched hostname) must never reach out to a host: connecting first
// would make an invalid request cost an SSH round trip, and would touch a host
// the operator is not entitled to target with this session.
func validateRollbackStart(ctx context.Context, dbPath string, sessID uuid.UUID, hostCfg api.HostConfig) (store.SessionRollbackPlan, []kensa.MemberNotRestored, error) {
	svc, err := kensa.DefaultWithEngineOptions(ctx, dbPath, engine.WithStorePath(printedStorePath(dbPath)))
	if err != nil {
		return store.SessionRollbackPlan{}, nil, fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = svc.Close() }()

	// Session-aware queries run through the service's own store handle
	// (svc.GetSession, svc.SessionRollbackPlan, svc.NewerRevertible) rather
	// than a second SQLite handle on the same WAL database.
	sess, err := svc.GetSession(ctx, sessID)
	if err != nil {
		return store.SessionRollbackPlan{}, nil, cleanSessionLookupError(sessID, err, "try 'kensa rollback --list' or 'kensa list sessions'")
	}
	// Defense-in-depth: peer review caught that
	// `kensa check --store` sessions write committed for
	// "rule passed" without capturing pre-state. Calling
	// svc.Rollback on those would silently report success
	// while doing nothing. RollbackableSessions filters
	// these out of --list, but a direct `--start <check-id>`
	// would still reach this path. Reject explicitly.
	if sess.Subcommand != "remediate" {
		return store.SessionRollbackPlan{}, nil, NewUsageError(fmt.Sprintf(
			"session %s was created by 'kensa %s', not 'remediate' — only remediate sessions have pre-state to roll back",
			sessID, sess.Subcommand))
	}
	// Hostname guard. Reject the cross-host case AND the
	// empty-hostname case (legacy backfill / unknown host).
	// Without this, a backfilled session with empty hostname
	// would silently execute against ANY --host the operator
	// names — exactly the wrong-state-on-wrong-host risk
	// C-03 names as a usage error. R1 peer review.
	if sess.Hostname == "" {
		return store.SessionRollbackPlan{}, nil, NewUsageError(fmt.Sprintf(
			"session %s has no recorded hostname (legacy backfill?); cannot safely target it for rollback",
			sessID))
	}
	if sess.Hostname != hostCfg.Hostname {
		return store.SessionRollbackPlan{}, nil, NewUsageError(fmt.Sprintf(
			"hostname mismatch: session was on %q but --host is %q (rolling back across hosts is rejected)",
			sess.Hostname, hostCfg.Hostname))
	}

	plan, err := sessionRollbackPlan(ctx, svc, sessID)
	if err != nil {
		return plan, nil, err
	}
	outside, err := svc.MembersNotRestored(ctx, sessID, plan.Refs)
	if err != nil {
		return store.SessionRollbackPlan{}, nil, fmt.Errorf("refusing to roll back session %s; nothing was changed: could not read whether the members it does not roll back are restored: %w", sessID, err)
	}
	return plan, outside, nil
}

// addOutsideMembers counts each member in outside partial, not succeeded,
// stating what its record shows. --start did not roll it back, and does not
// count it in Attempted: Partial counts it, and PerTxn lists it with its
// rule, success false, partial true and the warning.
func addOutsideMembers(result *rollbackStartResult, outside []kensa.MemberNotRestored) {
	for _, m := range outside {
		result.Partial++
		result.outside++
		if m.UnfinishedOnly {
			result.unfinishedOnly++
		}
		result.PerTxn = append(result.PerTxn, rollbackStartTxnEntry{
			RuleID: m.Ref.RuleID, Success: false, Partial: true,
			Warning: fmt.Sprintf("not rolled back by --start (status %s); %s; check the host with kensa check",
				m.Status, strings.Join(m.Lines, "; ")),
			TransactionID: m.Ref.TxnID.String(), NotRestored: m.Lines,
		})
	}
}

// sessionRollbackPlan reads the session's revertible transactions newest
// first. It refuses, before any host connection and before anything is
// rolled back, a session whose order cannot be established, and a session
// with a transaction outside it, on the same host, that may still hold a
// change made after the session's oldest transaction: the engine would
// refuse part of the session underneath it.
func sessionRollbackPlan(ctx context.Context, svc *kensa.Service, sessID uuid.UUID) (store.SessionRollbackPlan, error) {
	plan, err := svc.SessionRollbackPlan(ctx, sessID)
	if errors.Is(err, store.ErrRollbackOrderUnknown) {
		return store.SessionRollbackPlan{}, fmt.Errorf("refusing to roll back session %s; nothing was changed: %w. Kensa cannot tell which of these changes came last, so it undoes none of them out of order; check the host by hand", sessID, err)
	}
	if err != nil || len(plan.Refs) == 0 {
		return plan, err
	}
	oldest := plan.Refs[len(plan.Refs)-1].TxnID
	found, err := svc.NewerRevertible(ctx, oldest)
	if err != nil {
		return store.SessionRollbackPlan{}, fmt.Errorf("refusing to roll back session %s; nothing was changed: could not check for newer transactions on the host: %w", sessID, err)
	}
	inPlan := map[uuid.UUID]bool{}
	for _, ref := range plan.Refs {
		inPlan[ref.TxnID] = true
	}
	// found is newest first. Every transaction down to the oldest one outside
	// the plan must be undone first, the session's own newer ones included:
	// one of them may hold a change made over that outside one, and a
	// rollback of it would be refused in turn.
	last := -1
	for i, n := range found {
		if !inPlan[n.TransactionID] {
			last = i
		}
	}
	if last >= 0 {
		return store.SessionRollbackPlan{}, errors.New(engine.NewerRevertibleSessionAdvice(sessID.String(), found[:last+1], engine.RollbackCommand(ctx)))
	}
	// A transaction that may hold a change no rollback restores, which
	// rolling the session back may write over, is refused unless
	// --accept-unrestorable names exactly those transactions: one outside the
	// session, a member not in the plan, and a member of the plan newer than
	// another. Checked here against the whole session, so no member is
	// refused for it after another was rolled back.
	holders, err := svc.UnrestorableHoldersForSession(ctx, sessID, plan.Refs)
	if err != nil {
		return store.SessionRollbackPlan{}, fmt.Errorf("refusing to roll back session %s; nothing was changed: could not check for newer changes no rollback restores on the host: %w", sessID, err)
	}
	accepted := api.AcceptedUnrestorable(ctx)
	if (len(holders) > 0 || len(accepted) > 0) && !engine.AcceptanceCovers(accepted, holders, true) {
		return store.SessionRollbackPlan{}, errors.New(engine.UnrestorableNewerAdvice(fmt.Sprintf("session %s", sessID), fmt.Sprintf("%s --start %s", engine.RollbackCommand(ctx), sessID), holders, accepted))
	}
	return plan, nil
}

// txnRollbacker undoes one transaction of the session being rolled back.
type txnRollbacker func(ctx context.Context, txnID uuid.UUID) (*api.RollbackResult, error)

// residueReader reports whether a transaction's latest rollback restored its
// state on disk and left only runtime residue (see
// [kensa.Service.RuntimeResidueStanding]).
type residueReader func(ctx context.Context, txnID uuid.UUID) (bool, error)

// hostRollback is what --start undoes transactions with.
type hostRollback struct {
	rollback        txnRollbacker
	residueStanding residueReader
	// acceptedStanding reports whether a transaction's rollback is recorded
	// as restored past newer changes no rollback restores, accepted with
	// --accept-unrestorable.
	acceptedStanding residueReader
	// notRestored returns the steps of a transaction a manual rollback left
	// in place because no rollback restores them (see
	// [kensa.Service.NotRestored]).
	notRestored func(ctx context.Context, txnID uuid.UUID) ([]string, error)
}

// openTxnRollbacker connects to the host and returns the rollbacker --start
// uses, and a function that releases it. Tests replace it to drive
// runRollbackStart's outcome and exit paths without a host.
//
// It opens the agent itself, and only its caller decides whether there is any
// work worth connecting for. Without the agent the transport fails the
// handlers' type assertions and they take their shell fallbacks, so the
// rollback stops being the inverse of the apply. See openAgentOptions.
var openTxnRollbacker = func(ctx context.Context, dbPath string, sessID uuid.UUID, hostCfg api.HostConfig, ids []uuid.UUID) (hostRollback, func(), error) {
	// Every transaction passes the target-identity check before the first
	// inverse, or the whole session is refused with no host work.
	outcome, observed, err := precheckRollbackTargets(ctx, dbPath, hostCfg, ids, "", sessID)
	if err != nil {
		return hostRollback{}, nil, err
	}
	engineOpts, agentCleanup, err := openAgentOptions(ctx, hostCfg, outcome, observed)
	if err != nil {
		return hostRollback{}, nil, err
	}
	engineOpts = append(engineOpts, engine.WithStorePath(printedStorePath(dbPath)))
	engineOpts = append(engineOpts, rollbackTxnEngineOptions()...)
	svc, err := kensa.DefaultWithEngineOptions(ctx, dbPath, engineOpts...)
	if err != nil {
		agentCleanup()
		return hostRollback{}, nil, fmt.Errorf("open store: %w", err)
	}
	h := hostRollback{
		rollback: func(ctx context.Context, txnID uuid.UUID) (*api.RollbackResult, error) {
			return svc.RollbackCheckedTarget(ctx, hostCfg, txnID, api.RollbackTargetOptions{})
		},
		residueStanding: svc.RuntimeResidueStanding,
		acceptedStanding: func(ctx context.Context, txnID uuid.UUID) (bool, error) {
			notes, err := svc.UnrestorableAccepted(ctx, txnID)
			return len(notes) > 0, err
		},
		notRestored: svc.NotRestored,
	}
	return h, func() { _ = svc.Close(); agentCleanup() }, nil
}

// rollbackNewestFirst undoes refs in the order given, newest first. It stops
// at the first rollback that fails, and at the first partial one not
// recorded as runtime residue. Every older transaction is then left in place
// and listed as not attempted: its saved pre-state is the state the newer
// change was made over, so restoring it while the newer change's files are
// not restored can leave the host in neither state. A partial rollback
// recorded as runtime residue (the files restored, running state not
// reconciled) is counted as partial, and the older ones still run.
func rollbackNewestFirst(ctx context.Context, refs []store.TxnRef, h hostRollback, result *rollbackStartResult) {
	for i, ref := range refs {
		result.Attempted++
		observed, report := rollbackoutcome.Begin(ctx)
		res, err := h.rollback(observed, ref.TxnID)
		outcome, entry := classifyRollbackOutcome(ref.RuleID, res, err)
		entry.Steps = report.Steps()
		switch outcome {
		case rollbackFailed:
			result.Failed++
		case rollbackPartial:
			result.Partial++
		case rollbackSucceeded:
			result.Succeeded++
		}
		if entry.Error != "" {
			fmt.Fprintf(os.Stderr, "kensa rollback --start: %s rollback failed or could not be confirmed: %s\n", ref.RuleID, entry.Error)
		} else if entry.Warning != "" {
			fmt.Fprintf(os.Stderr, "kensa rollback --start: %s: %s\n", ref.RuleID, entry.Warning)
		}
		if outcome == rollbackPartial {
			residue, accepted := residueOnly(ctx, h, ref), acceptedOnly(ctx, h, ref)
			left := notRestoredOnly(ctx, h, ref, res)
			for i := range left {
				left[i] += " was not restored: no rollback restores it"
			}
			if residue || accepted || len(left) > 0 {
				entry.RuntimePending, entry.AcceptedUnrestorable = residue, accepted
				entry.TransactionID, entry.NotRestored = ref.TxnID.String(), left
				result.PerTxn = append(result.PerTxn, entry)
				continue
			}
		}
		result.PerTxn = append(result.PerTxn, entry)
		if outcome != rollbackSucceeded {
			for _, older := range refs[i+1:] {
				result.NotAttempted = append(result.NotAttempted, rollbackStartSkipped{RuleID: older.RuleID, TransactionID: older.TxnID.String()})
			}
			return
		}
	}
}

// notRestoredOnly returns the steps of ref that its partial rollback, res,
// left in place because no rollback restores them, as the log records them.
// The rollback restored the rest, and the steps it left were checked against
// the older members before any change, so --start goes on. A read that fails,
// or a partial for another reason, returns nothing: --start then stops.
func notRestoredOnly(ctx context.Context, h hostRollback, ref store.TxnRef, res *api.RollbackResult) []string {
	if h.notRestored == nil || res == nil || !strings.Contains(res.Detail, "was not restored: no rollback restores it") {
		return nil
	}
	left, err := h.notRestored(ctx, ref.TxnID)
	if err != nil {
		return nil
	}
	return left
}

// residueOnly reports whether ref's partial rollback is recorded as runtime
// residue only. A read that fails counts as not: --start then stops.
func residueOnly(ctx context.Context, h hostRollback, ref store.TxnRef) bool {
	if h.residueStanding == nil {
		return false
	}
	standing, err := h.residueStanding(ctx, ref.TxnID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kensa rollback --start: %s: could not read whether its partial rollback left only runtime state (%v); stopping\n", ref.RuleID, err)
		return false
	}
	return standing
}

// acceptedOnly reports whether ref's partial rollback is recorded as
// restored past accepted newer changes no rollback restores. A read that
// fails counts as not: --start then stops.
func acceptedOnly(ctx context.Context, h hostRollback, ref store.TxnRef) bool {
	if h.acceptedStanding == nil {
		return false
	}
	standing, err := h.acceptedStanding(ctx, ref.TxnID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kensa rollback --start: %s: could not read whether its rollback was recorded past accepted changes (%v); stopping\n", ref.RuleID, err)
		return false
	}
	return standing
}

func runRollbackStart(ctx context.Context, dbPath string, sessID uuid.UUID, hostCfg api.HostConfig, format string, quiet bool) error {
	plan, outside, err := validateRollbackStart(ctx, dbPath, sessID, hostCfg)
	if err != nil {
		return err
	}

	result := rollbackStartResult{SessionID: sessID.String()}
	for _, ref := range plan.FilesRestored {
		result.FilesRestored = append(result.FilesRestored, rollbackStartSkipped{RuleID: ref.RuleID, TransactionID: ref.TxnID.String()})
	}
	for _, ref := range plan.KeptOutputsAccepted {
		result.KeptOutputsAccepted = append(result.KeptOutputsAccepted, rollbackStartSkipped{RuleID: ref.RuleID, TransactionID: ref.TxnID.String()})
	}
	// A session with nothing committed has no host work to do. Reach out only
	// when there is something to undo, so an empty session neither pays for an
	// SSH round trip nor fails when the host is simply unreachable.
	if len(plan.Refs) > 0 {
		result.Order = string(plan.Source)
		ids := make([]uuid.UUID, 0, len(plan.Refs))
		for _, ref := range plan.Refs {
			ids = append(ids, ref.TxnID)
		}
		h, release, err := openTxnRollbacker(ctx, dbPath, sessID, hostCfg, ids)
		if err != nil {
			return err
		}
		rollbackNewestFirst(engine.WithRollbackSession(ctx, sessID.String()), plan.Refs, h, &result)
		release()
	}
	addOutsideMembers(&result, outside)

	out := bodyOut(quiet)
	if format == "json" {
		jw, _ := output.JSONValueWriterFor("json")
		if err := jw.WriteJSONValue(out, result); err != nil {
			return err
		}
	} else {
		writeRollbackStartText(out, &result)
	}

	return rollbackStartExit(&result)
}

// rollbackStartExit is --start's exit: an error, and so a non-zero exit,
// when any rollback failed or was partial, or a member it did not roll back
// may have changed the host and is not known to be restored, since the host
// is then not known to be back at the session's starting state.
func rollbackStartExit(r *rollbackStartResult) error {
	if r.Failed == 0 && r.Partial == 0 {
		return nil
	}
	msg := fmt.Sprintf("%d failed and %d partial of %d transaction rollback(s) attempted; %d older transaction(s) not attempted",
		r.Failed, r.Partial-r.outside, r.Attempted, len(r.NotAttempted))
	if n := r.outside - r.unfinishedOnly; n > 0 {
		msg += fmt.Sprintf("; %d member(s) not rolled back may have changed the host and are not known to be restored", n)
	}
	if r.unfinishedOnly > 0 {
		msg += fmt.Sprintf("; %d member(s) not rolled back have a run unfinished on the host", r.unfinishedOnly)
	}
	return errors.New(msg)
}

func writeRollbackStartText(w io.Writer, r *rollbackStartResult) {
	fmt.Fprintf(w, "kensa rollback --start %s\n", r.SessionID)
	writeRollbackOrderLine(w, r.Order)
	fmt.Fprintf(w, "  attempted:  %d\n", r.Attempted)
	fmt.Fprintf(w, "  succeeded:  %d\n", r.Succeeded)
	if r.Partial > 0 && r.outside > 0 {
		fmt.Fprintf(w, "  partial:    %d (not fully reverted, %d of them not rolled back by --start; see the warnings)\n", r.Partial, r.outside)
	} else if r.Partial > 0 {
		fmt.Fprintf(w, "  partial:    %d (not fully reverted; see the warnings)\n", r.Partial)
	}
	fmt.Fprintf(w, "  failed:     %d\n", r.Failed)
	for _, e := range r.PerTxn {
		if e.Warning != "" {
			fmt.Fprintf(w, "  warning:    %s: %s\n", e.RuleID, e.Warning)
		}
	}
	left := false
	for _, e := range r.PerTxn {
		for _, line := range e.NotRestored {
			fmt.Fprintf(w, "  not restored: %s %s: %s\n", e.RuleID, e.TransactionID, line)
			left = true
		}
	}
	if left {
		fmt.Fprintln(w, "  check the host with kensa check, and remediate again where the change is still needed")
	}
	if r.Failed > 0 {
		fmt.Fprintln(w, "\n  failures:")
		// A partial entry is not a failure: it is counted in partial and,
		// for a member --start did not roll back, listed on its "not
		// restored:" lines.
		for _, e := range r.PerTxn {
			if !e.Success && !e.Partial {
				fmt.Fprintf(w, "    %s: %s\n", e.RuleID, e.Error)
			}
		}
	}
	var pending []string
	for _, e := range r.PerTxn {
		if e.RuntimePending {
			pending = append(pending, e.RuleID)
		}
	}
	if len(pending) > 0 {
		fmt.Fprintf(w, "\n  files restored, running state pending: %s\n", strings.Join(pending, ", "))
		fmt.Fprintln(w, "  next step: apply the remedy each warning names to bring the running state back (a reboot reloads the restored files, which is not always the running state before the change); recorded runtime residue alone does not stop older eligible rollbacks, and a later --start does not restore these files again")
	}
	var accepted []string
	for _, e := range r.PerTxn {
		if e.AcceptedUnrestorable {
			accepted = append(accepted, e.RuleID)
		}
	}
	if len(accepted) > 0 {
		fmt.Fprintf(w, "\n  restored past accepted changes no rollback restores: %s\n", strings.Join(accepted, ", "))
		fmt.Fprintln(w, "  next step: check the host with kensa check; each warning names the newer transactions whose changes these rollbacks may have written over, and remediate again where they are needed")
	}
	writeStepOutcomes(w, r.PerTxn)
	if len(r.FilesRestored) > 0 {
		fmt.Fprintln(w, "\n  restored by an earlier rollback (files restored, running state not reconciled; not rolled back again):")
		for _, e := range r.FilesRestored {
			fmt.Fprintf(w, "    %s (%s)\n", e.RuleID, e.TransactionID)
		}
	}
	if len(r.KeptOutputsAccepted) > 0 {
		fmt.Fprintln(w, "\n  rolled back except audit outputs kept, accepted with --accept-kept-outputs (not rolled back again; kensa rollback --info names the files kept):")
		for _, e := range r.KeptOutputsAccepted {
			fmt.Fprintf(w, "    %s (%s)\n", e.RuleID, e.TransactionID)
		}
	}
	if len(r.NotAttempted) > 0 {
		fmt.Fprintln(w, "\n  not attempted (a newer rollback did not report confirmed completion, so these older changes were left in place):")
		for _, e := range r.NotAttempted {
			fmt.Fprintf(w, "    %s (%s)\n", e.RuleID, e.TransactionID)
		}
		fmt.Fprintf(w, "\n  next step: inspect the recorded history and host state for the rollback above; once resolved, run kensa rollback --start %s again for work still eligible\n", r.SessionID)
	}
}

// writeStepOutcomes says what became of each step of every transaction
// whose rollback did not complete.
func writeStepOutcomes(w io.Writer, entries []rollbackStartTxnEntry) {
	header := false
	for _, e := range entries {
		if e.Success || len(e.Steps) == 0 {
			continue
		}
		if !header {
			fmt.Fprintln(w, "\n  what became of each step:")
			header = true
		}
		for _, line := range stepOutcomeLines(e.Steps) {
			fmt.Fprintf(w, "    %s: %s\n", e.RuleID, line)
		}
	}
}

// stepOutcomeLines says, one line a step, what became of each step's
// inverse, with the detail of every step not restored.
func stepOutcomeLines(steps []rollbackoutcome.Step) []string {
	lines := make([]string, 0, len(steps))
	for _, st := range steps {
		line := fmt.Sprintf("step %d %s: %s", st.Index, st.Mechanism, st.Class.Words())
		if st.Class != rollbackoutcome.Restored && st.Detail != "" {
			line += ": " + st.Detail
		}
		lines = append(lines, line)
	}
	return lines
}

// writeRollbackOrderLine says what the newest-first order was taken from.
func writeRollbackOrderLine(w io.Writer, order string) {
	switch store.RollbackOrderSource(order) {
	case store.OrderStartSequence:
		fmt.Fprintln(w, "  order:      newest first, by start order")
	case store.OrderStartTime:
		fmt.Fprintln(w, "  order:      newest first, by recorded start time (the session predates the start order)")
	}
}

// rollbackOutcome is how one transaction's rollback is counted.
type rollbackOutcome int

const (
	rollbackFailed rollbackOutcome = iota
	rollbackPartial
	rollbackSucceeded
)

// classifyRollbackOutcome decides how one transaction's rollback is counted and
// what the operator is told.
//
// There are THREE ways a rollback can fail to revert the host and only two were
// handled. A transport or engine error, and a PartialRestore, were both
// counted. A handler that declines WITHOUT an error and without a partial —
// returning Success=false having issued nothing — fell through to "succeeded".
// The transposed-pre-state refusal has exactly that shape, and so does a
// restoration command that exits non-zero.
//
// The cost of the gap is not just a wrong number: the session stays
// rollback-able and nothing is recorded as refused, so an operator told
// "succeeded: 1" for a host that was never reverted will re-run --start
// indefinitely.
//
// It is a pure function so the classification can be tested without a live
// store, a host, or a constructed Service.
func classifyRollbackOutcome(ruleID string, res *api.RollbackResult, err error) (rollbackOutcome, rollbackStartTxnEntry) {
	if err != nil {
		return rollbackFailed, rollbackStartTxnEntry{RuleID: ruleID, Success: false, Error: err.Error()}
	}
	if res == nil {
		return rollbackFailed, rollbackStartTxnEntry{
			RuleID: ruleID, Success: false, Error: "rollback returned no result",
		}
	}
	// A PartialRestore (no error, but Success=false) means the host was NOT
	// fully reverted — e.g. a staged audit rule the host loaded after a reboot
	// cannot be unloaded until the next reboot. Counted distinctly; folding it
	// into "succeeded" would misreport an incomplete revert as clean.
	if res.PartialRestore {
		return rollbackPartial, rollbackStartTxnEntry{
			RuleID: ruleID, Success: false, Partial: true, Warning: res.Detail,
		}
	}
	if !res.Success {
		return rollbackFailed, rollbackStartTxnEntry{RuleID: ruleID, Success: false, Error: res.Detail}
	}
	entry := rollbackStartTxnEntry{RuleID: ruleID, Success: true}
	// Recording the rollback is best-effort: the host was reverted, but if the
	// engine could not write the outcome to the transaction log it flags a
	// WARNING in the detail. Surface it so the operator knows the log may still
	// show this transaction committed.
	if strings.Contains(res.Detail, "WARNING") {
		entry.Warning = res.Detail
	}
	return rollbackSucceeded, entry
}

// keptOutputsLabel is the text label of a transaction whose partial
// rollback, which kept the audit outputs, the operator accepted as final:
// detail is what that rollback recorded, naming the files kept and their
// sha256.
func keptOutputsLabel(detail string) string {
	label := "rolled back except audit outputs kept, accepted with --accept-kept-outputs"
	if detail == "" {
		return label
	}
	return label + ": " + detail
}
