package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/output"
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
					RuleID: t.RuleID, Status: t.Status,
				})
			}
		}
		out = append(out, row)
	}
	return out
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
				fmt.Fprintf(w, "    - %-40s %s\n", t.RuleID, t.Status)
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
				RuleID: t.RuleID, Status: t.Status,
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
		fmt.Fprintf(w, "    %-40s %s\n", t.RuleID, t.Status)
	}
}

// rollbackStartResult is the JSON shape returned by --start.
type rollbackStartResult struct {
	SessionID string `json:"session_id"`
	Attempted int    `json:"attempted"`
	Succeeded int    `json:"succeeded"`
	Partial   int    `json:"partial"`
	Failed    int    `json:"failed"`
	// Unconfirmed counts rollbacks whose restoration completion was lost:
	// whether they ran is not known.
	Unconfirmed int                     `json:"unconfirmed,omitempty"`
	PerTxn      []rollbackStartTxnEntry `json:"per_txn"`
}

type rollbackStartTxnEntry struct {
	RuleID  string `json:"rule_id"`
	Success bool   `json:"success"`
	// Partial marks a rollback that ran without error but did NOT fully revert
	// the host (RollbackResult.PartialRestore) — e.g. a staged audit rule the
	// host loaded after a reboot cannot be unloaded until the next reboot. The
	// on-disk change is reverted; the running state is not yet.
	Partial bool `json:"partial,omitempty"`
	// Unconfirmed marks a rollback whose restoration completion was lost.
	Unconfirmed bool   `json:"unconfirmed,omitempty"`
	Error       string `json:"error,omitempty"`
	// Warning carries a best-effort-recording notice: the host was reverted
	// but the rollback outcome could not be written to the transaction log; or,
	// for a partial restore, the reason the revert is incomplete.
	Warning string `json:"warning,omitempty"`
}

// runRollbackStart implements `kensa rollback --start
// SESSION_ID` (C-049). Iterates committed transactions in the
// session (earliest-first via store.CommittedTxnIDs) and rolls
// each back via svc.Rollback. Continues on per-txn failure;
// final exit code is 0 if all succeeded, 1 if any failed.
//
// Hostname guard: if session.Hostname is non-empty and !=
// hostCfg.Hostname, rejects with a usage error. Rolling back
// host-A's session against host-B is almost never what the
// operator meant.
// validateRollbackStart rejects a session that must not be rolled back and
// returns the committed transactions to undo.
//
// It runs BEFORE any host connection is opened, and deliberately opens its own
// short-lived store handle to do so. A usage error (wrong subcommand, missing
// or mismatched hostname) must never reach out to a host: connecting first
// would make an invalid request cost an SSH round trip, and would touch a host
// the operator is not entitled to target with this session.
func validateRollbackStart(ctx context.Context, dbPath string, sessID uuid.UUID, hostCfg api.HostConfig) ([]store.TxnRef, error) {
	svc, err := kensa.Default(ctx, dbPath)
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = svc.Close() }()

	// Session-aware queries run through the service's own store handle
	// (svc.GetSession / svc.CommittedTxnIDs) rather than a second SQLite handle
	// on the same WAL database — the service now exposes them directly.
	sess, err := svc.GetSession(ctx, sessID)
	if err != nil {
		return nil, cleanSessionLookupError(sessID, err, "try 'kensa rollback --list' or 'kensa list sessions'")
	}
	// Defense-in-depth: peer review caught that
	// `kensa check --store` sessions write committed for
	// "rule passed" without capturing pre-state. Calling
	// svc.Rollback on those would silently report success
	// while doing nothing. RollbackableSessions filters
	// these out of --list, but a direct `--start <check-id>`
	// would still reach this path. Reject explicitly.
	if sess.Subcommand != "remediate" {
		return nil, NewUsageError(fmt.Sprintf(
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
		return nil, NewUsageError(fmt.Sprintf(
			"session %s has no recorded hostname (legacy backfill?); cannot safely target it for rollback",
			sessID))
	}
	if sess.Hostname != hostCfg.Hostname {
		return nil, NewUsageError(fmt.Sprintf(
			"hostname mismatch: session was on %q but --host is %q (rolling back across hosts is rejected)",
			sess.Hostname, hostCfg.Hostname))
	}

	return svc.CommittedTxnIDs(ctx, sessID)
}

// rollbackTxns undoes each committed transaction of a session, accumulating
// per-transaction outcomes into result.
//
// It opens the agent itself, and only its caller decides whether there is any
// work worth connecting for. Without the agent the transport fails the
// handlers' type assertions and they take their shell fallbacks, so the
// rollback stops being the inverse of the apply. See openAgentOptions.
func rollbackTxns(ctx context.Context, dbPath string, hostCfg api.HostConfig, txnRefs []store.TxnRef, result *rollbackStartResult) error {
	engineOpts, agentCleanup, err := openAgentOptions(ctx, hostCfg)
	if err != nil {
		return err
	}
	defer agentCleanup()

	svc, err := kensa.DefaultWithEngineOptions(ctx, dbPath, engineOpts...)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = svc.Close() }()

	for _, ref := range txnRefs {
		result.Attempted++
		res, err := svc.Rollback(ctx, hostCfg, ref.TxnID)
		outcome, entry := classifyRollbackOutcome(ref.RuleID, res, err)
		switch outcome {
		case rollbackFailed:
			result.Failed++
		case rollbackPartial:
			result.Partial++
		case rollbackSucceeded:
			result.Succeeded++
		case rollbackUnconfirmed:
			result.Unconfirmed++
			entry.Warning = fmt.Sprintf("%s; whether the restoration ran is not known: %s, then run kensa recover --host %s --txn %s --acknowledge-quiescence, with the connection flags you use to reach it, and kensa rollback --txn %s for the steps still pending",
				entry.Warning, store.QuiescenceAcknowledgmentPrecondition, hostCfg.Hostname, ref.TxnID, ref.TxnID)
			fmt.Fprintf(os.Stderr, "kensa rollback --start: %s rollback unconfirmed: %s\n", ref.RuleID, entry.Warning)
			result.PerTxn = append(result.PerTxn, entry)
			continue
		}
		if entry.Error != "" {
			fmt.Fprintf(os.Stderr, "kensa rollback --start: %s rollback failed: %s\n", ref.RuleID, entry.Error)
		} else if entry.Warning != "" {
			fmt.Fprintf(os.Stderr, "kensa rollback --start: %s: %s\n", ref.RuleID, entry.Warning)
		}
		result.PerTxn = append(result.PerTxn, entry)
	}
	return nil
}

func runRollbackStart(ctx context.Context, dbPath string, sessID uuid.UUID, hostCfg api.HostConfig, format string, quiet bool) error {
	txnRefs, err := validateRollbackStart(ctx, dbPath, sessID, hostCfg)
	if err != nil {
		return err
	}

	result := rollbackStartResult{SessionID: sessID.String()}
	// A session with nothing committed has no host work to do. Reach out only
	// when there is something to undo, so an empty session neither pays for an
	// SSH round trip nor fails when the host is simply unreachable.
	if len(txnRefs) > 0 {
		if err := rollbackTxns(ctx, dbPath, hostCfg, txnRefs, &result); err != nil {
			return err
		}
	}

	out := bodyOut(quiet)
	if format == "json" {
		jw, _ := output.JSONValueWriterFor("json")
		if err := jw.WriteJSONValue(out, result); err != nil {
			return err
		}
	} else {
		writeRollbackStartText(out, &result)
	}

	if result.Failed > 0 || result.Unconfirmed > 0 {
		return fmt.Errorf("%d/%d transaction rollback(s) failed and %d unconfirmed", result.Failed, result.Attempted, result.Unconfirmed)
	}
	return nil
}

func writeRollbackStartText(w io.Writer, r *rollbackStartResult) {
	fmt.Fprintf(w, "kensa rollback --start %s\n", r.SessionID)
	fmt.Fprintf(w, "  attempted:  %d\n", r.Attempted)
	fmt.Fprintf(w, "  succeeded:  %d\n", r.Succeeded)
	if r.Partial > 0 {
		fmt.Fprintf(w, "  partial:    %d (disk reverted; running state clears on reboot)\n", r.Partial)
	}
	if r.Unconfirmed > 0 {
		fmt.Fprintf(w, "  unconfirmed: %d (a restoration ran, but its completion was lost)\n", r.Unconfirmed)
	}
	fmt.Fprintf(w, "  failed:     %d\n", r.Failed)
	for _, e := range r.PerTxn {
		if e.Warning != "" {
			fmt.Fprintf(w, "  warning:    %s: %s\n", e.RuleID, e.Warning)
		}
	}
	if r.Failed > 0 {
		fmt.Fprintln(w, "\n  failures:")
		for _, e := range r.PerTxn {
			if !e.Success {
				fmt.Fprintf(w, "    %s: %s\n", e.RuleID, e.Error)
			}
		}
	}
}

// rollbackOutcome is how one transaction's rollback is counted.
type rollbackOutcome int

const (
	rollbackFailed rollbackOutcome = iota
	rollbackPartial
	rollbackSucceeded
	rollbackUnconfirmed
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
	// A restoration whose completion was lost may or may not have run: it
	// is not counted as failed, and its acknowledgment is named.
	if !res.Success && strings.Contains(res.Detail, engine.CompletionUnknownReason) {
		return rollbackUnconfirmed, rollbackStartTxnEntry{RuleID: ruleID, Success: false, Unconfirmed: true, Warning: res.Detail}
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
