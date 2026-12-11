package output

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/Hanalyx/kensa/api"
)

// textCapsWriter renders a CapabilitySet as a sorted check/cross list.
type textCapsWriter struct{}

func (textCapsWriter) Format() string { return "text" }

func (textCapsWriter) WriteCaps(w io.Writer, hostID string, caps api.CapabilitySet) error {
	names := make([]string, 0, len(caps))
	for k := range caps {
		names = append(names, k)
	}
	sort.Strings(names)
	if _, err := fmt.Fprintf(w, "Capabilities for %s:\n", hostID); err != nil {
		return err
	}
	for _, name := range names {
		mark := "✗"
		if caps[name] {
			mark = "✓"
		}
		if _, err := fmt.Fprintf(w, "  %s  %s\n", mark, name); err != nil {
			return err
		}
	}
	return nil
}

// textScanWriter renders a ScanResult as a grouped failure-first
// operator-readable layout per the C-022 rewrite. Rendering body
// lives in renderScanResult (text_scan.go) so the writer struct
// stays a thin dispatch shim.
type textScanWriter struct{}

func (textScanWriter) Format() string { return "text" }

func (textScanWriter) WriteScanResult(w io.Writer, hostID string, rules []*api.Rule, result *api.ScanResult) error {
	return renderScanResult(w, hostID, rules, result, ScanRenderOptions{})
}

// textRemediationWriter renders a RemediationResult as a tabular listing
// with a tally footer that counts each rule once, by its verdict.
type textRemediationWriter struct{}

func (textRemediationWriter) Format() string { return "text" }

// WriteRemediationResult lists each rule's verdict, from result.Outcomes,
// followed by what Kensa did for it, and tallies the rules by the same
// verdict, so every row is counted in the bucket it names and the buckets
// add up to the number of rules:
//
//	pass     applied (a verified commit), already-compliant
//	fail     staged (reboot required), rolled_back, refused (host
//	         unchanged: the handler refused before any change),
//	         stopped (host unchanged),
//	         failed after a later rule (a pass whose check failed when
//	         re-run after a later rule in the run may have changed the host)
//	error    errors, which include a commit the rule's check did not
//	         verify, a pass whose check could not run again after a later
//	         rule, a refusal after a check that could not run (named in
//	         parentheses as refused, host unchanged), and a rule with no
//	         outcome
//	skipped  skipped
//
// A row revised after a later rule, and a refused row, prints the
// outcome's Detail, which says why.
func (textRemediationWriter) WriteRemediationResult(w io.Writer, hostID string, rules []*api.Rule, result *api.RemediationResult) error {
	applied, alreadyCompliant, staged, rolledBack, refused, stopped, revisedFail, errs, refusedErrs, skipped := 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
	if _, err := fmt.Fprintf(w, "Remediation results for %s:\n\n", hostID); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  %-40s  %-20s\n", "RULE", "STATUS"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "  "+strings.Repeat("-", 65)); err != nil {
		return err
	}
	for i, txr := range result.Transactions {
		ruleID := ""
		if i < len(rules) {
			ruleID = rules[i].ID
		}
		// A row with no outcome has no verdict, and is counted as an error
		// rather than guessed from the transaction status.
		var o *api.RuleOutcome
		if i < len(result.Outcomes) {
			o = &result.Outcomes[i]
		}
		// A pass-shaped transaction (a verified commit or an already-compliant
		// record) whose outcome is not a pass was revised by the re-check
		// after a later rule: no other outcome comes from such a transaction.
		revised := o != nil && o.Status != api.CompliancePass && o.Status != api.ComplianceSkipped &&
			txr.Status == api.StatusCommitted && (txr.Verified || isAlreadyCompliantSkip(&txr))
		var row string
		switch {
		case o == nil:
			errs++
			row = "no verdict: " + remediationAction(&txr)
		case o.Status == api.CompliancePass:
			if isAlreadyCompliantSkip(&txr) {
				alreadyCompliant++
				row = "pass: already-compliant"
			} else {
				applied++
				row = "pass: applied"
			}
		case o.Status == api.ComplianceFail:
			switch {
			case revised:
				revisedFail++
			case txr.Status == api.StatusStaged:
				staged++
			case txr.Status == api.StatusRolledBack:
				rolledBack++
			case txr.Status == api.StatusRefused:
				refused++
			default:
				stopped++
			}
			row = "fail: " + remediationAction(&txr)
		case o.Status == api.ComplianceSkipped:
			skipped++
			row = "skipped"
			if o.SkipReason != api.SkipUnspecified {
				row += ": " + string(o.SkipReason)
			}
		default:
			errs++
			if txr.Status == api.StatusRefused {
				refusedErrs++
			}
			row = "error: " + remediationAction(&txr)
		}
		// A skip's transaction error is the legacy record of why it was
		// skipped, not a failure; every other row shows its error.
		if txr.Error != nil && (o == nil || o.Status != api.ComplianceSkipped) {
			row += ": " + truncate(txr.Error.Error(), 80)
		}
		if (revised || txr.Status == api.StatusRefused) && o != nil && o.Detail != "" {
			row += ": " + o.Detail
		}
		if _, err := fmt.Fprintf(w, "  %-40s  %-20s\n", truncate(ruleID, 40), row); err != nil {
			return err
		}
	}
	errCell := fmt.Sprintf("%d errors", errs)
	if refusedErrs > 0 {
		errCell += fmt.Sprintf(" (%d refused, host unchanged)", refusedErrs)
	}
	_, err := fmt.Fprintf(w, "\n  %d applied, %d already-compliant, %d staged (reboot required), %d rolled_back, %d refused (host unchanged), %d stopped (host unchanged), %d failed after a later rule, %s, %d skipped\n",
		applied, alreadyCompliant, staged, rolledBack, refused, stopped, revisedFail, errCell, skipped)
	return err
}

// remediationAction says what Kensa did for a rule, from its transaction.
func remediationAction(txr *api.TransactionResult) string {
	switch txr.Status {
	case api.StatusCommitted:
		switch {
		case isAlreadyCompliantSkip(txr):
			return "already-compliant"
		case txr.Verified:
			return "applied"
		}
		return "applied (unverified)"
	case api.StatusStaged:
		return "staged (reboot required)"
	case api.StatusErrored:
		if txr.HostUnchanged {
			return "stopped (host unchanged)"
		}
		return "errored"
	}
	return string(txr.Status)
}

// isAlreadyCompliantSkip reports whether the given TransactionResult is the
// scanner's "rule already passed pre-check; nothing to apply" record. These
// records are in-memory only — they are NOT persisted by the engine (no apply
// ran), so an operator inspecting kensa history won't see them. The summary
// count splits them out so the operator can distinguish "kensa did work" from
// "kensa verified state."
//
// This used to derive the fact by pattern-matching the record's shape: exactly
// one StepResult with Mechanism="check" and Detail containing the substring
// "already in desired state". That is the same workaround an external consumer
// would have to write, living inside Kensa, and it breaks the moment anyone
// rewords a human-readable Detail string. [api.TransactionResult.AlreadyCompliant]
// publishes the fact instead, so nobody has to guess at it.
//
// The shape check is retained as belt-and-braces for a result built by a code
// path that has not been updated to set the field. It is NOT, as an earlier
// version of this comment claimed, a decode path for older Kensa results:
// internal/output is unreachable by external consumers, WriteRemediationResult
// is called only from cmd/kensa with an in-process value, and nothing in the
// tree unmarshals JSON into a RemediationResult. Giving dead code a false
// reason to exist tells the next maintainer that the fragile string coupling
// this change removed is load-bearing.
func isAlreadyCompliantSkip(txr *api.TransactionResult) bool {
	if txr.AlreadyCompliant {
		return true
	}
	if len(txr.Steps) != 1 {
		return false
	}
	s := txr.Steps[0]
	return s.Mechanism == "check" && strings.Contains(s.Detail, "already in desired state")
}

// textHistoryWriter renders a transaction list as a fixed-width table.
type textHistoryWriter struct{}

func (textHistoryWriter) Format() string { return "text" }

func (textHistoryWriter) WriteHistory(w io.Writer, txns []api.TransactionRecord) error {
	if _, err := fmt.Fprintf(w, "%-36s  %-15s  %-25s  %-15s  %s\n",
		"TRANSACTION-ID", "STATUS", "RULE", "HOST", "FINISHED"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, strings.Repeat("-", 105)); err != nil {
		return err
	}
	for _, t := range txns {
		if _, err := fmt.Fprintf(w, "%-36s  %-15s  %-25s  %-15s  %s\n",
			t.ID,
			t.Status,
			truncate(t.RuleID, 25),
			truncate(t.HostID, 15),
			t.FinishedAt.Format(time.RFC3339),
		); err != nil {
			return err
		}
	}
	return nil
}

// truncate clips s to at most n display columns. Strings longer than
// n are cut to n-1 with a single horizontal-ellipsis appended; this
// keeps table columns visually stable when rule IDs or detail strings
// are long enough to overflow.
//
// The function is package-private because it is a presentation
// helper for the text writers; callers outside the package should
// not depend on its specific clipping rule.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
