// Package auditruleset implements the audit_rule_set handler:
// write an audit rule to /etc/audit/rules.d/ and load it into the kernel.
// Capture records whether the rule file existed and its prior content for
// rollback, and the state of /etc/audit/audit.rules and audit.rules.prev,
// which the shell path's augenrules --load rewrites (outputs.go). Spec:
// specs/handlers/audit_rule_set.spec.yaml.
//
// Dual path: when the transport implements auditnl.AuditTransport (agent
// mode with AUDIT netlink available) the handler loads each rule line into
// the running kernel via AUDIT_ADD_RULE and writes the drop-in atomically
// (fsatomic), instead of shelling out to augenrules. The netlink model is
// ADDITIVE per-rule (it loads this rule's lines into the kernel's flat
// rule list) rather than augenrules' whole-rules.d compile-and-load — so
// Capture records exactly which lines were NOT already loaded ("added_rules")
// and Rollback deletes only those, never a rule another drop-in owns.
// When netlink cannot be opened (no privilege / no audit, or an immutable
// audit config), the handler falls back to the augenrules shell path —
// which a host without netlink access behaves identically to before.
package auditruleset

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/auditnl"
	"github.com/Hanalyx/kensa/internal/agent/kernelio"
	"github.com/Hanalyx/kensa/internal/check"
	"github.com/Hanalyx/kensa/internal/pathguard"
	"github.com/Hanalyx/kensa/internal/prestate"
	"github.com/Hanalyx/kensa/internal/restoration"
	"github.com/Hanalyx/kensa/internal/shellcapture"
)

// mechanism is the canonical handler name.
const mechanism = "audit_rule_set"

// auditFileMode is the drop-in file mode (audit rule files are sensitive).
const auditFileMode = 0o640

// defaultRulesDir is the standard drop-in location for auditd rules.
const defaultRulesDir = "/etc/audit/rules.d"

// defaultPersistFile is the drop-in path used when the rule does not
// specify persist_file. CIS-style hardening conventionally lands managed
// audit rules in a single Kensa-owned drop-in.
const defaultPersistFile = defaultRulesDir + "/99-kensa.rules"

// auditStatusCmd reads the audit subsystem status. The shell rollback path
// uses it to detect an immutable configuration (enabled 2): when the kernel
// refuses all rule changes, augenrules cannot reconcile the live ruleset, so
// the file-only restore is reported as a verified-partial rather than a
// silent success.
const auditStatusCmd = "auditctl -s 2>/dev/null"

// auditRulesScanCmd emits every watch/syscall rule LINE in the files augenrules
// compiles and loads at reboot: each *.rules file in /etc/audit/rules.d,
// followed through a symlink as augenrules reads it. The conflict guard
// compares a to-be-written rule against these (not just the live ruleset) so
// it also catches an unloaded pre-existing duplicate and a sibling staged to
// another file earlier in the same run. The pattern takes a flag written
// against its argument (-w/etc/x, -Aexit,always), which auditctl accepts.
// A rules.d directory that does not exist holds no rules and exits 0, but
// only when /etc/audit itself can be searched: otherwise the directory may
// exist unseen, and the scan exits 2. A rules.d the reader cannot list or
// search exits 2 too, since an unexpanded glob would read as no files. grep's exit 1 (no rule lines) is an
// empty scan; anything else, such as exit 2 for a file the reader cannot
// open, is returned so the guard refuses rather than skipping the scan.
const auditRulesScanCmd = "if [ ! -d " + defaultRulesDir + " ]; then [ -x /etc/audit ] && exit 0; exit 2; fi; " +
	"[ -r " + defaultRulesDir + " ] && [ -x " + defaultRulesDir + " ] || exit 2; " +
	"set -- " + defaultRulesDir + "/*.rules; [ -e \"$1\" ] || [ -L \"$1\" ] || exit 0; " +
	"grep -hE '^[[:space:]]*-(w|a|A)' \"$@\"; rc=$?; [ $rc -le 1 ] && exit 0; exit $rc"

// auditListCmd lists the loaded rules as auditctl prints them.
const auditListCmd = "auditctl -l"

// auditImmutableShell reports whether the live audit configuration is
// immutable (auditctl -s prints "enabled 2"). A read-back error or an
// unparseable status is treated as not-immutable (best-effort). Apply and
// Capture use it to choose the staged path; rollback uses
// auditStatusShell, which reports the read error.
func auditImmutableShell(ctx context.Context, transport api.Transport) bool {
	immutable, _ := auditStatusShell(ctx, transport)
	return immutable
}

// auditStatusShell reads whether the live audit configuration is immutable.
// A transport error, a non-zero exit, or output with no "enabled" line is
// an error: the caller cannot tell.
func auditStatusShell(ctx context.Context, transport api.Transport) (bool, error) {
	res, err := transport.Run(ctx, auditStatusCmd)
	if err != nil {
		return false, err
	}
	if !res.OK() {
		return false, fmt.Errorf("auditctl -s exited %d", res.ExitCode)
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "enabled" {
			return f[1] == "2", nil
		}
	}
	return false, errors.New("auditctl -s printed no enabled line")
}

// auditListShell reads the loaded rules with auditctl -l. A transport error,
// a non-zero exit, or no output at all is an error, never an empty listing:
// auditctl prints "No rules" when none are loaded.
func auditListShell(ctx context.Context, transport api.Transport) ([]string, error) {
	res, err := transport.Run(ctx, auditListCmd)
	if err != nil {
		return nil, err
	}
	if !res.OK() {
		return nil, fmt.Errorf("auditctl -l exited %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	if strings.TrimSpace(res.Stdout) == "" {
		return nil, errors.New("auditctl -l printed nothing")
	}
	return strings.Split(res.Stdout, "\n"), nil
}

// stagedImmutableDirective reports whether lines hold the -e 2 control line,
// which makes the audit configuration immutable when auditd loads it at boot.
func stagedImmutableDirective(lines []string) bool {
	for _, l := range lines {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "-e" && f[1] == "2" {
			return true
		}
	}
	return false
}

// stagedVerdict is the result of a staged rollback once the drop-in is
// restored. The host may have rebooted after Apply, so auditd may have
// loaded a staged rule, or set the immutable flag from a staged -e 2, and
// neither can be undone until the next boot. listed is the loaded ruleset
// and listErr the error reading it. bootImmutable reports whether a staged
// -e 2 took effect, and bootErr the error reading that. Any read error is a
// partial restore that names what could not be read: the restore is never
// reported clean unless the live state shows it.
func stagedVerdict(ctx context.Context, transport api.Transport, path string, fileAdded, listed []string, listErr error, bootImmutable bool, bootErr error, via string) *api.RollbackResult {
	partial := func(format string, a ...interface{}) *api.RollbackResult {
		restoration.RunningStateOnly(ctx)
		return &api.RollbackResult{
			Success:        false,
			PartialRestore: true,
			Detail:         fmt.Sprintf("audit_rule_set: removed staged drop-in %s, but ", path) + fmt.Sprintf(format, a...),
			ExecutedAt:     time.Now().UTC(),
		}
	}
	if bootErr != nil {
		return partial("the audit status could not be read, so whether the staged -e 2 took effect at boot is unknown: %v (%s)", bootErr, via)
	}
	if bootImmutable {
		return partial("the staged -e 2 made the audit config immutable at boot (host rebooted before rollback); it clears on next reboot (%s)", via)
	}
	if l := unshowableLine(fileAdded); l != "" {
		return partial("whether the staged control line %q took effect at a boot cannot be shown from the rule listing (%s)", l, via)
	}
	if listErr != nil {
		return partial("the loaded audit rules could not be read, so whether the host rebooted and loaded the staged rule is unknown: %v (%s)", listErr, via)
	}
	line, id, why, err := check.AuditLoadedAmong(ctx, transport, fileAdded, listed, via == "netlink")
	switch {
	case err != nil:
		return partial("whether the staged rule is loaded could not be read: %v (%s)", err, via)
	case id == check.AuditSame:
		return partial("the rule %q is loaded in the running kernel (host rebooted before rollback); this rollback does not unload a staged rule, and it clears on next reboot (%s)", line, via)
	case id == check.AuditUnresolved:
		return partial("a loaded rule may be the staged rule %q (%s), so the host may have loaded it at boot; runtime clears on next reboot (%s)", line, why, via)
	}
	return &api.RollbackResult{
		Success:    true,
		Detail:     fmt.Sprintf("audit_rule_set: restored %s (removed %d staged line(s)); no staged rule loaded (%s)", path, len(fileAdded), via),
		ExecutedAt: time.Now().UTC(),
	}
}

// Params is the decoded parameter struct for audit_rule_set.
type Params struct {
	// RuleFile is the absolute path of the drop-in file under
	// /etc/audit/rules.d/ to write (the schema "persist_file" key).
	// Optional in the contract; defaults to defaultPersistFile.
	RuleFile string
	// Rule is the complete audit rule line(s) to write. Required.
	Rule string
	// PersistOnly writes the drop-in and deliberately does NOT load into the
	// running kernel, terminating the transaction StatusStaged (PENDING
	// reboot).
	//
	// It exists for audit CONTROL directives rather than rules. `-e 2` makes
	// the audit configuration immutable: loading it blocks every later audit
	// change on that host until reboot, and no rollback can undo it, because
	// restoring the drop-in does not clear the kernel flag. Applying it at
	// runtime would therefore break the capture/rollback contract the engine
	// relies on. Persisting it and reporting PENDING reboot keeps that contract
	// and still converges the host at its next boot.
	//
	// This is the same shape as the immutable-host case below, declared by the
	// rule instead of detected from host state.
	PersistOnly bool
}

var errMissingRule = errors.New("audit_rule_set: params missing required 'rule'")

// decodeParams converts api.Params into the typed Params struct.
//
// Input keys follow the mechanism param contract (internal/mechanism):
// "rule" carries the
// audit rule text (required) and "persist_file" the absolute drop-in path
// (optional, defaulting to defaultPersistFile). The internal RuleFile field
// and the pre.Data["path"] capture key are unchanged so the capture/rollback
// round-trip stays byte-identical.
func decodeParams(p api.Params) (*Params, error) {
	if p == nil {
		return nil, errMissingRule
	}
	rule, ok := p["rule"].(string)
	if !ok || rule == "" {
		return nil, errMissingRule
	}
	persist := defaultPersistFile
	if v, ok := p["persist_file"]; ok {
		s, ok := v.(string)
		if !ok || s == "" {
			return nil, fmt.Errorf("audit_rule_set: 'persist_file' must be a non-empty string, got %T", v)
		}
		persist = s
	}
	persistOnly := false
	if v, ok := p["persist_only"]; ok {
		b, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("audit_rule_set: 'persist_only' must be a boolean, got %T", v)
		}
		persistOnly = b
	}
	return &Params{RuleFile: persist, Rule: rule, PersistOnly: persistOnly}, nil
}

// Handler implements the audit_rule_set mechanism.
type Handler struct{}

// New returns a fresh Handler.
func New() *Handler { return &Handler{} }

// Name returns the mechanism identifier "audit_rule_set".
func (h *Handler) Name() string { return mechanism }

// Capturable reports true.
func (h *Handler) Capturable() bool { return true }

// Apply writes the rule file to /etc/audit/rules.d/ and reloads
// the audit subsystem via `augenrules --load`. Idempotent: writing
// the same rule content twice is a no-op for augenrules.
func (h *Handler) Apply(ctx context.Context, transport api.Transport, params api.Params, pre *api.PreState) (*api.StepResult, error) {
	p, err := decodeParams(params)
	if err != nil {
		return nil, err
	}
	// Conflict guard: refuse to write a line that builds the same kernel rule,
	// key included, as a line already in some rules.d file, or one it cannot
	// show to be different. The duplicate collides at load ("Rule exists")
	// and aborts the audit ruleset load, which drops immutability at the next
	// reboot. Per the detect-the-conflict-don't-silently-apply contract,
	// surface it and stop; reconciling the existing rule is the operator's
	// decision, not Kensa's.
	if err := h.guardConflict(ctx, transport, p); err != nil {
		return nil, err
	}
	if at, ok := transport.(auditnl.AuditTransport); ok {
		res, err := h.applyNetlink(ctx, at, p, pre)
		if !errors.Is(err, auditnl.ErrAuditUnavailable) {
			return res, err
		}
		// Netlink unavailable (no privilege / immutable audit) → shell.
	}
	return h.applyShell(ctx, transport, p, pre)
}

// guardConflict returns a refusal, an error wrapping api.ErrRefused, when
// applying this rule could introduce a duplicate audit rule: a line this apply adds builds,
// on this host, the same kernel rule as a line already in some rules.d file
// (check.AuditRuleIdentity). At the next reboot augenrules would load both,
// the kernel would answer "Rule exists", and the load would abort and drop
// immutability. A pair the predicate cannot show to be distinct, because a
// fact it needs is not known, is refused the same way.
//
// Lines the same apply adds are compared with each other as well, since a
// rule whose own lines alias each other would collide the same way.
//
// The guard fails closed. When the target drop-in, the rules.d scan or the
// host facts the comparison depends on cannot be read, it refuses: an apply
// that cannot show it is not writing a duplicate does not write. The guard
// only reads, so every refusal is made before any change.
func (h *Handler) guardConflict(ctx context.Context, transport api.Transport, p *Params) error {
	refuse := func(format string, a ...interface{}) error {
		return refusal("audit_rule_set: not applied: " + fmt.Sprintf(format, a...))
	}
	existing, err := h.readFileShell(ctx, transport, p.RuleFile)
	if err != nil {
		return refuse("cannot read %s to check for a duplicate rule: %v", p.RuleFile, err)
	}
	// Only lines NOT already in this drop-in can introduce a NEW duplicate;
	// re-applying our own file is idempotent, not a conflict.
	_, fileAdded := mergeRuleLines(existing, auditnl.RuleLines(p.Rule))
	if len(fileAdded) == 0 {
		return nil
	}
	res, rerr := transport.Run(ctx, auditRulesScanCmd)
	if rerr != nil {
		return refuse("cannot read %s to check for a duplicate rule: %v", defaultRulesDir, rerr)
	}
	if !res.OK() {
		return refuse("cannot read %s to check for a duplicate rule (exit %d): %s", defaultRulesDir,
			res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	var onDisk []string
	for _, l := range strings.Split(res.Stdout, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			onDisk = append(onDisk, l)
		}
	}
	if len(onDisk) == 0 && len(fileAdded) < 2 {
		return nil
	}
	target, terr := check.ReadAuditTarget(ctx, transport, append(append([]string{}, fileAdded...), onDisk...))
	if terr != nil {
		return refuse("cannot read the host facts needed to compare audit rules: %v", terr)
	}
	for _, line := range fileAdded {
		for _, d := range onDisk {
			switch id, why := check.AuditRuleIdentity(line, d, target); id {
			case check.AuditSame:
				return refuse("conflict — %q builds the same kernel rule as %q already in %s; writing it to %s "+
					"would duplicate it and abort the audit load at reboot (reconcile the existing rule or accept "+
					"it as satisfying the control)", line, d, defaultRulesDir, p.RuleFile)
			case check.AuditUnresolved:
				return refuse("cannot show that %q and %q in %s are different kernel rules (%s); a duplicate would "+
					"abort the audit load at reboot", line, d, defaultRulesDir, why)
			}
		}
	}
	// Two lines this apply adds can also be one kernel rule, written two ways.
	for i, a := range fileAdded {
		for _, b := range fileAdded[i+1:] {
			switch id, why := check.AuditRuleIdentity(a, b, target); id {
			case check.AuditSame:
				return refuse("conflict — %q and %q in this rule build the same kernel rule; writing both to %s "+
					"would abort the audit load at reboot", a, b, p.RuleFile)
			case check.AuditUnresolved:
				return refuse("cannot show that %q and %q in this rule are different kernel rules (%s); a "+
					"duplicate would abort the audit load at reboot", a, b, why)
			}
		}
	}
	return nil
}

// applyNetlink loads into the kernel, via AUDIT_ADD_RULE, each rule line that
// is not already loaded, and writes the drop-in atomically.
//
// A failed Apply leaves no change. The engine reverses only the steps that
// succeeded, so this handler owns the undo of its own partial loads: when a
// load or the drop-in write fails after some lines were loaded, it unloads
// those lines before it returns the failure. The drop-in is written only
// after every load has succeeded, so a load failure leaves it as it was.
//
// Which lines to load is decided by unloadedLines, the same test Capture
// used to record added_rules, which are the lines Rollback unloads. When pre
// is a captured pre-state, Apply refuses, before loading anything, a kernel
// whose rule list no longer gives the set Capture recorded: loading a
// different set would leave Rollback unloading the wrong rules.
func (h *Handler) applyNetlink(ctx context.Context, at auditnl.AuditTransport, p *Params, pre *api.PreState) (*api.StepResult, error) {
	c, err := at.AuditClient()
	if err != nil {
		return nil, err // ErrAuditUnavailable propagates for fallback
	}
	defer c.Close()

	// Immutable audit config (enabled 2): the kernel refuses all runtime rule
	// loads until reboot. Positively detect it BEFORE attempting AddRule (which
	// would EPERM), stage the persist layer, and defer convergence to reboot.
	// The drop-in is fully captured, so rollback stays byte-perfect. A status
	// read error is non-fatal here: fall through to the normal load path, whose
	// AddRule failure is surfaced as a non-compliant StepResult.
	if p.PersistOnly {
		return h.stagePersistNetlink(ctx, at, p)
	}
	if enabled, serr := c.GetStatus(); serr == nil && enabled == 2 {
		return h.stagePersistNetlink(ctx, at, p)
	}

	loaded, gerr := c.GetRules()
	if gerr != nil {
		return nil, refusal(fmt.Sprintf("audit_rule_set: not applied: cannot list the loaded audit rules: %v", gerr))
	}
	toLoad, berr := unloadedLines(auditnl.RuleLines(p.Rule), loaded)
	if berr != nil {
		// A malformed rule line is a non-compliant outcome, not a
		// transport error.
		return &api.StepResult{Success: false, Detail: fmt.Sprintf("audit_rule_set: %v", berr)}, nil
	}
	if pre != nil && pre.Data != nil {
		want := addedRules(pre.Data["added_rules"])
		if got := lineTexts(toLoad); !sameLines(want, got) {
			return nil, refusal(fmt.Sprintf(
				"audit_rule_set: not applied: the loaded audit rules changed since capture "+
					"(capture found %d line(s) to load, %s; the kernel now gives %d, %s)",
				len(want), quoteLines(want), len(got), quoteLines(got)))
		}
	}

	// A line already loaded with the same wire is skipped above, so any
	// AddRule error fails the step. A parsed kernel refusal means the rule
	// was not loaded (auditnl.AddRuleRefused): "error adding audit rule:
	// <errno>" wrapping the errno, or go-libaudit's "rule exists", a plain error that does not
	// wrap EEXIST. After the wire check above, "rule exists" can be a rule
	// loaded since GetRules, a rule that repeats one of its own lines, or a
	// BuildRule wire the kernel rewrites on load, so the listing never shows
	// it. Tolerating it would leave the line in added_rules, and Rollback
	// would unload a copy this apply did not load. Every other AddRule error
	// (a failed send or receive, no reply, an unexpected ACK type or
	// sequence, an NLMSG_ERROR too short to hold an errno) can follow a load the kernel accepted, so that line is
	// unloaded and read back with the loads that succeeded.
	var done []pendingLine
	for _, pl := range toLoad {
		if aerr := c.AddRule(pl.wire); aerr != nil {
			undo, unconfirmed := done, false
			if !auditnl.AddRuleRefused(aerr) {
				undo, unconfirmed = append(append([]pendingLine{}, done...), pl), true
			}
			return &api.StepResult{Success: false, Detail: fmt.Sprintf(
				"audit_rule_set: load rule %q: %v; %s", pl.line, aerr, undoLoads(c, undo, unconfirmed))}, nil
		}
		done = append(done, pl)
	}

	// Merge this rule's lines into the (possibly shared) drop-in rather than
	// overwriting it — the shared-file clobber fix. Preserves sibling rules
	// grouped into the same file by CIS convention.
	existing, existed, rerr := at.ReadFileIfExists(p.RuleFile)
	if rerr != nil {
		return nil, fmt.Errorf("audit_rule_set: read %s for merge: %w; %s", p.RuleFile, rerr, undoLoads(c, done, false))
	}
	merged, _ := mergeRuleLines(existing, auditnl.RuleLines(p.Rule))
	if werr := kernelio.WriteFile(ctx, at, p.RuleFile, auditFileMode, []byte(merged)); werr != nil {
		// fsatomic can return an error after the new bytes are in place (a
		// sync after the rename fails), so put the drop-in back as well.
		return nil, fmt.Errorf("audit_rule_set: persist write: %w; %s; %s", werr,
			restoreDropin(ctx, at, p.RuleFile, existing, existed, werr), undoLoads(c, done, false))
	}
	return &api.StepResult{
		Success: true,
		Detail:  fmt.Sprintf("audit_rule_set: loaded rules into kernel + merged into %s (netlink)", p.RuleFile),
	}, nil
}

// pendingLine is a rule line with the kernel wire BuildRule makes of it.
type pendingLine struct {
	line string
	wire []byte
}

// unloadedLines is the one test of "already loaded" that Capture and Apply
// share: a line counts as loaded only when the wire BuildRule makes of it is
// byte-equal to a rule in the kernel's list. It returns the lines that are
// not loaded, in rule order. Capture records their text as added_rules, and
// Apply loads exactly them, so Rollback unloads only what Apply loaded.
func unloadedLines(lines []string, loaded [][]byte) ([]pendingLine, error) {
	var out []pendingLine
	for _, line := range lines {
		wire, err := auditnl.BuildRule(line)
		if err != nil {
			return nil, err
		}
		if !containsWire(loaded, wire) {
			out = append(out, pendingLine{line: line, wire: wire})
		}
	}
	return out, nil
}

// undoLoads unloads the lines this Apply loaded, newest first, and reports
// whether a read-back of the kernel's list shows them gone. unconfirmed says
// the newest line's load failed without a kernel answer, so it may or may
// not be loaded and is unloaded too. The read-back decides: go-libaudit
// v2.6.2's DeleteRule reads the kernel's reply but never parses its error
// code, so it returns nil even when the kernel refuses the unload. The
// read-back compares wires, so it relies on the kernel listing a rule with
// the wire BuildRule made of it. That was measured only on two hosts. On
// Rocky 9.8 (audit 3.1.5), each of 132 of the 134 rule lines of the corpus
// this change is based on was loaded both over netlink and with auditctl and
// listed with BuildRule's wire; the xattr b64 auid>=1000 line was already
// loaded (its boot-loaded copy listed with BuildRule's wire), and the Ubuntu
// ssh-keysign path rule (/usr/lib/openssh/ssh-keysign) does not load there.
// On RHEL 10.2 (audit 4.0.3), only an auditctl load was compared with
// BuildRule's wire: 134 of the 135 lines of the corpus of 2026-11-13 were
// measured, covering 133 of the 134 lines of this corpus; auditctl refused
// the Ubuntu ssh-keysign path rule, so that line was not measured.
func undoLoads(c auditnl.AuditClient, done []pendingLine, unconfirmed bool) string {
	if len(done) == 0 {
		return "this apply loaded no rule, so there is nothing to unload"
	}
	what := fmt.Sprintf("this apply's %d load(s)", len(done))
	if unconfirmed {
		what = fmt.Sprintf("this apply's %d load(s), counting the failed load whose result is unknown,", len(done))
	}
	for i := len(done) - 1; i >= 0; i-- {
		_ = c.DeleteRule(done[i].wire)
	}
	listed, err := c.GetRules()
	if err != nil {
		return fmt.Sprintf("tried to unload %s but could not list the rules to verify it (%v), so these may still "+
			"be loaded: %s", what, err, quoteLines(lineTexts(done)))
	}
	var left []string
	for _, pl := range done {
		if containsWire(listed, pl.wire) {
			left = append(left, pl.line)
		}
	}
	if len(left) > 0 {
		return fmt.Sprintf("the undo failed, these rule(s) this apply loaded or may have loaded are still listed: %s",
			quoteLines(left))
	}
	return what + " are no longer listed (verified)"
}

// writeIntact reports whether a file write error says the file was not
// changed. fsatomic marks most errors it returns before publishing with "(old
// bytes intact)", and an unlink that did not happen with "(file intact)". Any
// other error is checked by reading the file before any rewrite.
func writeIntact(err error) bool {
	s := err.Error()
	return strings.Contains(s, "old bytes intact") || strings.Contains(s, "(file intact)")
}

// restoreDropin puts the drop-in back as Apply read it after a failed write,
// the prior bytes or no file, unless the write did not change it. A write
// whose error says the old bytes are intact is left alone, and so is a file a
// read shows still in its prior state, so a failure before publishing does
// not rewrite the file unless that read fails too. A restore goes through
// kernelio.WriteFile. The detail of a restore that left the prior bytes gives
// the mode and owner the file has afterwards, read on the host, or says they
// could not be read; it makes no claim about what they were before or about
// the label. The outcome comes from a read-back, which runs even when the
// restore itself errors.
func restoreDropin(ctx context.Context, at auditnl.AuditTransport, path, prior string, existed bool, werr error) string {
	if writeIntact(werr) {
		return fmt.Sprintf("%s left as it was: the write failed before publishing", path)
	}
	inPrior := func() (bool, error) {
		got, exists, err := at.ReadFileIfExists(path)
		if err != nil {
			return false, err
		}
		return exists == existed && (!existed || got == prior), nil
	}
	if same, err := inPrior(); err == nil && same {
		return fmt.Sprintf("%s still holds its prior state (verified), so it was not rewritten", path)
	}
	var err error
	if existed {
		err = kernelio.WriteFile(ctx, at, path, auditFileMode, []byte(prior))
	} else {
		err = kernelio.RemoveFile(ctx, at, path)
	}
	same, rerr := inPrior()
	attrs := observedModeOwner(path)
	switch {
	case rerr != nil && err != nil:
		return fmt.Sprintf("tried to restore %s (%v) but could not read it back (%v), so it may hold this apply's lines",
			path, err, rerr)
	case rerr != nil:
		return fmt.Sprintf("restored %s but could not read it back (%v), so it may hold this apply's lines", path, rerr)
	case !same && err != nil:
		return fmt.Sprintf("could not restore %s (%v), so it holds this apply's lines", path, err)
	case !same:
		return fmt.Sprintf("%s does not match its prior state after the restore", path)
	case !existed && err != nil:
		return fmt.Sprintf("removed %s, which did not exist before (verified), but the removal reported an error (%v)",
			path, err)
	case !existed:
		return fmt.Sprintf("removed %s, which did not exist before (verified)", path)
	case err != nil:
		return fmt.Sprintf("restoring %s reported an error (%v), but it holds its prior bytes again "+
			"(bytes verified; %s)", path, err, attrs)
	default:
		return fmt.Sprintf("restored the prior bytes of %s (bytes verified; %s)", path, attrs)
	}
}

// observedModeOwner reports the mode and owner path has now, read on the host
// (the agent runs there), or that they could not be read.
func observedModeOwner(path string) string {
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Sprintf("its mode and owner could not be read (%v)", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "its mode and owner could not be read"
	}
	return fmt.Sprintf("it now has mode %04o, owner %d:%d", uint32(st.Mode)&0o7777, st.Uid, st.Gid)
}

func lineTexts(pls []pendingLine) []string {
	out := make([]string, 0, len(pls))
	for _, pl := range pls {
		out = append(out, pl.line)
	}
	return out
}

func sameLines(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func quoteLines(lines []string) string {
	if len(lines) == 0 {
		return "none"
	}
	q := make([]string, len(lines))
	for i, l := range lines {
		q[i] = fmt.Sprintf("%q", l)
	}
	return strings.Join(q, ", ")
}

// stagePersistNetlink merges the rule into the (possibly shared) drop-in and
// returns a Staged step result WITHOUT loading into the kernel — used when the
// audit config is immutable (enabled 2). The engine terminates such a
// transaction StatusStaged: the persist change takes effect on reboot, and the
// runtime ruleset is intentionally left unchanged (it cannot be changed until
// reboot anyway). Rollback removes exactly these lines from captured pre-state.
func (h *Handler) stagePersistNetlink(ctx context.Context, at auditnl.AuditTransport, p *Params) (*api.StepResult, error) {
	existing, existed, rerr := at.ReadFileIfExists(p.RuleFile)
	if rerr != nil {
		return nil, fmt.Errorf("audit_rule_set: read %s for staged merge: %w", p.RuleFile, rerr)
	}
	merged, _ := mergeRuleLines(existing, auditnl.RuleLines(p.Rule))
	if werr := kernelio.WriteFile(ctx, at, p.RuleFile, auditFileMode, []byte(merged)); werr != nil {
		// A failed staged write must not leave the line for the next boot to
		// load: for a staged -e 2 the host would boot immutable after a
		// reported failure.
		return nil, fmt.Errorf("audit_rule_set: staged persist write: %w; %s", werr,
			restoreDropin(ctx, at, p.RuleFile, existing, existed, werr))
	}
	reason := "audit config immutable (enabled 2)"
	if p.PersistOnly {
		reason = "persist_only directive, never loaded at runtime"
	}
	return &api.StepResult{
		Success: true,
		Staged:  true,
		Detail:  fmt.Sprintf("audit_rule_set: %s; staged into %s, PENDING reboot to load (netlink)", reason, p.RuleFile),
	}, nil
}

// applyShell merges the rule into the drop-in and reloads via augenrules. It
// reads the current file first so a rule sharing a CIS-grouped file (e.g.
// 50-privileged.rules) merges in rather than overwriting its siblings.
func (h *Handler) applyShell(ctx context.Context, transport api.Transport, p *Params, pre *api.PreState) (*api.StepResult, error) {
	path := p.RuleFile

	// Every shell Apply but persist_only runs augenrules --load, which writes
	// /etc/audit/audit.rules and audit.rules.prev. Capture records them on
	// both paths; a pre-state that does not (one built some other way) could
	// not restore them, so refuse before any change.
	if pre != nil && pre.Data != nil && !p.PersistOnly {
		if _, oerr := capturedOutputs(pre.Data); oerr != nil {
			return &api.StepResult{Success: false, Detail: fmt.Sprintf(
				"audit_rule_set: not applied: augenrules --load would change %s, and %v", strings.Join(augenrulesOutputs, " and "), oerr)}, nil
		}
	}

	existing, rerr := h.readFileShell(ctx, transport, path)
	if rerr != nil {
		return nil, rerr
	}
	merged, _ := mergeRuleLines(existing, auditnl.RuleLines(p.Rule))

	// Immutable audit config (enabled 2): the kernel refuses runtime loads
	// until reboot, so stage the persist layer and defer convergence. The file
	// write is gated with && so a write failure still surfaces; augenrules
	// --load is run (to regenerate the compiled /etc/audit/audit.rules for a
	// consistent reboot) but its exit is tolerated, because on an immutable
	// host the load sub-step is expected to no-op.
	// persist_only: write the drop-in and do not load. Running augenrules here
	// would compile and load the directive, which is the thing this flag exists
	// to avoid.
	if p.PersistOnly {
		cmd := pathguard.Wrap(fmt.Sprintf("printf '%%s' %s > %s", shellEscape(merged), shellEscape(path)), pathguard.Leaf(path))
		res, err := transport.Run(ctx, cmd)
		if err != nil {
			return nil, fmt.Errorf("audit_rule_set: persist_only write transport error: %w", err)
		}
		if !res.OK() {
			return &api.StepResult{
				Success: false,
				Detail:  fmt.Sprintf("audit_rule_set: persist_only write failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
			}, nil
		}
		return &api.StepResult{
			Success: true,
			Staged:  true,
			Detail:  fmt.Sprintf("audit_rule_set: persist_only directive, never loaded at runtime; staged into %s, PENDING reboot to load (shell)", path),
		}, nil
	}

	if auditImmutableShell(ctx, transport) {
		cmd := fmt.Sprintf(
			"printf '%%s' %s > %s && { augenrules --load >/dev/null 2>&1 || true; }",
			shellEscape(merged), shellEscape(path),
		)
		cmd = pathguard.Wrap(cmd, outputsGuard(), pathguard.Leaf(path))
		res, err := transport.Run(ctx, cmd)
		if err != nil {
			return nil, fmt.Errorf("audit_rule_set: staged apply transport error: %w", err)
		}
		if !res.OK() {
			return &api.StepResult{
				Success: false,
				Detail:  fmt.Sprintf("audit_rule_set: staged persist write failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
			}, nil
		}
		return &api.StepResult{
			Success: true,
			Staged:  true,
			Detail:  fmt.Sprintf("audit_rule_set: audit config immutable (enabled 2); staged into %s, PENDING reboot to load (shell)", path),
		}, nil
	}

	cmd := fmt.Sprintf(
		"printf '%%s' %s > %s && augenrules --load",
		shellEscape(merged), shellEscape(path),
	)
	cmd = pathguard.Wrap(cmd, outputsGuard(), pathguard.Leaf(path))
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("audit_rule_set: apply transport error: %w", err)
	}
	if !res.OK() {
		return &api.StepResult{
			Success: false,
			Detail:  fmt.Sprintf("audit_rule_set: apply failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
		}, nil
	}
	return &api.StepResult{
		Success: true,
		Detail:  fmt.Sprintf("audit_rule_set: merged into %s and reloaded audit rules", path),
	}, nil
}

// readFileShell returns the current content of path over the shell transport,
// or "" if the file does not exist.
func (h *Handler) readFileShell(ctx context.Context, transport api.Transport, path string) (string, error) {
	content, _, err := h.readFileShellExists(ctx, transport, path)
	return content, err
}

// readFileShellExists reads path over the shell transport and also reports
// whether it exists.
func (h *Handler) readFileShellExists(ctx context.Context, transport api.Transport, path string) (string, bool, error) {
	cmd := shellcapture.ExistenceReadCmd("-e", shellEscape(path), "__KENSA_ABSENT__")
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return "", false, fmt.Errorf("audit_rule_set: read %s: %w", path, err)
	}
	if !res.OK() {
		return "", false, fmt.Errorf("audit_rule_set: read %s failed (exit %d): %s", path, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	if res.Stdout == "__KENSA_ABSENT__" {
		return "", false, nil
	}
	// base64-decode to exact bytes so the shell rollback path (which re-reads and
	// restores this file from these bytes) is byte-perfect (#247).
	content, decErr := shellcapture.DecodeContent(res.Stdout)
	if decErr != nil {
		return "", false, fmt.Errorf("audit_rule_set: decode %s: %w", path, decErr)
	}
	return content, true, nil
}

// Capture records whether the rule file existed and its prior content,
// plus (on the netlink path) which of the rule's lines are NOT already
// loaded in the kernel — the set Rollback will unload — and, unless the rule
// is persist_only, the state of the augenrules outputs (recordOutputs).
func (h *Handler) Capture(ctx context.Context, transport api.Transport, params api.Params) (*api.PreState, error) {
	p, err := decodeParams(params)
	if err != nil {
		return nil, err
	}
	if at, ok := transport.(auditnl.AuditTransport); ok {
		pre, err := h.captureNetlink(ctx, transport, at, p)
		if !errors.Is(err, auditnl.ErrAuditUnavailable) {
			return pre, err
		}
		// Netlink unavailable → shell capture.
	}
	return h.captureShell(ctx, transport, p)
}

// captureNetlink records the file state and the added_rules set (rule
// lines not already loaded — by wire-format equality against the kernel's
// current rule list).
func (h *Handler) captureNetlink(ctx context.Context, transport api.Transport, at auditnl.AuditTransport, p *Params) (*api.PreState, error) {
	c, err := at.AuditClient()
	if err != nil {
		return nil, err
	}
	defer c.Close()

	loaded, err := c.GetRules()
	if err != nil {
		return nil, fmt.Errorf("audit_rule_set: capture list rules: %w (%v)", api.ErrCaptureIncomplete, err)
	}
	// When the audit config is immutable (enabled 2), Apply will STAGE the rule
	// (write the drop-in, load nothing) — so Rollback has nothing to unload.
	// Recording added_rules from "not currently loaded" here would make Rollback
	// call DeleteRule on a rule that was never loaded, and an immutable kernel
	// keeps every rule, so the read-back would falsely report a partial
	// restore of a host that is byte-perfect. Record an empty unload set and
	// mark the pre-state staged.
	immutableStaged := false
	if enabled, serr := c.GetStatus(); serr == nil && enabled == 2 {
		immutableStaged = true
	}
	// A persist_only directive is never loaded, so there is nothing for
	// Rollback to unload. Skip the wire build entirely: its text is a control
	// directive (`-e 2`), not a rule, and BuildRule cannot parse one — which
	// would fail capture and, correctly but unhelpfully, refuse the whole
	// remediation.
	staged := immutableStaged || p.PersistOnly
	var added []string
	if !staged {
		// unloadedLines is the test Apply repeats before it loads: a line is
		// loaded only when its BuildRule wire is byte-equal to a listed rule.
		pending, berr := unloadedLines(auditnl.RuleLines(p.Rule), loaded)
		if berr != nil {
			return nil, fmt.Errorf("audit_rule_set: capture %w: %v", api.ErrCaptureIncomplete, berr)
		}
		added = lineTexts(pending) // we will add them → rollback unloads them
	}

	content, existed, err := at.ReadFileIfExists(p.RuleFile)
	if err != nil {
		return nil, fmt.Errorf("audit_rule_set: capture read %s: %w (%v)", p.RuleFile, api.ErrCaptureIncomplete, err)
	}
	// Which of this rule's lines are NOT already in the drop-in — the lines
	// Apply will add and Rollback must remove (leaving any sibling's lines).
	_, fileAdded := mergeRuleLines(content, auditnl.RuleLines(p.Rule))
	pre := h.preState(p, existed, content, added, fileAdded, staged, immutableStaged)
	// A netlink Apply runs no augenrules, but a rollback falls back to the
	// shell path, whose augenrules --load rewrites /etc/audit/audit.rules and
	// audit.rules.prev, when netlink cannot be opened then. Record both, or
	// refuse before any change, as captureShell does.
	if err := recordOutputs(ctx, transport, p, pre); err != nil {
		return nil, err
	}
	return pre, nil
}

// captureShell records whether the rule file existed and its content.
func (h *Handler) captureShell(ctx context.Context, transport api.Transport, p *Params) (*api.PreState, error) {
	path := p.RuleFile
	cmd := pathguard.Wrap(shellcapture.ExistenceReadCmd("-e", shellEscape(path), "__KENSA_ABSENT__"), pathguard.Leaf(path))
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("audit_rule_set: capture transport error: %w", err)
	}
	if !res.OK() {
		return nil, fmt.Errorf("audit_rule_set: capture failed for %s: %w (stderr: %s)",
			path, api.ErrCaptureIncomplete, strings.TrimSpace(res.Stderr))
	}
	fileExisted := res.Stdout != "__KENSA_ABSENT__"
	priorContent := ""
	if fileExisted {
		// base64-decode to exact bytes (#247): keeps prior_content byte-identical
		// to the netlink path and byte-perfect for the shell rollback rewrite.
		priorContent, err = shellcapture.DecodeContent(res.Stdout)
		if err != nil {
			return nil, fmt.Errorf("audit_rule_set: capture decode failed for %s: %w", path, err)
		}
	}
	_, fileAdded := mergeRuleLines(priorContent, auditnl.RuleLines(p.Rule))
	// Immutable (enabled 2) → Apply stages, nothing is loaded, so Rollback must
	// not report a partial restore just because the runtime is locked. Mark it.
	// applyShell stages a persist_only directive on any host, as the netlink
	// path does, so mark that staged too.
	immutable := auditImmutableShell(ctx, transport)
	pre := h.preState(p, fileExisted, priorContent, nil, fileAdded, immutable || p.PersistOnly, immutable)
	// augenrules --load, which the shell Apply and Rollback run, rewrites
	// /etc/audit/audit.rules and writes /etc/audit/audit.rules.prev. Record
	// both, or refuse before any change.
	if err := recordOutputs(ctx, transport, p, pre); err != nil {
		return nil, err
	}
	return pre, nil
}

// recordOutputs adds the state of the augenrules outputs to pre, or returns
// ErrCaptureIncomplete when it cannot be read. A persist_only Apply and its
// rollback run no augenrules on either path, so they need no record.
func recordOutputs(ctx context.Context, transport api.Transport, p *Params, pre *api.PreState) error {
	if p.PersistOnly {
		return nil
	}
	outputs, err := readOutputs(ctx, transport)
	if err != nil {
		return fmt.Errorf("audit_rule_set: %v: %w", err, api.ErrCaptureIncomplete)
	}
	pre.Data[outputsKey] = outputsData(outputs)
	return nil
}

// preState builds the canonical PreState. added is the netlink-path set of
// rule lines to unload from the kernel on rollback (nil/empty on the shell
// path): the lines unloadedLines found not loaded, by a byte-equal compare of
// each line's BuildRule wire with the kernel's list. Apply makes the same
// test before it loads and refuses when the result differs from added. fileAdded is the set of this rule's lines that were NOT already in the
// drop-in at capture — the lines rollback removes from the (possibly shared)
// file, so a sibling rule's line survives. prior_content and file_existed
// are what rollback restores the file from (restoreFile).
// immutable records that capture read the audit config as immutable, so a
// staged -e 2 cannot have changed it; a persist_only directive staged on a
// mutable host leaves it false.
func (h *Handler) preState(p *Params, fileExisted bool, priorContent string, added, fileAdded []string, immutableStaged, immutable bool) *api.PreState {
	data := map[string]interface{}{
		"path":          p.RuleFile,
		"file_existed":  fileExisted,
		"prior_content": priorContent,
	}
	if len(added) > 0 {
		data["added_rules"] = added
	}
	if len(fileAdded) > 0 {
		data["file_added_lines"] = fileAdded
	}
	if immutableStaged {
		// The rule was staged (never loaded into the kernel) because the audit
		// config is immutable. Rollback removes the drop-in only — there is no
		// runtime rule to unload, so it must not report a partial restore.
		data["immutable_staged"] = true
	}
	if immutable {
		data["audit_immutable_at_capture"] = true
	}
	// Always recorded, so Rollback can tell a pre-state from before the field
	// existed. A persist_only Apply writes the drop-in and runs no load, so
	// Rollback runs none.
	data["persist_only"] = p.PersistOnly
	return &api.PreState{
		Mechanism:  mechanism,
		Capturable: true,
		CapturedAt: time.Now().UTC(),
		Data:       data,
	}
}

// DescribePreState renders the drop-in's state plus the two things that
// distinguish this mechanism: how many of the rule's lines were not already
// in the (possibly shared) file, and whether the host's audit config was
// immutable, in which case Apply staged the change for the next boot rather
// than loading it. "added_rules" and "file_added_lines" are absent from Data
// when empty, so their absence reads as zero.
func (h *Handler) DescribePreState(pre *api.PreState) string {
	path := prestate.Field(pre.Data, "path", "audit rule file")
	var file string
	switch existed, known := prestate.Bool(pre.Data, "file_existed"); {
	case !known:
		file = path
	case existed:
		file = prestate.Join(path+" present", prestate.Size(pre.Data, "prior_content"))
	default:
		file = path + " absent"
	}

	var pending, unloaded, staged string
	if n, ok := prestate.Count(pre.Data, "file_added_lines"); ok && n > 0 {
		pending = fmt.Sprintf("%d rule line(s) not yet in the file", n)
	}
	if n, ok := prestate.Count(pre.Data, "added_rules"); ok && n > 0 {
		unloaded = fmt.Sprintf("%d rule(s) not loaded in the kernel", n)
	}
	if po, _ := prestate.Bool(pre.Data, "persist_only"); po {
		staged = "persist_only directive, staged for reboot"
	} else if immutable, _ := prestate.Bool(pre.Data, "immutable_staged"); immutable {
		staged = "audit config immutable, change staged for reboot"
	}
	return prestate.Join(file, pending, unloaded, staged)
}

// containsWire reports whether want appears in the set of wire-format rules.
func containsWire(set [][]byte, want []byte) bool {
	for _, w := range set {
		if bytesEqual(w, want) {
			return true
		}
	}
	return false
}

// bytesEqual is a tiny dependency-free []byte compare (avoids importing
// bytes solely for this).
func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// addedRules coerces the pre-state added_rules value (which round-trips
// through JSON as []interface{} from the store, or stays []string
// in-process) into a []string.
func addedRules(v interface{}) []string {
	switch val := v.(type) {
	case []string:
		return val
	case []interface{}:
		out := make([]string, 0, len(val))
		for _, e := range val {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// Rollback restores the prior rule-file state and unloads the rules the
// Apply added (netlink path) or reloads augenrules (shell path).
func (h *Handler) Rollback(ctx context.Context, transport api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	if pre == nil || pre.Data == nil {
		return nil, errors.New("audit_rule_set: rollback called with nil pre-state")
	}
	path, _ := pre.Data["path"].(string)
	if path == "" {
		return nil, errors.New("audit_rule_set: pre-state missing 'path'")
	}
	added := addedRules(pre.Data["added_rules"])
	fileAdded := addedRules(pre.Data["file_added_lines"])
	// A staged transaction (immutable at capture) never loaded a runtime rule,
	// so its rollback removes the drop-in only and reports success — never a
	// partial restore over an unreconcilable-runtime claim.
	immutableStaged, _ := pre.Data["immutable_staged"].(bool)
	// A pre-state from before persist_only was recorded does not say whether
	// a control line such as -e 2 was a persist_only directive. Every Apply
	// of one either staged it without a load or loaded it, so roll it back
	// as staged, with no load: the live status and the control-line check
	// decide the verdict, and a bare augenrules --load never runs.
	persistOnly, known := pre.Data["persist_only"].(bool)
	if !known && (stagedImmutableDirective(fileAdded) || unshowableLine(fileAdded) != "") {
		persistOnly, immutableStaged = true, true
	}

	prior := capturedFile(pre.Data)
	if at, ok := transport.(auditnl.AuditTransport); ok {
		res, err := h.rollbackNetlink(ctx, transport, at, path, prior, added, fileAdded, immutableStaged, capturedImmutable(pre.Data))
		if !errors.Is(err, auditnl.ErrAuditUnavailable) {
			return res, err
		}
		// Netlink unavailable → shell rollback.
	}
	return h.rollbackShell(ctx, transport, path, prior, fileAdded, immutableStaged, persistOnly, capturedImmutable(pre.Data), pre.Data)
}

// priorFile is the drop-in as capture recorded it.
type priorFile struct {
	content  string
	existed  bool
	captured bool // both fields were recorded
}

// capturedFile reads file_existed and prior_content from a pre-state.
func capturedFile(data map[string]interface{}) priorFile {
	existed, okE := data["file_existed"].(bool)
	content, okC := data["prior_content"].(string)
	return priorFile{content: content, existed: existed, captured: okE && okC}
}

// rollbackNetlink restores the drop-in from the capture (restoreFile), which
// keeps any sibling rule's lines in a shared drop-in, and unloads exactly the
// rule lines Apply added to the kernel (added), never a rule another drop-in
// owns.
func (h *Handler) rollbackNetlink(ctx context.Context, transport api.Transport, at auditnl.AuditTransport, path string, prior priorFile, added, fileAdded []string, immutableStaged, wasImmutable bool) (*api.RollbackResult, error) {
	// Restore the persist layer first (restoreFile): the prior bytes when the
	// file is as Apply left it, otherwise only this rule's lines removed.
	current, exists, rerr := at.ReadFileIfExists(path)
	if rerr != nil {
		return nil, fmt.Errorf("audit_rule_set: rollback read %s: %w", path, rerr)
	}
	if r := restoreFile(current, exists, prior.content, prior.existed, prior.captured, fileAdded); r.remove {
		if err := kernelio.RemoveFile(ctx, at, path); err != nil {
			return nil, fmt.Errorf("audit_rule_set: rollback persist remove: %w", err)
		}
	} else if err := kernelio.WriteFile(ctx, at, path, auditFileMode, []byte(r.content)); err != nil {
		return nil, fmt.Errorf("audit_rule_set: rollback persist write: %w", err)
	}

	c, err := at.AuditClient()
	if err != nil {
		return nil, err
	}
	defer c.Close()

	// Staged transaction: the drop-in is now removed, so the rule will NOT
	// reload at the next reboot (eventual convergence is guaranteed). Nothing
	// was loaded AT CAPTURE, but the host may have rebooted before this
	// rollback, in which case auditd loaded the persisted rule into the running
	// kernel and re-locked immutable, and we cannot unload it now. Decide the
	// verdict from LIVE state, NOT the stale capture-time flag. At boot auditctl
	// built the rule, not BuildRule, and auditctl writes some rules another way
	// (a perm watch with an explicit -S, a directory watch), so a wire compare
	// misses a loaded rule. Render the loaded rules and compare each with the
	// staged lines by kernel identity instead. We never DeleteRule here (an
	// immutable kernel would EPERM on it).
	if immutableStaged {
		listed, skipped, lerr := auditnl.RulesText(c)
		if lerr == nil {
			lerr = unrenderedList(fileAdded, skipped)
		}
		var bootImmutable bool
		var bootErr error
		if !wasImmutable && stagedImmutableDirective(fileAdded) {
			var enabled int
			enabled, bootErr = c.GetStatus()
			bootImmutable = bootErr == nil && enabled == 2
		}
		return stagedVerdict(ctx, transport, path, fileAdded, listed, lerr, bootImmutable, bootErr, "netlink"), nil
	}

	for _, line := range added {
		wire, berr := auditnl.BuildRule(line)
		if berr != nil {
			continue // unbuildable now but Apply built it; skip defensively
		}
		// go-libaudit v2.6.2's DeleteRule never parses the kernel's reply, so
		// it returns no kernel refusal (EPERM, ENOENT); an error here is a
		// failed send or receive. The read-back below decides the verdict.
		if derr := c.DeleteRule(wire); derr != nil {
			restoration.RunningStateOnly(ctx)
			return &api.RollbackResult{
				Success:        false,
				PartialRestore: true,
				Detail:         fmt.Sprintf("audit_rule_set: file restored but unload of %q failed: %v", line, derr),
				ExecutedAt:     time.Now().UTC(),
			}, nil
		}
	}

	// Verify the unload took by reading the live rule list back and
	// confirming none of the rules we added are still loaded, a positive
	// read-back rather than trusting the delete return alone. Compare by kernel
	// identity, not wire bytes: if the host rebooted after Apply, auditctl
	// loaded the drop-in line at boot in its own form, which DeleteRule of the
	// BuildRule wire may not match and a wire compare would not find.
	if len(added) > 0 {
		partial := func(format string, a ...interface{}) *api.RollbackResult {
			restoration.RunningStateOnly(ctx)
			return &api.RollbackResult{
				Success:        false,
				PartialRestore: true,
				Detail:         fmt.Sprintf("audit_rule_set: restored %s but ", path) + fmt.Sprintf(format, a...),
				ExecutedAt:     time.Now().UTC(),
			}
		}
		// Defensive: a current Capture never records a control line in
		// added_rules (BuildRule refuses one, and Capture then fails), but a
		// pre-state from elsewhere might.
		if l := unshowableLine(added); l != "" {
			return partial("the line %q cannot be compared with the listing, so its unload could not be verified", l), nil
		}
		listed, skipped, lerr := auditnl.RulesText(c)
		if lerr == nil {
			lerr = unrenderedList(added, skipped)
		}
		if lerr != nil {
			return partial("could not verify live rules: %v", lerr), nil
		}
		line, id, why, err := check.AuditLoadedAmong(ctx, transport, added, listed, true)
		switch {
		case err != nil:
			return partial("could not verify live rules: %v", err), nil
		case id == check.AuditSame:
			// Capture decides added_rules by wire bytes, so this copy may have
			// been loaded before the transaction, in auditctl's form, or may
			// have been reloaded at a boot since Apply. Report it either way.
			return partial("rule %q still loaded after unload: it may predate this change, or a reboot since Apply reloaded it from the drop-in", line), nil
		case id == check.AuditUnresolved:
			return partial("a loaded rule may be %q (%s), so the unload could not be verified", line, why), nil
		}
	}
	return &api.RollbackResult{
		Success:    true,
		Detail:     fmt.Sprintf("audit_rule_set: restored %s (removed %d line(s)) and unloaded %d rule(s), verified (netlink)", path, len(fileAdded), len(added)),
		ExecutedAt: time.Now().UTC(),
	}, nil
}

// rollbackShell restores the drop-in from the capture (restoreFile), which
// keeps any sibling rule's lines in a shared file, then reloads augenrules.
// The same command handles /etc/audit/audit.rules and audit.rules.prev,
// which that reload rewrites (rollbackScript), and a read-back decides
// whether they are where a rollback should leave them (judgeOutputs). A
// malformed record refuses before any change. A pre-state from before the
// record keeps the recompiled audit.rules, leaves audit.rules.prev as the
// reload wrote it, and is never clean.
func (h *Handler) rollbackShell(ctx context.Context, transport api.Transport, path string, prior priorFile, fileAdded []string, immutableStaged, persistOnly, wasImmutable bool, data map[string]interface{}) (*api.RollbackResult, error) {
	current, exists, rerr := h.readFileShellExists(ctx, transport, path)
	if rerr != nil {
		return nil, rerr
	}
	if persistOnly {
		// No augenrules runs, in the Apply or here.
		res, _, err := h.reloadShell(ctx, transport, path, current, exists, prior, fileAdded, immutableStaged, persistOnly, wasImmutable, nil)
		return res, err
	}
	want, oerr := capturedOutputs(data)
	if oerr != nil && !errors.Is(oerr, errNoOutputs) {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("audit_rule_set: rollback refused before any change: %v", oerr),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	res, out, err := h.reloadShell(ctx, transport, path, current, exists, prior, fileAdded, immutableStaged, persistOnly, wasImmutable, want)
	if err != nil {
		return nil, err
	}
	if want == nil {
		// Without a captured state the outputs cannot be judged. They are
		// named as they are, so an operator can accept them; when they
		// cannot be read, nothing names them, and the partial is not one an
		// operator can accept.
		detail := fmt.Sprintf("the pre-state records no state for %s (it predates that record): %s was compiled from the restored rules.d and %s was left as the reload wrote it",
			strings.Join(augenrulesOutputs, " or "), compiledRules, previousRules)
		after, aerr := readOutputs(ctx, transport)
		if aerr != nil {
			return withOutputs(ctx, res, fmt.Sprintf("%s; they could not be read back: %v", detail, aerr), false, false), nil
		}
		return withOutputs(ctx, res, detail+"; "+keptNow(after), false, true), nil
	}
	after, aerr := readOutputs(ctx, transport)
	detail, ok, kept := judgeOutputs(out, want, after, aerr)
	return withOutputs(ctx, res, detail, ok, kept), nil
}

// reloadShell is the shell rollback once the drop-in has been read: it
// restores the drop-in, reloads augenrules unless the Apply was persist_only,
// and decides the verdict from the live audit state. With outputs, the
// command is rollbackScript around the restore and reload; its stdout is
// returned for judgeOutputs.
func (h *Handler) reloadShell(ctx context.Context, transport api.Transport, path, current string, exists bool, prior priorFile, fileAdded []string, immutableStaged, persistOnly, wasImmutable bool, outputs []outputState) (*api.RollbackResult, string, error) {
	res, err := h.reloadShellRun(ctx, transport, path, current, exists, prior, fileAdded, immutableStaged, persistOnly, outputs)
	if err != nil {
		return nil, "", err
	}
	return h.reloadVerdict(ctx, transport, path, fileAdded, immutableStaged, wasImmutable, res), res.Stdout, nil
}

// reloadShellRun builds and runs the rollback's restore-and-reload command.
func (h *Handler) reloadShellRun(ctx context.Context, transport api.Transport, path, current string, exists bool, prior priorFile, fileAdded []string, immutableStaged, persistOnly bool, outputs []outputState) (*api.CommandResult, error) {
	// For a staged rollback the drop-in removal IS the complete restore (nothing
	// was loaded), and augenrules --load fails on the immutable kernel — so
	// tolerate the load failure exactly as the staged apply path (applyShell)
	// does, keeping res.OK() a verdict on the file operation alone. A committed
	// rollback keeps the bare `&&` so a genuine reload failure still surfaces.
	//
	// A persist_only Apply ran no load, so its rollback runs none either: on a
	// mutable host augenrules --load would load every rules.d file into the
	// kernel, a change the transaction never made.
	augenrules := " && augenrules --load"
	switch {
	case persistOnly:
		augenrules = ""
	case immutableStaged:
		augenrules = " && { augenrules --load >/dev/null 2>&1 || true; }"
	}
	var cmd string
	if r := restoreFile(current, exists, prior.content, prior.existed, prior.captured, fileAdded); r.remove {
		cmd = fmt.Sprintf("rm -f %s%s", shellEscape(path), augenrules)
	} else {
		cmd = fmt.Sprintf(
			"printf '%%s' %s > %s%s",
			shellEscape(r.content), shellEscape(path), augenrules,
		)
	}
	switch {
	case augenrules == "":
		cmd = pathguard.Wrap(cmd, pathguard.Leaf(path))
	case outputs != nil:
		cmd = pathguard.Wrap(rollbackScript(cmd, outputs), outputsGuard(), pathguard.Leaf(path))
	default:
		cmd = pathguard.Wrap(cmd, outputsGuard(), pathguard.Leaf(path))
	}
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("audit_rule_set: rollback transport error: %w", err)
	}
	return res, nil
}

// reloadVerdict decides the rollback's verdict on the drop-in and the live
// audit state once the restore-and-reload command has run.
func (h *Handler) reloadVerdict(ctx context.Context, transport api.Transport, path string, fileAdded []string, immutableStaged, wasImmutable bool, res *api.CommandResult) *api.RollbackResult {
	if !res.OK() {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("audit_rule_set: rollback failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
			ExecutedAt: time.Now().UTC(),
		}
	}
	// Staged transaction: the drop-in is removed (won't reload next reboot). If
	// the host rebooted before this rollback, auditd loaded the rule into the
	// running kernel and re-locked immutable — decide the verdict from LIVE
	// state, not the stale capture-time flag. Still loaded ⇒ honest
	// PartialRestore (clears next reboot); not loaded ⇒ clean restore.
	if immutableStaged {
		listed, lerr := auditListShell(ctx, transport)
		var bootImmutable bool
		var bootErr error
		if !wasImmutable && stagedImmutableDirective(fileAdded) {
			bootImmutable, bootErr = auditStatusShell(ctx, transport)
		}
		return stagedVerdict(ctx, transport, path, fileAdded, listed, lerr, bootImmutable, bootErr, "shell")
	}
	// augenrules --load exited cleanly, but on an immutable audit config
	// (enabled 2) the kernel silently refuses live rule changes — a rule that
	// WAS committed (loaded) cannot be unloaded until reboot, so the file is
	// restored yet the running ruleset cannot be reconciled. Report honestly.
	immutable, serr := auditStatusShell(ctx, transport)
	if serr == nil && immutable {
		restoration.RunningStateOnly(ctx)
		return &api.RollbackResult{
			Success:        false,
			PartialRestore: true,
			Detail:         fmt.Sprintf("audit_rule_set: restored %s but audit config is immutable (enabled 2); live ruleset unchanged until reboot", path),
			ExecutedAt:     time.Now().UTC(),
		}
	}
	// augenrules --load removes a rule from the kernel only when the compiled
	// rules start with -D, so its exit alone does not show the rule is gone.
	// Verify through the listing whether or not the status could be read.
	return verifyUnloadedShell(ctx, transport, path, fileAdded, serr)
}

// verifyUnloadedShell finishes a committed shell rollback on a config that
// is not known to be immutable. augenrules --load succeeded, but that removes
// a rule only when the compiled rules start with -D, and statusErr, when set,
// means auditctl -s could not be read, so the config may be immutable after
// all. The listing settles it: no line Apply added may still be loaded. A
// listing or fact read that fails, a loaded or possibly loaded line, a
// control line the listing cannot show, and an added -e 2 when the status
// could not be read are each a partial restore. This can report a partial
// restore of a host that is clean; it never reports a clean restore of one
// that is not.
func verifyUnloadedShell(ctx context.Context, transport api.Transport, path string, fileAdded []string, statusErr error) *api.RollbackResult {
	lead := fmt.Sprintf("audit_rule_set: restored %s and reloaded audit rules, but ", path)
	if statusErr != nil {
		lead = fmt.Sprintf("audit_rule_set: restored %s, but the audit status could not be read (%v) and ", path, statusErr)
	}
	partial := func(format string, a ...interface{}) *api.RollbackResult {
		restoration.RunningStateOnly(ctx)
		return &api.RollbackResult{
			Success:        false,
			PartialRestore: true,
			Detail:         lead + fmt.Sprintf(format, a...),
			ExecutedAt:     time.Now().UTC(),
		}
	}
	if statusErr != nil && stagedImmutableDirective(fileAdded) {
		return partial("whether the -e 2 line took effect cannot be shown from the listing")
	}
	if l := unshowableLine(fileAdded); l != "" {
		return partial("whether the control line %q took effect cannot be shown from the listing", l)
	}
	hasRule := false
	for _, l := range fileAdded {
		if _, ok := check.AuditRuleList(l); ok {
			hasRule = true
		}
	}
	if !hasRule {
		// Apply added no rule line, so it loaded nothing to unload.
		return &api.RollbackResult{
			Success:    true,
			Detail:     fmt.Sprintf("audit_rule_set: restored %s and reloaded audit rules; no rule line was added", path),
			ExecutedAt: time.Now().UTC(),
		}
	}
	listed, lerr := auditListShell(ctx, transport)
	if lerr != nil {
		return partial("the loaded rules could not be read, so the unload could not be verified: %v", lerr)
	}
	line, id, why, err := check.AuditLoadedAmong(ctx, transport, fileAdded, listed, false)
	switch {
	case err != nil:
		return partial("the unload could not be verified: %v", err)
	case id == check.AuditSame:
		return partial("the rule %q is still loaded; remedy: reboot", line)
	case id == check.AuditUnresolved:
		return partial("a loaded rule may be %q (%s), so the unload could not be verified", line, why)
	}
	return &api.RollbackResult{
		Success:    true,
		Detail:     fmt.Sprintf("audit_rule_set: restored %s and reloaded audit rules; the listing shows no added rule loaded", path),
		ExecutedAt: time.Now().UTC(),
	}
}

// unshowableLine returns the first line that is neither an audit rule nor
// -e 2, such as -b 8192, -f 2, -e 0 or --loginuid-immutable, or a rule line
// that also carries such an option. Such a line
// changes kernel audit settings when it loads, which no rule listing shows,
// so a rollback cannot show it is undone.
func unshowableLine(lines []string) string {
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") || stagedImmutableDirective([]string{t}) {
			continue
		}
		if _, ok := check.AuditRuleList(t); !ok {
			return t
		}
		if f := check.AuditLineControlFlag(t); f != "" {
			return t
		}
	}
	return ""
}

// unrenderedList returns an error when a staged line is on a filter list
// that the netlink listing left a rule out of, because that listing cannot
// show the line is not loaded.
func unrenderedList(lines, skipped []string) error {
	for _, sk := range skipped {
		if strings.HasPrefix(sk, "list ") {
			return fmt.Errorf("a rule on an unknown filter list (%s) could not be rendered", sk)
		}
	}
	for _, l := range lines {
		list, ok := check.AuditRuleList(l)
		if !ok {
			continue
		}
		for _, sk := range skipped {
			if sk == list {
				return fmt.Errorf("a rule on the %s list could not be rendered", list)
			}
		}
	}
	return nil
}

// capturedImmutable reports whether capture read the audit config as
// immutable. A pre-state from before the field existed reads as false, so a
// rollback checks the live status rather than assume the flag was set.
func capturedImmutable(data map[string]interface{}) bool {
	v, _ := data["audit_immutable_at_capture"].(bool)
	return v
}

// shellEscape wraps s in single quotes for safe shell inclusion.
func shellEscape(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// refusal is an Apply refusal made before any change: the engine records
// reason as the step's Detail and, for a transaction's first step, ends it
// refused.
func refusal(reason string) error {
	return fmt.Errorf("%s: %w", reason, api.ErrRefused)
}
