package auditruleset_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/auditnl"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/auditruleset"
)

const ruleLine = "-w /etc/passwd -p wa -k identity"
const auditPath = "/etc/audit/rules.d/99-kensa.rules"

// Netlink Apply loads the rule into the kernel and writes the drop-in.
//
// @spec auditnl-rule-set
// @ac AC-02
func TestApply_Netlink(t *testing.T) {
	t.Run("auditnl-rule-set/AC-02", func(t *testing.T) {})
	f := auditnl.NewFakeAudit()
	res, err := auditruleset.New().Apply(context.Background(), f,
		api.Params{"rule": ruleLine}, nil)
	if err != nil || !res.Success {
		t.Fatalf("Apply: err=%v success=%v detail=%s", err, res.Success, res.Detail)
	}
	if f.LoadedCount() != 1 {
		t.Errorf("loaded rule count = %d, want 1", f.LoadedCount())
	}
	if got := f.Files[auditPath]; !strings.Contains(got, ruleLine) {
		t.Errorf("drop-in = %q, want the rule", got)
	}
}

// TestSharedFile_MergeAndRollback_PreservesSibling is the end-to-end proof of
// the shared-file clobber fix: two rules written to the SAME CIS-grouped
// drop-in (50-privileged.rules) must both persist, and rolling back one must
// leave the other. Pre-fix, the second Apply overwrote the first.
//
// @spec auditnl-rule-set
// @ac AC-03
func TestSharedFile_MergeAndRollback_PreservesSibling(t *testing.T) {
	t.Run("auditnl-rule-set/AC-03", func(t *testing.T) {})
	f := auditnl.NewFakeAudit()
	h := auditruleset.New()
	ctx := context.Background()
	const shared = "/etc/audit/rules.d/50-privileged.rules"
	ruleA := api.Params{"rule": "-a always,exit -F path=/usr/bin/sudo -F perm=x -k privileged", "persist_file": shared}
	ruleB := api.Params{"rule": "-a always,exit -F path=/usr/bin/su -F perm=x -k privileged", "persist_file": shared}

	if _, err := h.Apply(ctx, f, ruleA, nil); err != nil {
		t.Fatalf("Apply A: %v", err)
	}
	// Capture B against the file that already holds A, then apply B.
	preB, err := h.Capture(ctx, f, ruleB)
	if err != nil {
		t.Fatalf("Capture B: %v", err)
	}
	if _, err := h.Apply(ctx, f, ruleB, nil); err != nil {
		t.Fatalf("Apply B: %v", err)
	}

	// Both rules persisted in the shared file (pre-fix: only B survived).
	if got := f.Files[shared]; !strings.Contains(got, "/usr/bin/sudo") || !strings.Contains(got, "/usr/bin/su ") {
		t.Fatalf("shared drop-in must hold BOTH rules after merge; got %q", got)
	}

	// Roll back B → A must survive, B must be gone.
	rb, err := h.Rollback(ctx, f, preB)
	if err != nil || !rb.Success {
		t.Fatalf("Rollback B: err=%v success=%v detail=%q", err, rb.Success, rb.Detail)
	}
	got := f.Files[shared]
	if !strings.Contains(got, "/usr/bin/sudo") {
		t.Errorf("sibling rule A must survive B's rollback; got %q", got)
	}
	if strings.Contains(got, "/usr/bin/su ") {
		t.Errorf("rolled-back rule B must be gone from the file; got %q", got)
	}
}

// A malformed rule line is a failed step, not a Go error, and nothing is
// loaded or persisted.
//
// @spec auditnl-rule-set
// @ac AC-02
func TestApply_Netlink_BadRule(t *testing.T) {
	t.Run("auditnl-rule-set/AC-02", func(t *testing.T) {})
	f := auditnl.NewFakeAudit()
	res, err := auditruleset.New().Apply(context.Background(), f,
		api.Params{"rule": "not a valid audit rule"}, nil)
	if err != nil {
		t.Fatalf("bad rule must not be a Go error; got %v", err)
	}
	if res.Success {
		t.Error("want Success:false on a malformed rule")
	}
	if f.LoadedCount() != 0 {
		t.Error("nothing should be loaded on a malformed rule")
	}
	if _, ok := f.Files[auditPath]; ok {
		t.Error("drop-in must not be written when a rule fails to parse")
	}
}

// Netlink round trip: a rule not loaded at capture is unloaded on rollback,
// and the drop-in (absent at capture) is removed.
//
// @spec auditnl-rule-set
// @ac AC-03
func TestRoundTrip_Netlink(t *testing.T) {
	t.Run("auditnl-rule-set/AC-03", func(t *testing.T) {})
	f := auditnl.NewFakeAudit()
	h := auditruleset.New()
	params := api.Params{"rule": ruleLine}

	pre, err := h.Capture(context.Background(), f, params)
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if _, err := h.Apply(context.Background(), f, params, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if f.LoadedCount() != 1 {
		t.Fatalf("post-apply loaded = %d, want 1", f.LoadedCount())
	}
	rb, err := h.Rollback(context.Background(), f, pre)
	if err != nil || !rb.Success {
		t.Fatalf("Rollback: err=%v success=%v", err, rb.Success)
	}
	if f.LoadedCount() != 0 {
		t.Errorf("rollback should have unloaded the rule it added; loaded=%d", f.LoadedCount())
	}
	if _, ok := f.Files[auditPath]; ok {
		t.Error("rollback should have removed the drop-in that did not exist at capture")
	}
}

// A rule already loaded at capture (owned by another drop-in) is NOT
// unloaded on rollback — the added_rules guard.
//
// @spec auditnl-rule-set
// @ac AC-04
func TestRollback_Netlink_KeepsPreexisting(t *testing.T) {
	t.Run("auditnl-rule-set/AC-04", func(t *testing.T) {})
	f := auditnl.NewFakeAudit()
	// Pre-load the rule, as if another drop-in owns it.
	c, _ := f.AuditClient()
	wire, _ := auditnl.BuildRule(ruleLine)
	_ = c.AddRule(wire)
	_ = c.Close()

	h := auditruleset.New()
	params := api.Params{"rule": ruleLine}

	pre, err := h.Capture(context.Background(), f, params)
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if _, err := h.Apply(context.Background(), f, params, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := h.Rollback(context.Background(), f, pre); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if f.LoadedCount() != 1 {
		t.Errorf("a pre-existing rule must survive rollback; loaded=%d, want 1", f.LoadedCount())
	}
}

// Netlink rollback reads the live rule list back: if a rule it added is
// still loaded after the unload (a kernel that accepted DeleteRule but did
// not remove it), the verdict is a verified-partial restore, not success.
//
// @spec auditnl-rule-set
// @ac AC-06
func TestRollback_Netlink_PartialWhenStillLoaded(t *testing.T) {
	t.Run("auditnl-rule-set/AC-06", func(t *testing.T) {})
	f := auditnl.NewFakeAudit()
	f.DeleteNoop = true // kernel "accepts" the unload but leaves the rule
	h := auditruleset.New()
	params := api.Params{"rule": ruleLine}

	pre, err := h.Capture(context.Background(), f, params)
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if _, err := h.Apply(context.Background(), f, params, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	rb, err := h.Rollback(context.Background(), f, pre)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if rb.Success || !rb.PartialRestore {
		t.Errorf("want Success=false, PartialRestore=true when a rule stays loaded; got Success=%v Partial=%v detail=%q",
			rb.Success, rb.PartialRestore, rb.Detail)
	}
}

// Netlink rollback reports a partial restore when DeleteRule returns an
// error. With go-libaudit v2.6.2 that is a failed send or receive: its
// DeleteRule never parses the kernel's reply, so a kernel refusal such as
// EPERM reaches Rollback as nil and is caught by the read-back instead
// (TestRollback_Netlink_PartialWhenStillLoaded). The error text here
// is only a stand-in.
//
// @spec auditnl-rule-set
// @ac AC-06
func TestRollback_Netlink_PartialWhenDeleteRejected(t *testing.T) {
	t.Run("auditnl-rule-set/AC-06", func(t *testing.T) {})
	f := auditnl.NewFakeAudit()
	f.DeleteErr = errors.New("operation not permitted")
	h := auditruleset.New()
	params := api.Params{"rule": ruleLine}

	pre, err := h.Capture(context.Background(), f, params)
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if _, err := h.Apply(context.Background(), f, params, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	rb, err := h.Rollback(context.Background(), f, pre)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if rb.Success || !rb.PartialRestore {
		t.Errorf("want Success=false, PartialRestore=true when the kernel rejects the unload; got Success=%v Partial=%v detail=%q",
			rb.Success, rb.PartialRestore, rb.Detail)
	}
}

// Shell rollback on an immutable audit config (enabled 2) reports a
// verified-partial restore: the file is restored but the live ruleset is
// locked until reboot, so a clean success would be an overclaim.
//
// @spec handler-audit-rule-set
// @ac AC-04
func TestRollback_Shell_PartialWhenImmutable(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-04", func(t *testing.T) {})
	tp := engine.NewFakeTransport()
	tp.Results["auditctl -s 2>/dev/null"] = &api.CommandResult{Stdout: "enabled 2\nfailure 1\n"}
	rb, err := auditruleset.New().Rollback(context.Background(), tp, &api.PreState{
		Data: map[string]interface{}{
			"path":          auditPath,
			"file_existed":  false,
			"prior_content": "",
		},
	})
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if rb.Success || !rb.PartialRestore {
		t.Errorf("want Success=false, PartialRestore=true on immutable audit; got Success=%v Partial=%v detail=%q",
			rb.Success, rb.PartialRestore, rb.Detail)
	}
}

// Fallback: AuditClient unavailable → augenrules shell path.
//
// @spec auditnl-rule-set
// @ac AC-05
func TestApply_FallsBackWhenAuditUnavailable(t *testing.T) {
	t.Run("auditnl-rule-set/AC-05", func(t *testing.T) {})
	f := auditnl.NewFakeAudit()
	f.OpenErr = auditnl.ErrAuditUnavailable
	res, err := auditruleset.New().Apply(context.Background(), f,
		api.Params{"rule": ruleLine}, nil)
	if err != nil || !res.Success {
		t.Fatalf("fallback Apply: err=%v success=%v", err, res.Success)
	}
	var sawAugenrules bool
	for _, cmd := range f.Runs {
		if strings.Contains(cmd, "augenrules --load") {
			sawAugenrules = true
		}
	}
	if !sawAugenrules {
		t.Errorf("expected augenrules shell fallback; Runs=%v", f.Runs)
	}
}

// Fallback: a transport without the audit capability uses the shell path.
//
// @spec auditnl-rule-set
// @ac AC-05
func TestApply_FallsBackWhenNoCapability(t *testing.T) {
	t.Run("auditnl-rule-set/AC-05", func(t *testing.T) {})
	tp := engine.NewFakeTransport()
	res, err := auditruleset.New().Apply(context.Background(), tp,
		api.Params{"rule": ruleLine}, nil)
	if err != nil || !res.Success {
		t.Fatalf("shell Apply: err=%v success=%v", err, res.Success)
	}
	var sawAugenrules bool
	for _, cmd := range tp.Runs {
		if strings.Contains(cmd, "augenrules --load") {
			sawAugenrules = true
		}
	}
	if !sawAugenrules {
		t.Errorf("expected augenrules shell path; Runs=%v", tp.Runs)
	}
}

// TestPersistOnly_StagesAndNeverLoads pins the persist_only contract for audit
// CONTROL directives.
//
// `-e 2` is not a rule. Capture used to fail on it outright, because the wire
// builder cannot parse a control directive, and the engine then correctly
// refused the whole remediation. It must instead be written to the drop-in,
// left unloaded, and reported Staged so the transaction terminates PENDING
// reboot.
//
// Loading it at runtime would be worse than useless: it blocks every later
// audit change on the host and no rollback can undo it, because restoring the
// drop-in does not clear the kernel flag.
//
// @spec handler-audit-rule-set
// @ac AC-06
func TestPersistOnly_StagesAndNeverLoads(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-06", func(t *testing.T) {})
	f := auditnl.NewFakeAudit()
	h := auditruleset.New()
	ctx := context.Background()
	const finalize = "/etc/audit/rules.d/99-finalize.rules"
	params := api.Params{
		"rule":         "-e 2",
		"persist_file": finalize,
		"persist_only": true,
	}

	// Capture must succeed even though "-e 2" is not a parseable rule.
	pre, err := h.Capture(ctx, f, params)
	if err != nil {
		t.Fatalf("Capture on a control directive: %v", err)
	}

	res, err := h.Apply(ctx, f, params, pre)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Success {
		t.Fatalf("Apply success = false, detail=%s", res.Detail)
	}
	if !res.Staged {
		t.Errorf("Staged = false, want true so the transaction terminates PENDING reboot")
	}
	if f.LoadedCount() != 0 {
		t.Errorf("loaded rule count = %d, want 0: a persist_only directive must never reach the kernel", f.LoadedCount())
	}
	if got := f.Files[finalize]; !strings.Contains(got, "-e 2") {
		t.Errorf("drop-in = %q, want it to carry the directive", got)
	}
}
