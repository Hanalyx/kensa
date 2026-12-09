package auditruleset_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/auditruleset"
	"github.com/Hanalyx/kensa/internal/prestatecheck"
)

// notClean fails when a rollback that must not be clean reported a clean
// restore.
func (h *auditHost) notClean(name string, rb *api.RollbackResult) {
	h.t.Helper()
	if rb.Success || !rb.PartialRestore {
		h.t.Errorf("%s: want a partial restore, got Success=%v PartialRestore=%v: %q", name, rb.Success, rb.PartialRestore, rb.Detail)
	}
}

// reload runs the test's augenrules --load, as an operator would.
func (h *auditHost) reload() {
	h.t.Helper()
	if out, err := exec.Command("augenrules", "--load").CombinedOutput(); err != nil {
		h.t.Fatalf("augenrules --load: %v: %s", err, out)
	}
}

// prevAsTheReloadWroteIt fails unless audit.rules.prev holds what
// audit.rules held before the rollback, which is what the rollback's reload
// copies there: the rollback left it as the reload wrote it.
func (h *auditHost) prevAsTheReloadWroteIt(name string, before [2]fileState) {
	h.t.Helper()
	if got := h.outputs()[1]; !got.exists || got.content != before[0].content {
		h.t.Errorf("%s: audit.rules.prev is %+v, want what the reload copied there: %q", name, got, before[0].content)
	}
}

// leftoverStart puts the host in the state an earlier release left after it
// remediated rule a and rolled it back over direct SSH: the drop-in is gone
// and audit.rules matches rules.d, but audit.rules.prev holds the rules
// compiled with rule a. That is also what an operator's reload with rule a,
// then one without it, leaves. pristine is that state.
func (h *auditHost) leftoverStart() {
	h.t.Helper()
	h.remediate("a")
	if err := os.Remove(filepath.Join(h.root, "rules.d", "50-kensa-a.rules")); err != nil {
		h.t.Fatal(err)
	}
	h.reload()
	h.pristine = h.outputs()
	if !h.pristine[1].exists {
		h.t.Fatal("setup: no audit.rules.prev")
	}
}

// Every rollback is judged against the host as it was just before the Apply
// it undoes. Starting from audit.rules.prev holding the rules compiled with
// rule a (what an earlier release leaves after a direct-SSH rollback of a),
// rule a and then rule b are remediated, each its own transaction. Rolled
// back oldest first, or the older one alone while the newer stays applied,
// no rollback may be clean: neither leaves the host as it was before what it
// undid. Rolled back newest first, both are clean and the host ends as it
// began.
//
// @spec handler-audit-rule-set
// @ac AC-11
func TestShellRollback_JudgedAgainstTheStateBeforeTheApply(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-11", func(t *testing.T) {})
	t.Run("leftover .prev, oldest first", func(t *testing.T) {
		h := newAuditHost(t, 0o640)
		h.leftoverStart()
		preA := h.remediate("a")
		afterA := h.outputs()
		preB := h.remediate("b")
		rb := h.rollback("a", preA)
		h.notClean("a", rb)
		h.noFalseSuccess("a", rb, h.pristine)
		rb = h.rollback("b", preB)
		h.notClean("b", rb)
		h.noFalseSuccess("b", rb, afterA)
	})
	t.Run("leftover .prev, older one alone", func(t *testing.T) {
		h := newAuditHost(t, 0o640)
		h.leftoverStart()
		preA := h.remediate("a")
		h.remediate("b")
		rb := h.rollback("a", preA)
		h.notClean("a", rb)
		h.noFalseSuccess("a", rb, h.pristine)
	})
	t.Run("leftover .prev, newest first", func(t *testing.T) {
		h := newAuditHost(t, 0o640)
		h.leftoverStart()
		preA := h.remediate("a")
		afterA := h.outputs()
		preB := h.remediate("b")
		rb := h.rollback("b", preB)
		if !rb.Success {
			t.Errorf("rollback b: %+v", rb)
		}
		h.noFalseSuccess("b", rb, afterA)
		rb = h.rollback("a", preA)
		if !rb.Success {
			t.Errorf("rollback a: %+v", rb)
		}
		h.noFalseSuccess("a", rb, h.pristine)
		if got := h.outputs(); !got[0].sameAs(h.pristine[0]) || !got[1].sameAs(h.pristine[1]) {
			t.Errorf("host after both rollbacks = %+v, want %+v", got, h.pristine)
		}
	})
	t.Run("one transaction with two steps", func(t *testing.T) {
		// The engine captures every step before it applies any.
		h := newAuditHost(t, 0o640)
		ctx := context.Background()
		var pres []*api.PreState
		for _, name := range []string{"a", "b"} {
			pre, err := auditruleset.New().Capture(ctx, h.tr, ruleParams(name))
			if err != nil {
				t.Fatal(err)
			}
			pres = append(pres, pre)
		}
		for i, name := range []string{"a", "b"} {
			if res, err := auditruleset.New().Apply(ctx, h.tr, ruleParams(name), pres[i]); err != nil || !res.Success {
				t.Fatalf("Apply %s: %v %+v", name, err, res)
			}
		}
		before := h.outputs()
		rb := h.rollback("b", pres[1])
		h.notClean("b", rb)
		h.prevAsTheReloadWroteIt("b", before)
		before = h.outputs()
		rb = h.rollback("a", pres[0])
		h.notClean("a", rb)
		h.prevAsTheReloadWroteIt("a", before)
		h.noFalseSuccess("a", rb, h.pristine)
	})
	t.Run("distinct contents, oldest first", func(t *testing.T) {
		h := newAuditHost(t, 0o640)
		preA := h.remediate("a")
		afterA := h.outputs()
		preB := h.remediate("b")
		before := h.outputs()
		rb := h.rollback("a", preA)
		h.notClean("a", rb)
		h.prevAsTheReloadWroteIt("a", before)
		h.noFalseSuccess("a", rb, h.pristine)
		before = h.outputs()
		rb = h.rollback("b", preB)
		h.notClean("b", rb)
		h.prevAsTheReloadWroteIt("b", before)
		h.noFalseSuccess("b", rb, afterA)
	})
}

// A rollback keeps a change to audit.rules that its own transaction did not
// make, and reports a partial restore that names it. augenrules never
// changes the owner or group of audit.rules, so a different owner or group
// just before the rollback's reload was set by someone else. A mode that its
// Apply did not set is kept too, even when the rollback's reload finds no
// change and so sets no mode itself. And when audit.rules held something
// other than what rules.d compiles to at capture (a hand edit, or a rules.d
// change never loaded), the rollback's reload compiles different bytes, so
// it is not clean.
//
// @spec handler-audit-rule-set
// @ac AC-12
func TestShellRollback_KeepsWhatItDidNotChange(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-12", func(t *testing.T) {})
	for _, c := range []struct {
		name     string
		uid, gid int
	}{{"group changed after the Apply", 0, 5}, {"owner changed after the Apply", 5, 0}} {
		t.Run(c.name, func(t *testing.T) {
			h := newAuditHost(t, 0o640)
			pre := h.remediate("a")
			rules := filepath.Join(h.root, "audit.rules")
			if err := os.Chown(rules, c.uid, c.gid); err != nil {
				t.Fatal(err)
			}
			rb := h.rollback("a", pre)
			h.notClean("a", rb)
			if !augenrulesCheck(t) {
				t.Error("audit.rules does not match rules.d after the rollback")
			}
			got := stateOf(t, rules)
			if int(got.uid) != c.uid || int(got.gid) != c.gid {
				t.Errorf("audit.rules owner %d:%d after the rollback, want the later %d:%d kept", got.uid, got.gid, c.uid, c.gid)
			}
			if !strings.Contains(rb.Detail, "owner") {
				t.Errorf("detail does not name the owner: %q", rb.Detail)
			}
		})
	}
	// Neither reload installs (the rule is already in its drop-in and
	// compiled), and nothing changes after the Apply: the captured mode,
	// label and audit.rules.prev bytes are what each guard finds, so the
	// rollback is clean and both files read back as captured.
	t.Run("reload finds no change, nothing changed after the Apply", func(t *testing.T) {
		h := newAuditHost(t, 0o640)
		dropin := filepath.Join(h.root, "rules.d", "50-kensa-a.rules")
		if err := os.WriteFile(dropin, []byte(ruleParams("a")["rule"].(string)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		h.reload()
		h.pristine = h.outputs()
		if !h.pristine[1].exists || h.pristine[1].content == h.pristine[0].content {
			t.Fatalf("setup: want an audit.rules.prev that differs from audit.rules, have %+v", h.pristine)
		}
		pre := h.remediate("a")
		if mid := h.outputs(); !mid[0].sameAs(h.pristine[0]) || !mid[1].sameAs(h.pristine[1]) {
			t.Fatalf("setup: the Apply's reload changed the outputs: %+v, was %+v", mid, h.pristine)
		}
		rb := h.rollback("a", pre)
		if !rb.Success || rb.PartialRestore {
			t.Errorf("rollback: %+v", rb)
		}
		h.noFalseSuccess("a", rb, h.pristine)
		if got := h.outputs(); !got[0].sameAs(h.pristine[0]) || !got[1].sameAs(h.pristine[1]) {
			t.Errorf("outputs after the rollback %+v, want %+v", got, h.pristine)
		}
	})
	t.Run("mode changed after the Apply", func(t *testing.T) {
		h := newAuditHost(t, 0o640)
		pre := h.remediate("a")
		rules := filepath.Join(h.root, "audit.rules")
		if err := os.Chmod(rules, 0o644); err != nil {
			t.Fatal(err)
		}
		rb := h.rollback("a", pre)
		h.notClean("a", rb)
		if !augenrulesCheck(t) {
			t.Error("audit.rules does not match rules.d after the rollback")
		}
		if got := stateOf(t, rules); got.mode.Perm() != 0o644 {
			t.Errorf("audit.rules mode %04o after the rollback, want the later 0644 kept", got.mode.Perm())
		}
		if !strings.Contains(rb.Detail, "mode") {
			t.Errorf("detail does not name the mode: %q", rb.Detail)
		}
	})
	// The known limit of the mode rule: an operator's chmod 0640 after an
	// Apply that installed leaves the mode augenrules itself sets, so the
	// rollback cannot tell it from the install. It gives back the captured
	// mode, and the verdict is clean.
	t.Run("mode set to 0640 after an installing Apply is given back", func(t *testing.T) {
		h := newAuditHost(t, 0o600)
		pre := h.remediate("a")
		rules := filepath.Join(h.root, "audit.rules")
		if got := stateOf(t, rules); got.mode.Perm() != 0o640 {
			t.Fatalf("setup: the Apply's install left mode %04o, want 0640", got.mode.Perm())
		}
		if err := os.Chmod(rules, 0o640); err != nil {
			t.Fatal(err)
		}
		rb := h.rollback("a", pre)
		if !rb.Success {
			t.Errorf("rollback: %+v", rb)
		}
		h.noFalseSuccess("a", rb, h.pristine)
		if got := stateOf(t, rules); got.mode.Perm() != 0o600 {
			t.Errorf("audit.rules mode %04o after the rollback, want the captured 0600 given back", got.mode.Perm())
		}
	})
	t.Run("mode changed after the Apply, reload finds no change", func(t *testing.T) {
		h := newAuditHost(t, 0o640)
		// The rule is already in its drop-in and compiled, so neither the
		// Apply's reload nor the rollback's finds a change.
		dropin := filepath.Join(h.root, "rules.d", "50-kensa-a.rules")
		if err := os.WriteFile(dropin, []byte(ruleParams("a")["rule"].(string)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		h.reload()
		h.pristine = h.outputs()
		pre := h.remediate("a")
		if mid := h.outputs(); !mid[0].sameAs(h.pristine[0]) || !mid[1].sameAs(h.pristine[1]) {
			t.Fatalf("setup: the Apply's reload changed the outputs: %+v, was %+v", mid, h.pristine)
		}
		rules := filepath.Join(h.root, "audit.rules")
		if err := os.Chmod(rules, 0o600); err != nil {
			t.Fatal(err)
		}
		rb := h.rollback("a", pre)
		h.notClean("a", rb)
		if got := stateOf(t, rules); got.mode.Perm() != 0o600 {
			t.Errorf("audit.rules mode %04o after the rollback, want the later 0600 kept", got.mode.Perm())
		}
		if !strings.Contains(rb.Detail, "mode") {
			t.Errorf("detail does not name the mode: %q", rb.Detail)
		}
	})
	t.Run("audit.rules hand-edited before capture", func(t *testing.T) {
		h := newAuditHost(t, 0o640)
		rules := filepath.Join(h.root, "audit.rules")
		f, err := os.OpenFile(rules, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString("-w /etc/hand-added -p wa -k hand\n"); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		pre := h.remediate("a")
		rb := h.rollback("a", pre)
		h.notClean("a", rb)
		if !strings.Contains(rb.Detail, "sha256") {
			t.Errorf("detail does not say audit.rules holds other bytes: %q", rb.Detail)
		}
	})
	t.Run("rules.d change never loaded before capture", func(t *testing.T) {
		h := newAuditHost(t, 0o640)
		if err := os.WriteFile(filepath.Join(h.root, "rules.d", "99-site.rules"), []byte("-w /etc/site -p wa -k site\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		pre := h.remediate("a")
		rb := h.rollback("a", pre)
		h.notClean("a", rb)
	})
}

// The capture refusal reads as one sentence: the handler, then the cause,
// then the sentinel, which errors.Is still finds.
//
// @spec handler-audit-rule-set
// @ac AC-10
func TestCapture_RefusalReadsNaturally(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-10", func(t *testing.T) {})
	stubAudit(t)
	root := filepath.Join(t.TempDir(), "auditroot")
	if err := os.MkdirAll(filepath.Join(root, "rules.d"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "audit.rules.prev"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := auditruleset.New().Capture(context.Background(), auditRooted{Transport: local.New(), to: root},
		api.Params{"rule": "-w /etc/kensa-wrap -p wa -k kensa_wrap", "persist_file": "/etc/audit/rules.d/50-kensa-wrap.rules"})
	if err == nil {
		t.Fatal("Capture with a directory at audit.rules.prev must refuse")
	}
	if !errors.Is(err, api.ErrCaptureIncomplete) {
		t.Errorf("error does not wrap ErrCaptureIncomplete: %v", err)
	}
	if msg := err.Error(); strings.Contains(msg, "capture kensa:") || !strings.HasPrefix(msg, "audit_rule_set: ") {
		t.Errorf("error reads %q", msg)
	}
}

// When the audit config became immutable after the Apply, the rollback's
// augenrules --load stops before it installs anything, so audit.rules keeps
// the rules the Apply compiled. The rollback is partial and says audit.rules
// was not rewritten; it claims no compile and no verified audit.rules.
//
// @spec handler-audit-rule-set
// @ac AC-12
func TestShellRollback_ImmutableAfterApplySaysNotRecompiled(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-12", func(t *testing.T) {})
	h := newAuditHost(t, 0o640)
	pre := h.remediate("a")
	afterA := h.outputs()
	stub, err := exec.LookPath("auditctl")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stub, []byte("#!/bin/sh\ncase \"$1\" in -s) echo 'enabled 2' ;; -l) echo 'No rules' ;; esac\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	rb := h.rollback("a", pre)
	h.notClean("a", rb)
	if got := h.outputs()[0]; !got.sameAs(afterA[0]) {
		t.Fatalf("setup: the reload changed audit.rules on an immutable config: %+v, was %+v", got, afterA[0])
	}
	if !strings.Contains(rb.Detail, "the rollback's reload did not rewrite it") {
		t.Errorf("detail does not say audit.rules was not rewritten: %q", rb.Detail)
	}
	for _, claim := range []string{"compiled from the restored rules.d", "audit.rules with its captured", "(verified)"} {
		if strings.Contains(rb.Detail, claim) {
			t.Errorf("detail claims %q: %q", claim, rb.Detail)
		}
	}
}

// defaultLabel is the label fakeLabels gives a file with no label of its
// own, and the one its restorecon sets.
const defaultLabel = "system_u:object_r:auditd_etc_t:s0"

// fakeLabels stands in for SELinux, which the test image lacks: it makes
// SELinux active for h (a file stands for /sys/fs/selinux/enforce), and puts
// on the test's PATH a stat that answers "stat -c %C FILE" from
// FILE.kensa-label (defaultLabel when there is none), a chcon that writes
// that file, and a restorecon, which augenrules runs after an install, that
// writes defaultLabel there. Everything else goes to the real stat.
func fakeLabels(t *testing.T, h *auditHost) {
	t.Helper()
	enforce := filepath.Join(filepath.Dir(h.root), "selinux-enforce")
	if err := os.WriteFile(enforce, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.tr = auditRooted{Transport: local.New(), to: h.root, selinux: enforce}
	bin := filepath.Join(filepath.Dir(h.root), "bin")
	real, err := exec.LookPath("stat")
	if err != nil {
		t.Fatal(err)
	}
	stat := "#!/bin/sh\nif [ \"$1\" = -c ] && [ \"$2\" = %C ]; then cat \"$3.kensa-label\" 2>/dev/null || printf '%s\\n' " + defaultLabel + "; exit; fi\nexec " + real + " \"$@\"\n"
	chcon := "#!/bin/sh\n[ \"$1\" = --no-dereference ] && shift\nprintf '%s' \"$1\" > \"$2.kensa-label\"\n"
	restorecon := "#!/bin/sh\n[ \"$1\" = -F ] && shift\nprintf '%s' " + defaultLabel + " > \"$1.kensa-label\"\n"
	for name, body := range map[string]string{"stat": stat, "chcon": chcon, "restorecon": restorecon} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// audit.rules.prev existed before the Apply, which copied the compiled
// rules onto it and so kept its mode, owner and label. When any of them
// changed after the Apply, something other than this transaction changed
// it: the rollback gives the file its captured bytes but keeps the later
// mode, owner or label, and is partial, naming them.
//
// @spec handler-audit-rule-set
// @ac AC-12
func TestShellRollback_KeepsTheIdentityOfPrev(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-12", func(t *testing.T) {})
	const captured, later = "system_u:object_r:auditd_etc_t:s0", "system_u:object_r:etc_t:s0"
	for _, c := range []struct {
		name   string
		change func(t *testing.T, prev string)
		check  func(t *testing.T, prev string)
	}{
		{"mode", func(t *testing.T, prev string) {
			if err := os.Chmod(prev, 0o644); err != nil {
				t.Fatal(err)
			}
		}, func(t *testing.T, prev string) {
			if got := stateOf(t, prev); got.mode.Perm() != 0o644 {
				t.Errorf("audit.rules.prev mode %04o, want the later 0644 kept", got.mode.Perm())
			}
		}},
		{"owner", func(t *testing.T, prev string) {
			if err := os.Chown(prev, 5, 4); err != nil {
				t.Fatal(err)
			}
		}, func(t *testing.T, prev string) {
			if got := stateOf(t, prev); got.uid != 5 || got.gid != 4 {
				t.Errorf("audit.rules.prev owner %d:%d, want the later 5:4 kept", got.uid, got.gid)
			}
		}},
		{"label", func(t *testing.T, prev string) {
			if err := os.WriteFile(prev+".kensa-label", []byte(later), 0o600); err != nil {
				t.Fatal(err)
			}
		}, func(t *testing.T, prev string) {
			if got, _ := os.ReadFile(prev + ".kensa-label"); string(got) != later {
				t.Errorf("audit.rules.prev label %q, want the later %q kept", got, later)
			}
		}},
	} {
		t.Run(c.name+" changed after the Apply", func(t *testing.T) {
			h := newAuditHost(t, 0o640)
			fakeLabels(t, h)
			h.leftoverStart()
			prev := filepath.Join(h.root, "audit.rules.prev")
			if err := os.WriteFile(prev+".kensa-label", []byte(captured), 0o600); err != nil {
				t.Fatal(err)
			}
			pre := h.remediate("b")
			c.change(t, prev)
			rb := h.rollback("b", pre)
			h.notClean("b", rb)
			c.check(t, prev)
			if got := stateOf(t, prev); got.content != h.pristine[1].content {
				t.Errorf("audit.rules.prev holds %q, want its captured bytes %q", got.content, h.pristine[1].content)
			}
			if !strings.Contains(rb.Detail, "audit.rules.prev were") {
				t.Errorf("detail does not name the identity of audit.rules.prev: %q", rb.Detail)
			}
			if !augenrulesCheck(t) {
				t.Error("audit.rules does not match rules.d after the rollback")
			}
		})
	}
}

// A hand edit to audit.rules after the Apply is not what rules.d compiles
// to. The rollback's reload copies the edited file to audit.rules.prev,
// augenrules' only copy of it; the rollback leaves that copy there, is
// partial, and says audit.rules was not as rules.d compiled it. This holds
// whether audit.rules.prev was absent at capture (the rollback would
// otherwise remove it) or held earlier rules (it would otherwise get them
// back).
//
// @spec handler-audit-rule-set
// @ac AC-12
func TestShellRollback_KeepsAHandEditInPrev(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-12", func(t *testing.T) {})
	const edit = "-w /etc/hand-after -p wa -k hand_after\n"
	for _, leftover := range []bool{false, true} {
		name := "audit.rules.prev absent at capture"
		if leftover {
			name = "audit.rules.prev present at capture"
		}
		t.Run(name, func(t *testing.T) {
			h := newAuditHost(t, 0o640)
			if leftover {
				h.leftoverStart()
			}
			pre := h.remediate("a")
			rules := filepath.Join(h.root, "audit.rules")
			f, err := os.OpenFile(rules, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteString(edit); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			rb := h.rollback("a", pre)
			h.notClean("a", rb)
			if got := stateOf(t, filepath.Join(h.root, "audit.rules.prev")); !strings.Contains(got.content, edit) {
				t.Errorf("audit.rules.prev holds %q, want the hand edit kept there", got.content)
			}
			if !strings.Contains(rb.Detail, "augenrules --check did not confirm that /etc/audit/audit.rules was what rules.d compiles to") {
				t.Errorf("detail does not say audit.rules was edited: %q", rb.Detail)
			}
			if !augenrulesCheck(t) {
				t.Error("audit.rules does not match rules.d after the rollback")
			}
		})
	}
}

// Without a working cmp, augenrules --check cannot find audit.rules as
// rules.d compiles it, so a rollback whose reload installs cannot show that
// the copy it put in audit.rules.prev is the one the Apply left: it keeps
// that copy and is partial.
//
// @spec handler-audit-rule-set
// @ac AC-12
func TestShellRollback_WithoutCmpIsPartial(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-12", func(t *testing.T) {})
	h := newAuditHost(t, 0o640)
	pre := h.remediate("a")
	bin := filepath.Join(filepath.Dir(h.root), "bin")
	if err := os.WriteFile(filepath.Join(bin, "cmp"), []byte("#!/bin/sh\nexit 2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	rb := h.rollback("a", pre)
	h.notClean("a", rb)
	if !strings.Contains(rb.Detail, "augenrules --check did not confirm that /etc/audit/audit.rules was what rules.d compiles to (it reported a change, or it could not run, for example without cmp)") {
		t.Errorf("detail does not say why audit.rules.prev was kept: %q", rb.Detail)
	}
}

// An audit.rules.prev that was absent at capture is the Apply's copy of
// audit.rules. The rollback removes it when it still holds those bytes,
// whatever mode, owner or label it was given after the Apply, and the
// rollback is clean: the host reads back as captured. This pins the
// known limit that an identity change to a file this transaction created
// goes with the file.
//
// @spec handler-audit-rule-set
// @ac AC-12
func TestShellRollback_RemovesAPrevItCreated(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-12", func(t *testing.T) {})
	h := newAuditHost(t, 0o640)
	if h.pristine[1].exists {
		t.Fatal("setup: audit.rules.prev exists before the Apply")
	}
	pre := h.remediate("a")
	prev := filepath.Join(h.root, "audit.rules.prev")
	if err := os.Chmod(prev, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(prev, 0, 4); err != nil {
		t.Fatal(err)
	}
	rb := h.rollback("a", pre)
	if !rb.Success || rb.PartialRestore {
		t.Errorf("rollback: %+v", rb)
	}
	if got := stateOf(t, prev); got.exists {
		t.Errorf("audit.rules.prev %+v after the rollback, want it removed", got)
	}
}

// audit.rules.prev holding bytes that are not valid UTF-8 is captured as is,
// and the pre-state check every remediation runs before any change refuses
// that pre-state, naming the field: the transaction log could not keep it
// byte for byte, so the rollback could not give it back.
//
// @spec handler-audit-rule-set
// @ac AC-10
func TestCapture_PrevNotUTF8IsRefusedBeforeAnyChange(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-10", func(t *testing.T) {})
	h := newAuditHost(t, 0o640)
	prev := filepath.Join(h.root, "audit.rules.prev")
	if err := os.WriteFile(prev, []byte("## earlier \xff\xfe rules\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pre, err := auditruleset.New().Capture(context.Background(), h.tr, ruleParams("a"))
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	err = prestatecheck.PreStates([]api.PreState{*pre})
	t.Logf("pre-state check: %v", err)
	if !errors.Is(err, prestatecheck.ErrNotUTF8) || !strings.Contains(err.Error(), "augenrules_outputs") {
		t.Errorf("pre-state check = %v, want a refusal naming augenrules_outputs", err)
	}
	if got := stateOf(t, prev); got.content != "## earlier \xff\xfe rules\n" {
		t.Errorf("audit.rules.prev changed: %q", got.content)
	}
}
