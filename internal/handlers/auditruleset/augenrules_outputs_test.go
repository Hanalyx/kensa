package auditruleset_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/auditruleset"
	"github.com/Hanalyx/kensa/internal/targetenv"
)

// auditRooted runs every command under a real sh, through the shell path (it
// hides the local transport's fsatomic and kernel-IO methods), with
// /etc/audit moved into a test directory. The directory's path must not
// contain "/etc/audit", or a rewrite would apply twice. SELinux is active
// for the test only when selinux names a file that stands for
// /sys/fs/selinux/enforce; otherwise that path is moved to one that does not
// exist, whatever the host.
type auditRooted struct {
	api.Transport
	to      string
	selinux string
}

func (r auditRooted) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	enforce := r.selinux
	if enforce == "" {
		enforce = filepath.Join(filepath.Dir(r.to), "no-selinuxfs", "enforce")
	}
	cmd = strings.ReplaceAll(cmd, "/sys/fs/selinux/enforce", enforce)
	return r.Transport.Run(ctx, strings.ReplaceAll(cmd, "/etc/audit", r.to))
}

// realAugenrules puts the host's own augenrules script on PATH, with
// /etc/audit, its mktemp directory and its absolute /sbin/auditctl moved into
// the test's directories, and an auditctl stub that reports a mutable config
// with no rules and accepts every load. Everything augenrules does to files
// (compile rules.d, copy audit.rules to audit.rules.prev, copy the new rules
// over audit.rules, chmod 0640) is the installed script's own code; only the
// kernel load is stubbed. It skips when augenrules is not installed.
func realAugenrules(t *testing.T) (tr api.Transport, root, tmp string) {
	t.Helper()
	var src string
	for _, p := range []string{"/usr/sbin/augenrules", "/sbin/augenrules"} {
		if _, err := os.Stat(p); err == nil {
			src = p
			break
		}
	}
	if src == "" {
		if p, err := exec.LookPath("augenrules"); err == nil {
			src = p
		}
	}
	if src == "" {
		if os.Getenv("KENSA_REQUIRE_AUGENRULES") == "1" {
			t.Fatal("augenrules is not installed, and KENSA_REQUIRE_AUGENRULES=1 (make test-root) requires these cases to run")
		}
		t.Skip("augenrules is not installed; make test-root runs these cases")
	}
	if _, err := exec.LookPath("cmp"); err != nil {
		// augenrules compares with cmp; without it every reload rewrites
		// both outputs, which no host with the audit package does.
		if os.Getenv("KENSA_REQUIRE_AUGENRULES") == "1" {
			t.Fatal("cmp (diffutils) is not installed, which augenrules needs")
		}
		t.Skip("cmp (diffutils) is not installed, which augenrules needs")
	}
	body, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"/etc/audit/audit.rules", "/etc/audit/rules.d", "mktemp /tmp/aurules", "/sbin/auditctl -R"} {
		if !strings.Contains(string(body), want) {
			if os.Getenv("KENSA_REQUIRE_AUGENRULES") == "1" {
				t.Fatalf("%s does not contain %q; this test knows only the augenrules that does", src, want)
			}
			t.Skipf("%s does not contain %q; this test knows only the augenrules that does", src, want)
		}
	}
	base := t.TempDir()
	root = filepath.Join(base, "auditroot")
	tmp = filepath.Join(base, "tmp")
	bin := filepath.Join(base, "bin")
	for _, d := range []string{filepath.Join(root, "rules.d"), tmp, bin} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	script := strings.NewReplacer(
		"/etc/audit", root,
		"mktemp /tmp/aurules", "mktemp "+tmp+"/aurules",
		"/sbin/auditctl", filepath.Join(bin, "auditctl"),
		"/usr/sbin/restorecon", filepath.Join(bin, "restorecon"),
	).Replace(string(body))
	stub := "#!/bin/sh\ncase \"$1\" in -s) echo 'enabled 1' ;; -l) echo 'No rules' ;; esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "augenrules"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "auditctl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	return auditRooted{Transport: local.New(), to: root}, root, tmp
}

// fileState is a file's bytes, mode and owner, or its absence.
type fileState struct {
	exists   bool
	content  string
	mode     os.FileMode
	uid, gid uint32
	ino      uint64
}

func stateOf(t *testing.T, path string) fileState {
	t.Helper()
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return fileState{}
	}
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return fileState{exists: true, content: string(b), mode: fi.Mode(), uid: st.Uid, gid: st.Gid, ino: st.Ino}
}

func (s fileState) sameAs(o fileState) bool {
	return s.exists == o.exists && s.content == o.content && s.mode == o.mode && s.uid == o.uid && s.gid == o.gid
}

// Over direct SSH, augenrules --load copies audit.rules to audit.rules.prev
// and rewrites audit.rules (mode 0640). The Apply and the Rollback both run
// it, so a rollback that restored only the drop-in left an audit.rules.prev
// holding the remediated rules, created where none existed or overwriting
// the earlier one, and still reported success. With the installed augenrules
// and the handler's own commands, a rollback now gives both files back as
// capture found them: an absent audit.rules.prev is removed, an existing one
// gets its bytes, mode and owner (same inode) back, and so does an
// audit.rules whose mode was not 0640. The Apply is checked to have changed
// audit.rules.prev, so the restore is not vacuous.
//
// @spec handler-audit-rule-set
// @ac AC-09
func TestShellRollback_RestoresAugenrulesOutputs(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-09", func(t *testing.T) {})
	cases := []struct {
		name string
		// setup runs after rules.d/audit.rules exists and augenrules has
		// compiled it into audit.rules.
		setup func(t *testing.T, root string)
	}{
		{"audit.rules.prev absent before", func(t *testing.T, root string) {}},
		{"audit.rules.prev existed with earlier content", func(t *testing.T, root string) {
			if err := os.WriteFile(filepath.Join(root, "audit.rules.prev"), []byte("## an earlier audit.rules\n-D\n-w /etc/earlier -p wa -k earlier\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"audit.rules mode 0600 before", func(t *testing.T, root string) {
			if err := os.Chmod(filepath.Join(root, "audit.rules"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			tr, root, tmp := realAugenrules(t)
			if err := os.WriteFile(filepath.Join(root, "rules.d", "audit.rules"), []byte("-D\n-b 8192\n-f 1\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("augenrules").CombinedOutput(); err != nil {
				t.Fatalf("augenrules setup: %v: %s", err, out)
			}
			c.setup(t, root)
			rules, prev := filepath.Join(root, "audit.rules"), filepath.Join(root, "audit.rules.prev")
			beforeRules, beforePrev := stateOf(t, rules), stateOf(t, prev)
			if !beforeRules.exists {
				t.Fatal("setup: augenrules wrote no audit.rules")
			}

			h := auditruleset.New()
			params := api.Params{"rule": "-w /etc/kensa-prev-test -p wa -k kensa_prev", "persist_file": "/etc/audit/rules.d/50-kensa-prev.rules"}
			pre, err := h.Capture(ctx, tr, params)
			if err != nil {
				t.Fatalf("Capture: %v", err)
			}
			if res, err := h.Apply(ctx, tr, params, pre); err != nil || !res.Success {
				t.Fatalf("Apply: %v %+v", err, res)
			}
			if mid := stateOf(t, prev); mid.sameAs(beforePrev) {
				t.Fatal("the Apply's augenrules --load did not change audit.rules.prev, so this case shows nothing")
			}
			rb, err := h.Rollback(ctx, tr, pre)
			if err != nil {
				t.Fatalf("Rollback: %v", err)
			}
			if !rb.Success {
				t.Errorf("Rollback: %+v", rb)
			}
			if _, err := os.Lstat(filepath.Join(root, "rules.d", "50-kensa-prev.rules")); !os.IsNotExist(err) {
				t.Errorf("the drop-in Kensa created is still there: %v", err)
			}
			if got := stateOf(t, prev); !got.sameAs(beforePrev) {
				t.Errorf("audit.rules.prev after rollback = %+v, want %+v", got, beforePrev)
			} else if beforePrev.exists && got.ino != beforePrev.ino {
				t.Errorf("audit.rules.prev was replaced (inode %d, was %d)", got.ino, beforePrev.ino)
			}
			if got := stateOf(t, rules); !got.sameAs(beforeRules) {
				t.Errorf("audit.rules after rollback = %+v, want %+v", got, beforeRules)
			}
			if left, _ := filepath.Glob(filepath.Join(tmp, "*")); len(left) != 0 {
				t.Errorf("augenrules left temporary files: %v", left)
			}
		})
	}
}

// augenrulesCheck runs the test's augenrules --check and reports whether it
// found audit.rules to match the rules compiled from rules.d.
func augenrulesCheck(t *testing.T) bool {
	t.Helper()
	out, err := exec.Command("augenrules", "--check").CombinedOutput()
	if err != nil {
		t.Fatalf("augenrules --check: %v: %s", err, out)
	}
	switch {
	case strings.Contains(string(out), "No change"):
		return true
	case strings.Contains(string(out), "Rules have changed"):
		return false
	}
	t.Fatalf("augenrules --check printed %q", out)
	return false
}

// auditHost is the test's audit directory with two remediations of it.
type auditHost struct {
	t        *testing.T
	tr       api.Transport
	root     string
	pristine [2]fileState // audit.rules, audit.rules.prev before any remediation
}

func newAuditHost(t *testing.T, rulesMode os.FileMode) *auditHost {
	tr, root, _ := realAugenrules(t)
	if err := os.WriteFile(filepath.Join(root, "rules.d", "audit.rules"), []byte("-D\n-b 8192\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("augenrules").CombinedOutput(); err != nil {
		t.Fatalf("augenrules setup: %v: %s", err, out)
	}
	if err := os.Chmod(filepath.Join(root, "audit.rules"), rulesMode); err != nil {
		t.Fatal(err)
	}
	h := &auditHost{t: t, tr: tr, root: root}
	h.pristine = h.outputs()
	return h
}

func (h *auditHost) outputs() [2]fileState {
	return [2]fileState{stateOf(h.t, filepath.Join(h.root, "audit.rules")), stateOf(h.t, filepath.Join(h.root, "audit.rules.prev"))}
}

func ruleParams(name string) api.Params {
	return api.Params{"rule": "-w /etc/kensa-" + name + " -p wa -k kensa_" + name, "persist_file": "/etc/audit/rules.d/50-kensa-" + name + ".rules"}
}

// remediate captures and applies one rule, as one transaction.
func (h *auditHost) remediate(name string) *api.PreState {
	h.t.Helper()
	ctx := context.Background()
	pre, err := auditruleset.New().Capture(ctx, h.tr, ruleParams(name))
	if err != nil {
		h.t.Fatalf("Capture %s: %v", name, err)
	}
	if res, err := auditruleset.New().Apply(ctx, h.tr, ruleParams(name), pre); err != nil || !res.Success {
		h.t.Fatalf("Apply %s: %v %+v", name, err, res)
	}
	return pre
}

func (h *auditHost) rollback(name string, pre *api.PreState) *api.RollbackResult {
	h.t.Helper()
	rb, err := auditruleset.New().Rollback(context.Background(), h.tr, pre)
	if err != nil {
		h.t.Fatalf("Rollback %s: %v", name, err)
	}
	return rb
}

// noFalseSuccess fails when a rollback reported a clean restore while the
// host is not consistent: audit.rules must match rules.d, and the outputs
// must be as they were before every remediation the rollback undid.
func (h *auditHost) noFalseSuccess(name string, rb *api.RollbackResult, want [2]fileState) {
	h.t.Helper()
	consistent := augenrulesCheck(h.t)
	got := h.outputs()
	if rb.Success && (!consistent || !got[0].sameAs(want[0]) || !got[1].sameAs(want[1])) {
		h.t.Errorf("%s: clean rollback over a host that is not restored (check consistent=%v): audit.rules %+v want %+v; audit.rules.prev %+v want %+v; detail %q",
			name, consistent, got[0], want[0], got[1], want[1], rb.Detail)
	}
	if !consistent {
		h.t.Errorf("%s: audit.rules does not match rules.d after the rollback (augenrules --check)", name)
	}
}

// Two remediations of one host, each its own transaction, rolled back in
// every order a session or an operator can give, and with a reload by
// something other than Kensa in between, using the installed augenrules.
// audit.rules always ends matching rules.d (augenrules --check), and no
// rollback reports a clean restore unless audit.rules and audit.rules.prev
// are as they were before what it undid. Rolled back newest first, both are
// clean and the host ends as it began, mode included. A pre-state from before
// the record ends consistent and partial.
//
// @spec handler-audit-rule-set
// @ac AC-11
func TestShellRollback_SharedOutputsAcrossTransactions(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-11", func(t *testing.T) {})
	for _, mode := range []os.FileMode{0o640, 0o600} {
		t.Run(fmt.Sprintf("newest first, audit.rules %04o", mode), func(t *testing.T) {
			h := newAuditHost(t, mode)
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
		})
		t.Run(fmt.Sprintf("oldest first as a session rolls back, audit.rules %04o", mode), func(t *testing.T) {
			h := newAuditHost(t, mode)
			preA := h.remediate("a")
			preB := h.remediate("b")
			afterB := h.outputs()
			rb := h.rollback("a", preA)
			h.noFalseSuccess("a", rb, afterB)
			rb = h.rollback("b", preB)
			h.noFalseSuccess("b", rb, h.pristine)
			if got := h.outputs()[0]; got.content != h.pristine[0].content || got.mode != h.pristine[0].mode {
				t.Errorf("audit.rules after both rollbacks = %+v, want %+v", got, h.pristine[0])
			}
		})
	}
	t.Run("older one alone", func(t *testing.T) {
		h := newAuditHost(t, 0o640)
		preA := h.remediate("a")
		h.remediate("b")
		afterB := h.outputs()
		rb := h.rollback("a", preA)
		h.noFalseSuccess("a", rb, afterB)
		if rb.Success {
			t.Errorf("rolling back a under b: clean %q", rb.Detail)
		}
	})
	t.Run("reload by something else in between", func(t *testing.T) {
		h := newAuditHost(t, 0o640)
		preA := h.remediate("a")
		if err := os.WriteFile(filepath.Join(h.root, "rules.d", "60-operator.rules"), []byte("-w /etc/operator -p wa -k operator\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("augenrules", "--load").CombinedOutput(); err != nil {
			t.Fatalf("operator reload: %v: %s", err, out)
		}
		afterReload := h.outputs()
		rb := h.rollback("a", preA)
		h.noFalseSuccess("a", rb, afterReload)
		if rb.Success {
			t.Errorf("rolling back after an outside reload: clean %q", rb.Detail)
		}
		if !strings.Contains(rb.Detail, "was not as this transaction's Apply left it") {
			t.Errorf("detail does not say audit.rules.prev changed since the Apply: %q", rb.Detail)
		}
	})
	t.Run("pre-state from before the record", func(t *testing.T) {
		h := newAuditHost(t, 0o640)
		preA := h.remediate("a")
		delete(preA.Data, "augenrules_outputs")
		rb := h.rollback("a", preA)
		h.noFalseSuccess("a", rb, h.pristine)
		if rb.Success || !rb.PartialRestore || !strings.Contains(rb.Detail, "predates that record") {
			t.Errorf("earlier release: %+v", rb)
		}
	})
}

// A directory at audit.rules.prev, put there after capture, makes Apply and
// Rollback refuse before any change, with the installed augenrules (only the
// kernel load stubbed), on a mutable and on an immutable config: augenrules
// would copy audit.rules into it.
//
// @spec handler-audit-rule-set
// @ac AC-10
func TestShell_NonRegularAugenrulesOutputIsRefused(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-10", func(t *testing.T) {})
	for _, enabled := range []int{1, 2} {
		t.Run(fmt.Sprintf("enabled %d", enabled), func(t *testing.T) {
			ctx := context.Background()
			tr, root, _ := realAugenrules(t)
			if err := os.WriteFile(filepath.Join(root, "rules.d", "audit.rules"), []byte("-D\n-b 8192\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("augenrules").CombinedOutput(); err != nil {
				t.Fatalf("augenrules setup: %v: %s", err, out)
			}
			if enabled == 2 {
				stub, err := exec.LookPath("auditctl")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(stub, []byte("#!/bin/sh\ncase \"$1\" in -s) echo 'enabled 2' ;; -l) echo 'No rules' ;; esac\nexit 0\n"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			prev := filepath.Join(root, "audit.rules.prev")
			dropin := filepath.Join(root, "rules.d", "50-kensa-dir.rules")
			h := auditruleset.New()
			params := api.Params{"rule": "-w /etc/kensa-dir-test -p wa -k kensa_dir", "persist_file": "/etc/audit/rules.d/50-kensa-dir.rules"}
			pre, err := h.Capture(ctx, tr, params)
			if err != nil {
				t.Fatal(err)
			}
			if staged, _ := pre.Data["immutable_staged"].(bool); staged != (enabled == 2) {
				t.Fatalf("immutable_staged = %v with enabled %d", staged, enabled)
			}
			if err := os.Mkdir(prev, 0o700); err != nil {
				t.Fatal(err)
			}
			if res, err := h.Apply(ctx, tr, params, pre); err == nil && res.Success {
				t.Errorf("Apply with a directory at audit.rules.prev must refuse; detail: %s", res.Detail)
			}
			if _, err := os.Lstat(dropin); err == nil {
				t.Error("Apply wrote the drop-in before refusing")
			}
			if entries, _ := os.ReadDir(prev); len(entries) != 0 {
				t.Errorf("Apply wrote into the directory at audit.rules.prev: %v", entries)
			}
			if err := os.Remove(prev); err != nil {
				t.Fatal(err)
			}
			if res, err := h.Apply(ctx, tr, params, pre); err != nil || !res.Success {
				t.Fatalf("Apply on plain paths: %v %+v", err, res)
			}
			if err := os.RemoveAll(prev); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(prev, 0o700); err != nil {
				t.Fatal(err)
			}
			if rb, err := h.Rollback(ctx, tr, pre); err == nil && rb.Success {
				t.Errorf("Rollback with a directory at audit.rules.prev must refuse; detail: %s", rb.Detail)
			}
			if _, err := os.Lstat(dropin); err != nil {
				t.Errorf("Rollback removed the drop-in before refusing: %v", err)
			}
			if entries, _ := os.ReadDir(prev); len(entries) != 0 {
				t.Errorf("Rollback wrote into the directory at audit.rules.prev: %v", entries)
			}
		})
	}
}

// shellFake is a fake shell host whose augenrules outputs read the same on
// every read, so a rollback of a pre-state recording them (see
// auditruleset.WithSteadyOutputs) finds nothing to restore.
func shellFake() *engine.FakeTransport {
	tp := engine.NewFakeTransport()
	auditruleset.StubSteadyOutputs(tp.Results)
	tp.Respond = func(cmd string) (*api.CommandResult, bool) {
		if auditruleset.IsRollbackScript(cmd) {
			return &api.CommandResult{Stdout: auditruleset.SteadyRollbackStdout}, true
		}
		return nil, false
	}
	return tp
}

// copyingAugenrules puts on PATH an augenrules that, like the real one,
// copies audit.rules onto audit.rules.prev through its name, and an auditctl
// that reports the given enabled state and no rules.
func copyingAugenrules(t *testing.T, root string, enabled int) {
	t.Helper()
	bin := t.TempDir()
	for name, body := range map[string]string{
		"augenrules": fmt.Sprintf("cp %s/audit.rules %s/audit.rules.prev\n", root, root),
		"auditctl":   fmt.Sprintf("case \"$1\" in -s) echo 'enabled %d' ;; *) echo 'No rules' ;; esac\n", enabled),
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
}

// augenrules copies onto audit.rules.prev through its name, so a symbolic
// link planted there after capture would have it write the link's target.
// Over a real shell, with an augenrules stub that copies as the real one
// does, Apply and Rollback refuse such a link before any change, on a mutable
// config and on an immutable one (the staged Apply and Rollback): the
// drop-in, the link and its target stay as they were. The same steps with
// the link guard removed write the target.
//
// @spec handler-audit-rule-set
// @ac AC-10
func TestShell_LinkedAugenrulesOutputIsRefused(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-10", func(t *testing.T) {})
	for _, enabled := range []int{1, 2} {
		t.Run(fmt.Sprintf("enabled %d", enabled), func(t *testing.T) {
			ctx := context.Background()
			base := t.TempDir()
			root := filepath.Join(base, "auditroot")
			copyingAugenrules(t, root, enabled)
			if err := os.MkdirAll(filepath.Join(root, "rules.d"), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "audit.rules"), []byte("-D\n"), 0o640); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(base, "target")
			if err := os.WriteFile(target, []byte("keep\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			prev := filepath.Join(root, "audit.rules.prev")
			dropin := filepath.Join(root, "rules.d", "50-kensa-link.rules")
			tr := auditRooted{Transport: local.New(), to: root}
			h := auditruleset.New()
			params := api.Params{"rule": "-w /etc/kensa-link-test -p wa -k kensa_link", "persist_file": "/etc/audit/rules.d/50-kensa-link.rules"}
			pre, err := h.Capture(ctx, tr, params)
			if err != nil {
				t.Fatal(err)
			}
			if staged, _ := pre.Data["immutable_staged"].(bool); staged != (enabled == 2) {
				t.Fatalf("immutable_staged = %v with enabled %d", staged, enabled)
			}
			unchanged := func(stage string, dropinWant bool) {
				t.Helper()
				if got, _ := os.ReadFile(target); string(got) != "keep\n" {
					t.Errorf("%s: the link's target was written: %q", stage, got)
				}
				if fi, err := os.Lstat(prev); err != nil || fi.Mode()&os.ModeSymlink == 0 {
					t.Errorf("%s: the link at audit.rules.prev is gone: %v", stage, err)
				}
				if _, err := os.Lstat(dropin); (err == nil) != dropinWant {
					t.Errorf("%s: drop-in present = %v, want %v", stage, err == nil, dropinWant)
				}
			}

			if err := os.Symlink(target, prev); err != nil {
				t.Fatal(err)
			}
			if res, err := h.Apply(ctx, tr, params, pre); err == nil && res.Success {
				t.Errorf("Apply with a link at audit.rules.prev must refuse; detail: %s", res.Detail)
			}
			unchanged("Apply", false)

			if err := os.Remove(prev); err != nil {
				t.Fatal(err)
			}
			if res, err := h.Apply(ctx, tr, params, pre); err != nil || !res.Success {
				t.Fatalf("Apply on plain paths: %v %+v", err, res)
			}
			if err := os.Remove(prev); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, prev); err != nil {
				t.Fatal(err)
			}
			if rb, err := h.Rollback(ctx, tr, pre); err == nil && rb.Success {
				t.Errorf("Rollback with a link at audit.rules.prev must refuse; detail: %s", rb.Detail)
			}
			unchanged("Rollback", true)
		})
	}
}

// A rollback whose drop-in guard refuses (a symbolic link at the drop-in)
// changes nothing, the augenrules outputs included: the outputs handling is
// in the same command, after the guards.
//
// @spec handler-audit-rule-set
// @ac AC-10
func TestShell_DropinRefusalLeavesTheOutputs(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-10", func(t *testing.T) {})
	ctx := context.Background()
	base := t.TempDir()
	root := filepath.Join(base, "auditroot")
	copyingAugenrules(t, root, 1)
	if err := os.MkdirAll(filepath.Join(root, "rules.d"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "audit.rules"), []byte("-D\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tr := auditRooted{Transport: local.New(), to: root}
	h := auditruleset.New()
	params := api.Params{"rule": "-w /etc/kensa-dropin-test -p wa -k kensa_dropin", "persist_file": "/etc/audit/rules.d/50-kensa-dropin.rules"}
	pre, err := h.Capture(ctx, tr, params)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := h.Apply(ctx, tr, params, pre); err != nil || !res.Success {
		t.Fatalf("Apply: %v %+v", err, res)
	}
	dropin := filepath.Join(root, "rules.d", "50-kensa-dropin.rules")
	elsewhere := filepath.Join(base, "elsewhere.rules")
	if err := os.Rename(dropin, elsewhere); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, dropin); err != nil {
		t.Fatal(err)
	}
	rules, prev := filepath.Join(root, "audit.rules"), filepath.Join(root, "audit.rules.prev")
	beforeRules, beforePrev := stateOf(t, rules), stateOf(t, prev)
	if rb, err := h.Rollback(ctx, tr, pre); err == nil && rb.Success {
		t.Errorf("Rollback through a linked drop-in must refuse; detail: %s", rb.Detail)
	}
	if got := stateOf(t, rules); !got.sameAs(beforeRules) {
		t.Errorf("audit.rules changed by a refused rollback: %+v, was %+v", got, beforeRules)
	}
	if got := stateOf(t, prev); !got.sameAs(beforePrev) {
		t.Errorf("audit.rules.prev changed by a refused rollback: %+v, was %+v", got, beforePrev)
	}
}
