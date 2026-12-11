package auditruleset_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/auditnl"
	"github.com/Hanalyx/kensa/internal/check"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/auditruleset"
	"github.com/Hanalyx/kensa/internal/shellcapture"
)

// scanCmd is the rules.d scan the conflict guard runs (must match
// auditRulesScanCmd in the handler).
const scanCmd = "if [ ! -d /etc/audit/rules.d ]; then [ -x /etc/audit ] && exit 0; exit 2; fi; " +
	"[ -r /etc/audit/rules.d ] && [ -x /etc/audit/rules.d ] || exit 2; " +
	"set -- /etc/audit/rules.d/*.rules; [ -e \"$1\" ] || [ -L \"$1\" ] || exit 0; " +
	"grep -hE '^[[:space:]]*-(w|a|A)' \"$@\"; rc=$?; [ $rc -le 1 ] && exit 0; exit $rc"

// measuredHost answers the host-facts probe for these lines as an x86_64
// host with audit-4.0.3 where every probed path is a regular file.
func measuredHost(tp *engine.FakeTransport, lines ...string) {
	out := "machine\tx86_64\nauditctl\tauditctl version 4.0.3\nuid\troot\t0\n"
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) > 1 && f[0] == "-w" {
			out += "path\t" + f[1] + "\tother\n"
		}
	}
	tp.Results[check.AuditTargetProbe(lines)] = &api.CommandResult{Stdout: out}
}

// applyOutcome reads what Apply returned. A refusal is a nil StepResult and
// an error wrapping api.ErrRefused; it reports refused and the reason with
// the sentinel's suffix removed. Any other error, or a StepResult that did
// not succeed, fails the test.
func applyOutcome(t *testing.T, res *api.StepResult, err error) (refused bool, reason string) {
	t.Helper()
	if err != nil {
		if !errors.Is(err, api.ErrRefused) {
			t.Fatalf("Apply: %v", err)
		}
		if res != nil {
			t.Fatalf("Apply refused but returned a StepResult: %+v", res)
		}
		return true, strings.TrimSuffix(err.Error(), ": "+api.ErrRefused.Error())
	}
	if res == nil {
		t.Fatal("Apply returned neither a StepResult nor an error")
	}
	if !res.Success {
		t.Fatalf("Apply failed without refusing: %+v", res)
	}
	return false, res.Detail
}

// mustRefuse fails the test unless Apply refused before any change, and
// returns the refusal reason.
func mustRefuse(t *testing.T, res *api.StepResult, err error) string {
	t.Helper()
	refused, reason := applyOutcome(t, res, err)
	if !refused {
		t.Fatalf("Apply succeeded, want a refusal: %s", reason)
	}
	return reason
}

// assertNotWritten fails when Apply wrote or loaded the drop-in. The write
// path always ends in augenrules --load (or a netlink write), which the
// guard short-circuits before; the base64 existence-read is not a write.
func assertNotWritten(t *testing.T, tp *engine.FakeTransport) {
	t.Helper()
	for _, cmd := range tp.Runs {
		if strings.Contains(cmd, "augenrules") || strings.Contains(cmd, "> "+auditPath) {
			t.Errorf("Apply wrote the drop-in despite the refusal: %q", cmd)
		}
	}
}

// The same watch under the same key in another drop-in is one kernel rule,
// so writing it again would abort the audit load at reboot: refused. The
// same watch under another key is a different kernel rule (captured on RHEL
// 10.2 and Rocky 9.8: both load), so it is written.
//
// @spec auditnl-rule-set
// @ac AC-08
func TestApply_RefusesCrossFileDuplicate(t *testing.T) {
	t.Run("auditnl-rule-set/AC-08", func(t *testing.T) {})
	const rule = "-w /etc/shadow -p wa -k identity"
	for _, c := range []struct {
		onDisk string
		refuse bool
	}{
		{"-a always,exit -F path=/etc/shadow -F perm=wa -k identity", true},
		{"-w /etc/shadow -p wa -k audit_rules_usergroup_modification", false},
	} {
		tp := engine.NewFakeTransport()
		tp.Results[scanCmd] = &api.CommandResult{Stdout: c.onDisk + "\n"}
		measuredHost(tp, rule, c.onDisk)
		res, err := auditruleset.New().Apply(context.Background(), tp,
			api.Params{"rule": rule, "persist_file": auditPath}, nil)
		refused, detail := applyOutcome(t, res, err)
		if refused != c.refuse {
			t.Errorf("against %q: refused=%v, want %v (detail %q)", c.onDisk, refused, c.refuse, detail)
		}
		if c.refuse {
			if !strings.Contains(detail, "conflict") || !strings.Contains(detail, "same kernel rule") {
				t.Errorf("conflict detail should explain the duplicate; got %q", detail)
			}
			assertNotWritten(t, tp)
		}
	}
}

// A syscall rule already in rules.d under the same key, written with its
// syscalls in another order and auid!=-1 for auid!=unset, is refused; the
// same rule under another key loads beside it and is written.
//
// @spec auditnl-rule-set
// @ac AC-08
func TestApply_SyscallDuplicateNeedsTheSameKey(t *testing.T) {
	t.Run("auditnl-rule-set/AC-08", func(t *testing.T) {})
	const onDisk = "-a always,exit -F arch=b64 -S chown,fchown,fchownat,lchown -F auid>=1000 -F auid!=-1 -F key=perm_mod"
	for _, c := range []struct {
		rule   string
		refuse bool
	}{
		{"-a always,exit -F arch=b64 -S lchown,fchownat,fchown,chown -F auid>=1000 -F auid!=unset -k perm_mod", true},
		{"-a always,exit -F arch=b64 -S chown,fchown,fchownat,lchown -F auid>=1000 -F auid!=unset -k perm_mod_kensa", false},
	} {
		tp := engine.NewFakeTransport()
		tp.Results[scanCmd] = &api.CommandResult{Stdout: onDisk + "\n"}
		measuredHost(tp, c.rule, onDisk)
		res, err := auditruleset.New().Apply(context.Background(), tp,
			api.Params{"rule": c.rule, "persist_file": auditPath}, nil)
		refused, detail := applyOutcome(t, res, err)
		if refused != c.refuse {
			t.Errorf("%q: refused=%v, want %v (detail %q)", c.rule, refused, c.refuse, detail)
		}
	}
}

// The guard fails closed: when it cannot read the target drop-in, the
// rules.d files or the host facts, it refuses rather than write a rule it
// cannot show is not a duplicate. A host with no rules.d directory has no
// rules to collide with, and a pair it cannot resolve is refused like a
// duplicate. A flag written against its argument still reaches the guard.
//
// @spec auditnl-rule-set
// @ac AC-09
func TestApply_GuardFailsClosed(t *testing.T) {
	t.Run("auditnl-rule-set/AC-09", func(t *testing.T) {
		const rule = "-a always,exit -F arch=b64 -S chown -F auid>=1000 -k perm_mod"
		apply := func(tp *engine.FakeTransport) (refused bool, reason string) {
			t.Helper()
			res, err := auditruleset.New().Apply(context.Background(), tp,
				api.Params{"rule": rule, "persist_file": auditPath}, nil)
			return applyOutcome(t, res, err)
		}
		// Unreadable rules.d (grep exit 2, as for a non-root reader).
		tp := engine.NewFakeTransport()
		tp.Results[scanCmd] = &api.CommandResult{ExitCode: 2, Stderr: "Permission denied"}
		if refused, reason := apply(tp); !refused || !strings.Contains(reason, "cannot read /etc/audit/rules.d") {
			t.Errorf("unreadable rules.d: refused=%v reason=%q", refused, reason)
		}
		assertNotWritten(t, tp)
		// A host-facts probe that fails.
		const onDisk = "-a always,exit -F arch=b64 -S chmod -F auid>=1000 -k perm_mod"
		tp = engine.NewFakeTransport()
		tp.Results[scanCmd] = &api.CommandResult{Stdout: onDisk + "\n"}
		tp.Results[check.AuditTargetProbe([]string{rule, onDisk})] = &api.CommandResult{ExitCode: 1}
		if refused, reason := apply(tp); !refused || !strings.Contains(reason, "host facts") {
			t.Errorf("failed probe: refused=%v reason=%q", refused, reason)
		}
		assertNotWritten(t, tp)
		// Unreadable target drop-in.
		tp = engine.NewFakeTransport()
		tp.Results[shellcapture.ExistenceReadCmd("-e", "'"+auditPath+"'", "__KENSA_ABSENT__")] = &api.CommandResult{ExitCode: 1, Stderr: "Input/output error"}
		if refused, reason := apply(tp); !refused || !strings.Contains(reason, "cannot read "+auditPath) {
			t.Errorf("unreadable drop-in: refused=%v reason=%q", refused, reason)
		}
		// An unresolved pair: the same syscall rule with auid written as a
		// name only a directory service knows. Refused, with the reason.
		const named = "-a always,exit -F arch=b64 -S chown -F auid>=1000 -F euid=ldapuser -k perm_mod"
		const numeric = "-a always,exit -F arch=b64 -S chown -F auid>=1000 -F euid=1500 -k perm_mod"
		tp = engine.NewFakeTransport()
		tp.Results[scanCmd] = &api.CommandResult{Stdout: named + "\n"}
		measuredHost(tp, numeric, named)
		res, err := auditruleset.New().Apply(context.Background(), tp,
			api.Params{"rule": numeric, "persist_file": auditPath}, nil)
		refused, reason := applyOutcome(t, res, err)
		if !refused || !strings.Contains(reason, "cannot show") {
			t.Errorf("unresolved pair: refused=%v reason=%q", refused, reason)
		}
		// No rules.d lines at all: nothing to collide with.
		tp = engine.NewFakeTransport()
		if refused, reason := apply(tp); refused {
			t.Errorf("empty rules.d: refused: %q", reason)
		}
		// Two lines of one rule that alias each other are refused even with
		// nothing on disk.
		tp = engine.NewFakeTransport()
		twoWays := "-a always,exit -F arch=b64 -S chown -F auid>=1000 -k perm_mod\n" +
			"-a always,exit -F arch=x86_64 -S chown -F auid>=1000 -F key=perm_mod"
		measuredHost(tp, auditnl.RuleLines(twoWays)...)
		res, err = auditruleset.New().Apply(context.Background(), tp,
			api.Params{"rule": twoWays, "persist_file": auditPath}, nil)
		refused, reason = applyOutcome(t, res, err)
		if !refused || !strings.Contains(reason, "in this rule build the same kernel rule") {
			t.Errorf("self-aliasing rule: refused=%v reason=%q", refused, reason)
		}
		assertNotWritten(t, tp)
		// An attached flag in rules.d reaches the comparison.
		tp = engine.NewFakeTransport()
		const attached = "-aalways,exit -Farch=b64 -Schown -Fauid>=1000 -kperm_mod"
		tp.Results[scanCmd] = &api.CommandResult{Stdout: attached + "\n"}
		measuredHost(tp, rule, attached)
		if refused, reason := apply(tp); !refused || !strings.Contains(reason, "same kernel rule") {
			t.Errorf("attached-flag duplicate: refused=%v reason=%q", refused, reason)
		}
	})
}

// No conflict when the action is NOT already present: Apply proceeds normally.
//
// @spec auditnl-rule-set
// @ac AC-08
func TestApply_NoConflictWhenActionAbsent(t *testing.T) {
	t.Run("auditnl-rule-set/AC-08", func(t *testing.T) {})
	tp := engine.NewFakeTransport()
	// Live ruleset watches something else — no overlap with our rule.
	tp.Results[scanCmd] = &api.CommandResult{
		Stdout: "-w /etc/passwd -p wa -k identity\n",
	}
	res, err := auditruleset.New().Apply(context.Background(), tp,
		api.Params{"rule": "-w /etc/gshadow -p wa -k identity", "persist_file": auditPath}, nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Success {
		t.Errorf("Apply should proceed when there is no conflict; got Success=false detail=%q", res.Detail)
	}
}
