package auditruleset_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/auditnl"
	"github.com/Hanalyx/kensa/internal/handlers/auditruleset"
)

// The four xattr lines the STIG requires, in the text of the pending change
// that adds the three missing ones to the xattr rule. A host remediated by
// v0.13.0 holds only xattrLines[1], the b64 auid>=1000 line. v0.13.0 wrote it
// with another syscall order, which builds the same wire.
var xattrLines = []string{
	"-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -k perm_mod",
	"-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -k perm_mod",
	"-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid=0 -k perm_mod",
	"-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid=0 -k perm_mod",
}

const xattrDropin = "/etc/audit/rules.d/50-xattr.rules"

func xattrParams() api.Params {
	return api.Params{"rule": strings.Join(xattrLines, "\n"), "persist_file": xattrDropin}
}

func mustWire(t *testing.T, line string) []byte {
	t.Helper()
	w, err := auditnl.BuildRule(line)
	if err != nil {
		t.Fatalf("BuildRule(%q): %v", line, err)
	}
	return w
}

// v013Host is a fake host as v0.13.0's agent-mode remediation left it: the
// b64 auid>=1000 line loaded through netlink and written to the drop-in.
func v013Host(t *testing.T) *auditnl.FakeAuditTransport {
	t.Helper()
	f := auditnl.NewFakeAudit()
	f.Enabled = 1
	f.Files[xattrDropin] = xattrLines[1] + "\n"
	if _, err := auditruleset.New().Apply(context.Background(), f,
		api.Params{"rule": xattrLines[1], "persist_file": xattrDropin}, nil); err != nil {
		t.Fatalf("seed v0.13.0 line: %v", err)
	}
	if f.LoadedCount() != 1 {
		t.Fatalf("seed: %d rules loaded, want 1", f.LoadedCount())
	}
	return f
}

// loadedKeys is the kernel's rule list as a sorted set, for exact compares.
func loadedKeys(f *auditnl.FakeAuditTransport) []string {
	out := make([]string, 0, len(f.Loaded))
	for k := range f.Loaded {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sameKeys(a, b []string) bool {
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

// T1: a host that already holds one of the rule's lines (the v0.13.0 xattr
// case) is remediated to all four, and rolling back returns the kernel to
// exactly its one-line pre-state and the drop-in to its prior bytes. Before
// the fix, Apply sent the loaded line to AddRule again and failed on
// go-libaudit's "rule exists".
//
// @spec auditnl-rule-set
// @ac AC-17
func TestApplyNetlink_SkipsLoadedLineAndRollsBackExactly(t *testing.T) {
	t.Run("auditnl-rule-set/AC-17", func(t *testing.T) {})
	f := v013Host(t)
	h := auditruleset.New()
	ctx := context.Background()
	before := loadedKeys(f)
	priorFile := f.Files[xattrDropin]

	pre, err := h.Capture(ctx, f, xattrParams())
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	res, err := h.Apply(ctx, f, xattrParams(), pre)
	if err != nil || !res.Success {
		t.Fatalf("Apply: err=%v res=%+v", err, res)
	}
	if f.LoadedCount() != 4 {
		t.Fatalf("after Apply %d rules loaded, want 4", f.LoadedCount())
	}
	for _, l := range xattrLines {
		if !strings.Contains(f.Files[xattrDropin], l) {
			t.Errorf("drop-in lacks %q", l)
		}
	}

	rb, err := h.Rollback(ctx, f, pre)
	if err != nil || !rb.Success {
		t.Fatalf("Rollback: err=%v res=%+v", err, rb)
	}
	if after := loadedKeys(f); !sameKeys(before, after) {
		t.Errorf("kernel after rollback = %d rule(s), want exactly the pre-state's %d", len(after), len(before))
	}
	if f.Files[xattrDropin] != priorFile {
		t.Errorf("drop-in after rollback = %q, want %q", f.Files[xattrDropin], priorFile)
	}
}

// T2: when the kernel refuses a load partway through, Apply fails and leaves
// the kernel's rule list and the drop-in as they were. Before the fix, the
// lines loaded before the refusal stayed loaded.
//
// @spec auditnl-rule-set
// @ac AC-19
func TestApplyNetlink_MidApplyFailureUndoesItsLoads(t *testing.T) {
	t.Run("auditnl-rule-set/AC-19", func(t *testing.T) {})
	f := v013Host(t)
	h := auditruleset.New()
	ctx := context.Background()
	before := loadedKeys(f)
	priorFile := f.Files[xattrDropin]

	pre, err := h.Capture(ctx, f, xattrParams())
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	// The seed made one AddRule call; fail the second of this Apply's loads.
	f.AddFailAt = f.AddCalls + 2
	res, err := h.Apply(ctx, f, xattrParams(), pre)
	if err != nil {
		t.Fatalf("Apply returned a transport error, want a failed step: %v", err)
	}
	if res.Success {
		t.Fatalf("Apply succeeded, want a failure: %s", res.Detail)
	}
	if after := loadedKeys(f); !sameKeys(before, after) {
		t.Errorf("kernel after failed Apply = %d rule(s), want the pre-state's %d", len(after), len(before))
	}
	if f.Files[xattrDropin] != priorFile {
		t.Errorf("drop-in after failed Apply = %q, want %q", f.Files[xattrDropin], priorFile)
	}
	if !strings.Contains(res.Detail, "verified") {
		t.Errorf("detail should say the undo was verified: %s", res.Detail)
	}
}

// T3: "rule exists" for a line that is not listed as the wire Kensa builds
// (a rule loaded since GetRules, or a wire the kernel rewrites on load) must
// not be tolerated, since Rollback would then unload a copy this apply did
// not load. Apply fails and undoes the lines it loaded before the refusal.
//
// @spec auditnl-rule-set
// @ac AC-19
func TestApplyNetlink_RuleExistsInAnotherFormFailsAndUndoes(t *testing.T) {
	t.Run("auditnl-rule-set/AC-19", func(t *testing.T) {})
	f := v013Host(t)
	h := auditruleset.New()
	ctx := context.Background()
	before := loadedKeys(f)

	pre, err := h.Capture(ctx, f, xattrParams())
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	f.AddFailAt = f.AddCalls + 3
	f.AddFailErr = auditnl.ErrFakeRuleExists
	res, err := h.Apply(ctx, f, xattrParams(), pre)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.Success {
		t.Fatalf("Apply tolerated \"rule exists\" for a line it had to load: %s", res.Detail)
	}
	if after := loadedKeys(f); !sameKeys(before, after) {
		t.Errorf("kernel after refused Apply = %d rule(s), want the pre-state's %d", len(after), len(before))
	}
}

// T4: when the kernel's rules change between Capture and Apply, the set
// Capture recorded for Rollback to unload no longer matches what Apply would
// load, so Apply refuses before loading anything.
//
// @spec auditnl-rule-set
// @ac AC-18
func TestApplyNetlink_RefusesDriftSinceCapture(t *testing.T) {
	t.Run("auditnl-rule-set/AC-18", func(t *testing.T) {})
	f := v013Host(t)
	h := auditruleset.New()
	ctx := context.Background()

	pre, err := h.Capture(ctx, f, xattrParams())
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	// Someone loads the b32 auid>=1000 line after Capture.
	w := mustWire(t, xattrLines[0])
	f.Loaded[hexOf(w)] = w
	before := loadedKeys(f)
	calls := f.AddCalls

	res, err := h.Apply(ctx, f, xattrParams(), pre)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.Success {
		t.Fatalf("Apply succeeded over drift since capture: %s", res.Detail)
	}
	if f.AddCalls != calls {
		t.Errorf("Apply made %d AddRule call(s) after drift, want none", f.AddCalls-calls)
	}
	if after := loadedKeys(f); !sameKeys(before, after) {
		t.Errorf("kernel changed after the drift refusal")
	}
}

// T5: when the undo cannot be shown to hold, the failure names every line
// this Apply loaded that is still loaded.
//
// @spec auditnl-rule-set
// @ac AC-19
func TestApplyNetlink_UnverifiedUndoNamesLinesLeftLoaded(t *testing.T) {
	t.Run("auditnl-rule-set/AC-19", func(t *testing.T) {})
	f := v013Host(t)
	h := auditruleset.New()
	ctx := context.Background()

	pre, err := h.Capture(ctx, f, xattrParams())
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	f.AddFailAt = f.AddCalls + 3
	f.DeleteNoop = true
	res, err := h.Apply(ctx, f, xattrParams(), pre)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.Success {
		t.Fatalf("Apply succeeded: %s", res.Detail)
	}
	// Loads 1 and 2 of this Apply were xattrLines[0] and xattrLines[2].
	for _, l := range []string{xattrLines[0], xattrLines[2]} {
		if !strings.Contains(res.Detail, l) {
			t.Errorf("detail does not name %q, still loaded: %s", l, res.Detail)
		}
	}
	if strings.Contains(res.Detail, "verified") {
		t.Errorf("detail claims a verified undo that did not happen: %s", res.Detail)
	}
}

// Condition 1: Capture's added_rules and the set Apply loads come from one
// test. On the same kernel, the lines Apply loads are exactly the lines
// Capture recorded, so Rollback unloads exactly what Apply loaded.
//
// @spec auditnl-rule-set
// @ac AC-17
func TestCaptureAddedEqualsApplyLoads(t *testing.T) {
	t.Run("auditnl-rule-set/AC-17", func(t *testing.T) {})
	for _, seeded := range [][]int{{}, {1}, {0, 3}, {0, 1, 2, 3}} {
		f := auditnl.NewFakeAudit()
		f.Enabled = 1
		for _, i := range seeded {
			w := mustWire(t, xattrLines[i])
			f.Loaded[hexOf(w)] = w
		}
		before := map[string]bool{}
		for _, k := range loadedKeys(f) {
			before[k] = true
		}
		h := auditruleset.New()
		pre, err := h.Capture(context.Background(), f, xattrParams())
		if err != nil {
			t.Fatalf("seeded %v: Capture: %v", seeded, err)
		}
		res, err := h.Apply(context.Background(), f, xattrParams(), pre)
		if err != nil || !res.Success {
			t.Fatalf("seeded %v: Apply: err=%v res=%+v", seeded, err, res)
		}
		var loadedNow []string
		for _, k := range loadedKeys(f) {
			if !before[k] {
				loadedNow = append(loadedNow, k)
			}
		}
		var recorded []string
		for _, l := range addedOf(pre) {
			recorded = append(recorded, hexOf(mustWire(t, l)))
		}
		sort.Strings(recorded)
		if !sameKeys(loadedNow, recorded) {
			t.Errorf("seeded %v: Apply loaded %d rule(s), Capture recorded %d", seeded, len(loadedNow), len(recorded))
		}
	}
}

// Syscall order does not change the wire: the kernel takes the syscalls as a
// bitmask, so the xattr lines in this file and in the order auditctl was
// measured with build the same bytes. After a reboot, augenrules loads the
// drop-in with auditctl, not BuildRule. Measured live, auditctl's load of
// these lines lists with BuildRule's wire on Rocky 9.8 (audit 3.1.5) and on
// RHEL 10.2 (audit 4.0.3). Given that, a rebooted v0.13.0 host heals like one
// that never rebooted, which the second half of this test checks.
//
// @spec auditnl-rule-set
// @ac AC-17
func TestXattrLinesBuildTheAuditctlWire(t *testing.T) {
	t.Run("auditnl-rule-set/AC-17", func(t *testing.T) {})
	measured := map[int]string{
		0: "-a always,exit -F arch=b32 -S setxattr,fsetxattr,lsetxattr,removexattr,fremovexattr,lremovexattr -F auid>=1000 -F auid!=unset -k perm_mod",
		1: "-a always,exit -F arch=b64 -S setxattr,fsetxattr,lsetxattr,removexattr,fremovexattr,lremovexattr -F auid>=1000 -F auid!=unset -k perm_mod",
		2: "-a always,exit -F arch=b32 -S setxattr,fsetxattr,lsetxattr,removexattr,fremovexattr,lremovexattr -F auid=0 -k perm_mod",
		3: "-a always,exit -F arch=b64 -S setxattr,fsetxattr,lsetxattr,removexattr,fremovexattr,lremovexattr -F auid=0 -k perm_mod",
	}
	for i, l := range xattrLines {
		if hexOf(mustWire(t, l)) != hexOf(mustWire(t, measured[i])) {
			t.Errorf("%q builds a different wire from the measured %q", l, measured[i])
		}
	}

	// The rebooted v0.13.0 host: the b64 auid>=1000 line in auditctl's wire.
	f := auditnl.NewFakeAudit()
	f.Enabled = 1
	f.Files[xattrDropin] = xattrLines[1] + "\n"
	w := mustWire(t, measured[1])
	f.Loaded[hexOf(w)] = w
	h := auditruleset.New()
	pre, err := h.Capture(context.Background(), f, xattrParams())
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	res, err := h.Apply(context.Background(), f, xattrParams(), pre)
	if err != nil || !res.Success {
		t.Fatalf("rebooted v0.13.0 host did not heal: err=%v res=%+v", err, res)
	}
	if f.LoadedCount() != 4 {
		t.Errorf("%d rules loaded, want 4", f.LoadedCount())
	}
}

func addedOf(pre *api.PreState) []string {
	switch v := pre.Data["added_rules"].(type) {
	case []string:
		return v
	case nil:
		return nil
	default:
		panic(errors.New("added_rules has an unexpected type"))
	}
}

func hexOf(wire []byte) string { return hex.EncodeToString(wire) }

// v013Capture is a v0.13.0 host with a captured pre-state for the xattr rule.
func v013Capture(t *testing.T) (*auditnl.FakeAuditTransport, *api.PreState, []string, string) {
	t.Helper()
	f := v013Host(t)
	pre, err := auditruleset.New().Capture(context.Background(), f, xattrParams())
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	return f, pre, loadedKeys(f), f.Files[xattrDropin]
}

// An AddRule error other than "rule exists" can come after the kernel loaded
// the rule (a lost or garbled ACK). Apply unloads that line too and reads it
// back, on the first load and on a later one.
//
// @spec auditnl-rule-set
// @ac AC-20
func TestApplyNetlink_AmbiguousAddErrorUnloadsTheFailedLine(t *testing.T) {
	t.Run("auditnl-rule-set/AC-20", func(t *testing.T) {})
	for _, nth := range []int{1, 3} {
		f, pre, before, _ := v013Capture(t)
		f.AddFailAt = f.AddCalls + nth
		f.AddLoadsThenFails = true
		f.AddFailErr = errors.New("failed to get ACK to add rule request: no reply received")
		res, err := auditruleset.New().Apply(context.Background(), f, xattrParams(), pre)
		if err != nil {
			t.Fatalf("load %d: Apply: %v", nth, err)
		}
		if res.Success {
			t.Fatalf("load %d: Apply succeeded: %s", nth, res.Detail)
		}
		if after := loadedKeys(f); !sameKeys(before, after) {
			t.Errorf("load %d: kernel after failed Apply = %d rule(s), want the pre-state's %d",
				nth, len(after), len(before))
		}
		want := fmt.Sprintf("this apply's %d load(s) are no longer listed (verified)", nth)
		if !strings.Contains(res.Detail, want) {
			t.Errorf("load %d: detail = %s, want %q", nth, res.Detail, want)
		}
	}
}

// "rule exists" on the first load is the kernel refusing it, so nothing was
// loaded and the detail claims no unload.
//
// @spec auditnl-rule-set
// @ac AC-19
func TestApplyNetlink_RuleExistsOnFirstLoadClaimsNoUnload(t *testing.T) {
	t.Run("auditnl-rule-set/AC-19", func(t *testing.T) {})
	f, pre, before, _ := v013Capture(t)
	f.AddFailAt = f.AddCalls + 1
	f.AddFailErr = auditnl.ErrFakeRuleExists
	res, err := auditruleset.New().Apply(context.Background(), f, xattrParams(), pre)
	if err != nil || res.Success {
		t.Fatalf("Apply: err=%v res=%+v", err, res)
	}
	if after := loadedKeys(f); !sameKeys(before, after) {
		t.Errorf("kernel changed")
	}
	if !strings.Contains(res.Detail, "nothing to unload") {
		t.Errorf("detail = %s", res.Detail)
	}
}

// A drop-in write that fails after the new bytes are in place leaves the
// drop-in as Apply read it, the prior bytes or no file, and the kernel as it
// was.
//
// @spec auditnl-rule-set
// @ac AC-21
func TestApplyNetlink_PublishedWriteFailureRestoresDropin(t *testing.T) {
	t.Run("auditnl-rule-set/AC-21", func(t *testing.T) {})
	t.Run("drop-in existed", func(t *testing.T) {
		f, pre, before, prior := v013Capture(t)
		f.WriteFileFail = 1
		f.WritePublished = true
		_, err := auditruleset.New().Apply(context.Background(), f, xattrParams(), pre)
		if err == nil {
			t.Fatal("Apply succeeded over a failed drop-in write")
		}
		if got, ok := f.Files[xattrDropin]; !ok || got != prior {
			t.Errorf("drop-in = %q (present %v), want the prior %q", got, ok, prior)
		}
		if after := loadedKeys(f); !sameKeys(before, after) {
			t.Errorf("kernel changed")
		}
		if !strings.Contains(err.Error(), "restored "+xattrDropin+" to its prior bytes (verified)") {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("drop-in absent", func(t *testing.T) {
		f := auditnl.NewFakeAudit()
		f.Enabled = 1
		h := auditruleset.New()
		pre, err := h.Capture(context.Background(), f, xattrParams())
		if err != nil {
			t.Fatalf("Capture: %v", err)
		}
		f.WriteFileFail = 1
		f.WritePublished = true
		_, err = h.Apply(context.Background(), f, xattrParams(), pre)
		if err == nil {
			t.Fatal("Apply succeeded over a failed drop-in write")
		}
		if got, ok := f.Files[xattrDropin]; ok {
			t.Errorf("drop-in left in place: %q", got)
		}
		if f.LoadedCount() != 0 {
			t.Errorf("%d rule(s) left loaded", f.LoadedCount())
		}
	})
	t.Run("restore also fails", func(t *testing.T) {
		f, pre, _, _ := v013Capture(t)
		f.WriteFileFail = 2
		f.WritePublished = true
		_, err := auditruleset.New().Apply(context.Background(), f, xattrParams(), pre)
		if err == nil || !strings.Contains(err.Error(), "could not restore") {
			t.Errorf("error = %v, want it to say the drop-in could not be restored", err)
		}
	})
}

// A drop-in that cannot be read for the merge fails the step with the
// loads undone and the file untouched.
//
// @spec auditnl-rule-set
// @ac AC-21
func TestApplyNetlink_DropinReadFailureUndoesLoads(t *testing.T) {
	t.Run("auditnl-rule-set/AC-21", func(t *testing.T) {})
	f, pre, before, prior := v013Capture(t)
	f.ReadFileErr = errors.New("fake read failure")
	_, err := auditruleset.New().Apply(context.Background(), f, xattrParams(), pre)
	if err == nil {
		t.Fatal("Apply succeeded over a failed drop-in read")
	}
	f.ReadFileErr = nil
	if after := loadedKeys(f); !sameKeys(before, after) {
		t.Errorf("kernel changed")
	}
	if f.Files[xattrDropin] != prior {
		t.Errorf("drop-in changed")
	}
}

// Apply refuses, before any load, when it cannot list the loaded rules, and
// when the pre-state came from the shell path (no added_rules) but a line
// needs loading: Rollback with that pre-state would unload nothing.
//
// @spec auditnl-rule-set
// @ac AC-18
func TestApplyNetlink_RefusesUnlistableKernelAndShellPreState(t *testing.T) {
	t.Run("auditnl-rule-set/AC-18", func(t *testing.T) {})
	t.Run("GetRules fails", func(t *testing.T) {
		f, pre, _, _ := v013Capture(t)
		f.GetRulesErr = errors.New("fake list failure")
		calls := f.AddCalls
		res, err := auditruleset.New().Apply(context.Background(), f, xattrParams(), pre)
		if err != nil || res.Success {
			t.Fatalf("Apply: err=%v res=%+v", err, res)
		}
		if f.AddCalls != calls {
			t.Errorf("AddRule called after a failed listing")
		}
	})
	t.Run("shell pre-state", func(t *testing.T) {
		f := v013Host(t)
		shellPre := &api.PreState{Mechanism: "audit_rule_set", Capturable: true,
			Data: map[string]interface{}{"path": xattrDropin, "file_existed": true, "prior_content": f.Files[xattrDropin]}}
		calls := f.AddCalls
		res, err := auditruleset.New().Apply(context.Background(), f, xattrParams(), shellPre)
		if err != nil || res.Success {
			t.Fatalf("Apply: err=%v res=%+v", err, res)
		}
		if f.AddCalls != calls {
			t.Errorf("AddRule called with a pre-state that records no loads")
		}
	})
}
