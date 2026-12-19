package main

import (
	"strings"
	"testing"
)

// @spec verdict-baseline
// @ac AC-22
func TestDiffSingleOSOptions(t *testing.T) {
	oldDir := writeSet(t,
		scanned("rhel-9", testCommit, digestA, map[string]string{"a": "pass"}),
		scanned("ubuntu-24.04", testCommit, digestA, map[string]string{"a": "pass"}),
	)
	newDir := writeSet(t,
		scanned("rhel-9", testCommit2, digestA, map[string]string{"a": "fail"}),
		scanned("ubuntu-24.04", testCommit2, digestA, map[string]string{"a": "pass"}),
	)
	covering := map[string]string{"os": "rhel-9", "rule_id": "a", "from": "pass", "to": "fail", "reason": "planted"}

	t.Run("verdict-baseline/AC-22/os-compares-one-os", func(t *testing.T) {
		code, r, stderr := diffJSON(t, "-os", "rhel-9", oldDir, newDir)
		if code != 1 {
			t.Fatalf("exit %d, want 1: %s", code, stderr)
		}
		if r["os"] != "rhel-9" || len(changeList(r)) != 1 {
			t.Fatalf("report os=%v changes=%v", r["os"], changeList(r))
		}
		if nc, _ := r["not_compared"].([]any); len(nc) != 14 {
			t.Fatalf("not_compared = %v, want the other 14 ids", r["not_compared"])
		}
		_, text, _ := runCLI(t, "diff", "-os", "rhel-9", oldDir, newDir)
		if !strings.Contains(text, "compared: rhel-9 only") {
			t.Fatalf("text lacks the compared line:\n%s", text)
		}
		if code, r, _ := diffJSON(t, "-os", "ubuntu-24.04", oldDir, newDir); code != 0 || len(changeList(r)) != 0 {
			t.Fatalf("ubuntu-24.04: exit %d changes %v, want 0 and none", code, changeList(r))
		}
	})

	t.Run("verdict-baseline/AC-22/explain-repeats-and-scopes", func(t *testing.T) {
		other := explainFile(t, map[string]string{"os": "ubuntu-24.04", "rule_id": "z", "to": "fail", "reason": "another leg"})
		code, r, stderr := diffJSON(t, "-os", "rhel-9", "-explain", explainFile(t, covering), "-explain", other, oldDir, newDir)
		if code != 0 {
			t.Fatalf("exit %d, want 0: %s", code, stderr)
		}
		if u, _ := r["unused_explanations"].([]any); len(u) != 0 {
			t.Fatalf("an entry for another OS is out of scope, not unused: %v", u)
		}
	})

	t.Run("verdict-baseline/AC-22/fail-unused-exact-os-only", func(t *testing.T) {
		exact := explainFile(t, covering, map[string]string{"os": "rhel-9", "rule_id": "z", "to": "fail", "reason": "stale"})
		code, r, _ := diffJSON(t, "-os", "rhel-9", "-fail-unused", "-explain", exact, oldDir, newDir)
		if code != 1 || r["unexplained"] != float64(0) || r["unused_fatal"] != float64(1) {
			t.Fatalf("unused exact entry: exit %d unexplained %v unused_fatal %v, want 1, 0, 1", code, r["unexplained"], r["unused_fatal"])
		}
		code, _, _ = diffJSON(t, "-os", "rhel-9", "-explain", exact, oldDir, newDir)
		if code != 0 {
			t.Fatalf("without -fail-unused an unused entry must not fail: exit %d", code)
		}

		star := explainFile(t, covering, map[string]string{"os": "*", "rule_id": "z", "to": "fail", "reason": "maybe elsewhere"})
		code, r, _ = diffJSON(t, "-os", "rhel-9", "-fail-unused", "-explain", star, oldDir, newDir)
		if u, _ := r["unused_explanations"].([]any); code != 0 || len(u) != 1 || r["unused_fatal"] != float64(0) {
			t.Fatalf("unused star entry: exit %d unused %v unused_fatal %v, want 0, 1, 0", code, r["unused_explanations"], r["unused_fatal"])
		}
		_, text, _ := runCLI(t, "diff", "-os", "rhel-9", "-fail-unused", "-explain", star, oldDir, newDir)
		if !strings.Contains(text, "fails in CI unless another OS uses it") {
			t.Fatalf("text lacks the star warning:\n%s", text)
		}

		otherOS := explainFile(t, covering, map[string]string{"os": "ubuntu-24.04", "rule_id": "z", "to": "fail", "reason": "another leg"})
		code, r, _ = diffJSON(t, "-os", "rhel-9", "-fail-unused", "-explain", otherOS, oldDir, newDir)
		if u, _ := r["unused_explanations"].([]any); code != 0 || len(u) != 0 {
			t.Fatalf("other-OS entry under -os: exit %d unused %v, want 0 and none", code, r["unused_explanations"])
		}
	})

	t.Run("verdict-baseline/AC-22/require-scanned-refuses-a-skip", func(t *testing.T) {
		skippedNew := writeSet(t,
			skipped("rhel-9", testCommit2, "image unavailable: gone"),
			scanned("ubuntu-24.04", testCommit2, digestA, map[string]string{"a": "pass"}),
		)
		code, _, stderr := runCLI(t, "diff", "-os", "rhel-9", "-require-scanned", oldDir, skippedNew)
		if code != 2 || !strings.Contains(stderr, "rhel-9") || !strings.Contains(stderr, "image unavailable") {
			t.Fatalf("exit %d, stderr %q; want 2 naming rhel-9 and the reason", code, stderr)
		}
		// An exact explanation cannot stand in for the scan.
		osExpl := explainFile(t, map[string]string{"os": "rhel-9", "from": "scanned", "to": "skipped", "reason": "x"})
		if code, _, _ := runCLI(t, "diff", "-os", "rhel-9", "-require-scanned", "-explain", osExpl, oldDir, skippedNew); code != 2 {
			t.Fatalf("explained skip under -require-scanned: exit %d, want 2", code)
		}
	})

	t.Run("verdict-baseline/AC-22/bad-os-is-an-input-error", func(t *testing.T) {
		for _, args := range [][]string{
			{"-os", "debian-12"},
			{"-os", "alma-9"},
			{"-os", "rhel-9", "-subset"},
		} {
			a := append(append([]string{"diff"}, args...), oldDir, newDir)
			if code, _, stderr := runCLI(t, a...); code != 2 {
				t.Errorf("%v: exit %d, want 2 (%s)", args, code, stderr)
			}
		}
	})
}
