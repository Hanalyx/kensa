package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// subjectFromHead builds a throwaway repository holding one commit: this
// repository's HEAD tree, after patch edits it. It stands for a pull request
// under test.
func subjectFromHead(t *testing.T, patch func(dir string)) (*gitRepo, string) {
	t.Helper()
	g := newGitRepo(t)
	archive := exec.Command("git", "-C", repoRoot(t), "archive", "HEAD")
	untar := exec.Command("tar", "-x", "-C", g.dir)
	pipe, err := archive.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	untar.Stdin = pipe
	if err := untar.Start(); err != nil {
		t.Fatal(err)
	}
	if err := archive.Run(); err != nil {
		t.Fatal(err)
	}
	if err := untar.Wait(); err != nil {
		t.Fatal(err)
	}
	patch(g.dir)
	return g, g.commit()
}

// @spec verdict-diff-ci
// @ac AC-06
func TestVerdictCIToolsComeFromBase(t *testing.T) {
	h := newCIHarness(t, "pass", "fail")
	t.Run("verdict-diff-ci/AC-06/pr-cannot-blind-its-own-instrument", func(t *testing.T) {
		// The pull request under test also edits the comparison so it never
		// reports a rule change.
		g, sha := subjectFromHead(t, func(dir string) {
			p := filepath.Join(dir, "cmd", "kensa-verdicts", "verdicts.go")
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			sig := "func diffRules(id string, o, n *VerdictFile, r *Report) {\n"
			if !strings.Contains(string(b), sig) {
				t.Fatal("diffRules signature moved; update the test's patch")
			}
			b = []byte(strings.Replace(string(b), sig, sig+"\tif id != \"\" {\n\t\treturn\n\t}\n", 1))
			if err := os.WriteFile(p, b, 0o644); err != nil {
				t.Fatal(err)
			}
		})
		env := []string{"BASE=HEAD", "COMMIT=HEAD", "VB_BASE_KENSA_BIN=" + h.baseBin, "VB_TRAILERS=",
			"VB_VERDICTS_BIN=", "STUB_VERSION=kensa 0.14.0+g" + sha[:12] + " (kensa)"}

		// Measured with its own tools, the planted r2 change disappears.
		own := exec.Command("bash", filepath.Join(g.dir, "scripts", "verdict-ci-leg.sh"), "alma-9", filepath.Join(h.tmp, "own"))
		own.Env = append(append([]string{}, h.env...), env...)
		if out, err := own.CombinedOutput(); err != nil {
			t.Fatalf("the tampered tools should hide the change (exit 0): %v\n%s", err, out)
		}

		// Measured with this repository's tools, it does not.
		code, log := h.exec("verdict-ci-leg.sh", []string{"alma-9", filepath.Join(h.tmp, "base-tools")},
			append(env, "VERDICT_SUBJECT="+g.dir)...)
		if code != 1 {
			t.Fatalf("exit %d, want 1:\n%s", code, log)
		}
		if txt := readFile(t, filepath.Join(h.tmp, "base-tools", "report.txt")); !strings.Contains(txt, "[UNEXPLAINED] r2: pass -> fail") {
			t.Fatalf("report.txt:\n%s", txt)
		}
		if sets := readFile(t, filepath.Join(h.tmp, "base-tools", "sets", "head", "alma-9.json")); !strings.Contains(sets, sha) {
			t.Fatal("the head set does not name the subject's commit")
		}
	})
}

// @spec verdict-baseline
// @ac AC-23
func TestDiffTrailersAndStarUse(t *testing.T) {
	oldDir := writeSet(t, scanned("rhel-9", testCommit, digestA, map[string]string{"a": "pass", "b": "pass"}))
	newDir := writeSet(t, scanned("rhel-9", testCommit2, digestA, map[string]string{"a": "fail", "b": "fail"}))
	sha := strings.Repeat("c", 40)
	file := func(values ...string) string {
		p := filepath.Join(t.TempDir(), "trailers.txt")
		var b strings.Builder
		for _, v := range values {
			b.WriteString(sha + "\tthe subject\t" + v + "\n")
		}
		if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key := func(osID, rule string) string {
		return Explanation{OS: osID, RuleID: rule, From: "pass", To: "fail", Reason: sha[:12] + " the subject"}.Key()
	}

	t.Run("verdict-baseline/AC-23/trailers-explain", func(t *testing.T) {
		code, r, stderr := diffJSON(t, "-os", "rhel-9", "-trailers", file("a rhel-9 pass->fail"), oldDir, newDir)
		if code != 1 || r["unexplained"] != float64(1) {
			t.Fatalf("exit %d unexplained %v (%s); want 1, 1", code, r["unexplained"], stderr)
		}
		code, r, stderr = diffJSON(t, "-os", "rhel-9", "-trailers", file("a rhel-9 pass->fail", "b * pass->fail"), oldDir, newDir)
		if code != 0 {
			t.Fatalf("exit %d (%s), want 0", code, stderr)
		}
		ch, _ := r["changes"].([]any)
		if len(ch) != 2 {
			t.Fatalf("changes = %v, want 2", ch)
		}
		for _, c := range ch {
			if m := c.(map[string]any); m["explained"] != true {
				t.Errorf("change %v not explained", m)
			}
		}
	})
	t.Run("verdict-baseline/AC-23/malformed-trailer-is-an-input-error", func(t *testing.T) {
		for _, v := range []string{"a rhel-9 pass to fail", "a plan9 pass->fail", "A rhel-9 pass->fail", "a  rhel-9 pass->fail", "a rhel-9 pass->fail extra"} {
			if code, _, _ := diffJSON(t, "-os", "rhel-9", "-trailers", file(v), oldDir, newDir); code != 2 {
				t.Errorf("%q: exit %d, want 2", v, code)
			}
		}
		bad := filepath.Join(t.TempDir(), "bad.txt")
		if err := os.WriteFile(bad, []byte("not-a-sha\tx\ta rhel-9 pass->fail\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := diffJSON(t, "-os", "rhel-9", "-trailers", bad, oldDir, newDir); code != 2 {
			t.Errorf("a line without a commit sha: exit %d, want 2", code)
		}
	})
	t.Run("verdict-baseline/AC-23/star-use-by-content-key", func(t *testing.T) {
		code, r, _ := diffJSON(t, "-os", "rhel-9", "-trailers", file("a rhel-9 pass->fail", "b * pass->fail", "z * pass->fail"), oldDir, newDir)
		if code != 0 {
			t.Fatalf("exit %d, want 0", code)
		}
		use, _ := r["star_use"].([]any)
		want := map[string]bool{key("*", "b"): true, key("*", "z"): false}
		if len(use) != len(want) {
			t.Fatalf("star_use = %v, want %d entries", r["star_use"], len(want))
		}
		for _, u := range use {
			m := u.(map[string]any)
			if w, ok := want[m["key"].(string)]; !ok || m["used"] != w {
				t.Errorf("star_use entry %v; want %v", m, want)
			}
		}
	})
}
