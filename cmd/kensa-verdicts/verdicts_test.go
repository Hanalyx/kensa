package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testCommit  = "25f5fae21376e74bf485d120532c233531de0d84" // pragma: allowlist secret
	testCommit2 = "1111111111111111111111111111111111111111"
)

var (
	digestA = "sha256:" + strings.Repeat("a", 64)
	digestB = "sha256:" + strings.Repeat("b", 64)
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// scanned builds a scanned verdict file from rule->verdict pairs; a verdict
// written "pass#h2" sets the detail hash to h2.
func scanned(osID, commit, digest string, rules map[string]string) *VerdictFile {
	vf := &VerdictFile{Schema: Schema, OS: osID, Image: "img:" + osID, ImageDigest: digest,
		Commit: commit, KensaVersion: "kensa test+g" + commit[:12], KensaSource: SourceCommit,
		Config: ConfigEmbedded, Status: StatusScanned,
		Platform: &Platform{Family: "x", Version: "1"}}
	for rid, v := range rules {
		hash := "000000000000"
		if i := strings.IndexByte(v, '#'); i >= 0 {
			v, hash = v[:i], v[i+1:]
		}
		vf.Verdicts = append(vf.Verdicts, Verdict{RuleID: rid, Verdict: v, DetailHash: hash})
	}
	return vf
}

func skipped(osID, commit, reason string) *VerdictFile {
	return &VerdictFile{Schema: Schema, OS: osID, Image: "img:" + osID, Commit: commit,
		KensaVersion: "kensa test+g" + commit[:12], KensaSource: SourceCommit, Config: ConfigEmbedded,
		Status: StatusSkipped, SkipReason: reason, Verdicts: []Verdict{}}
}

func writeSet(t *testing.T, files ...*VerdictFile) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range files {
		writeJSON(t, filepath.Join(dir, f.OS+".json"), f)
	}
	return dir
}

// ac04Sets returns the old and new sets of AC-04.
func ac04Sets(t *testing.T) (string, string) {
	oldDir := writeSet(t,
		scanned("rhel-9", testCommit, digestA, map[string]string{"a": "pass", "b": "fail", "c": "pass", "d": "pass#h1"}),
		scanned("ubuntu-24.04", testCommit, digestA, map[string]string{"a": "pass"}),
		scanned("oracle-9", testCommit, digestA, map[string]string{"a": "pass"}),
	)
	newDir := writeSet(t,
		scanned("rhel-9", testCommit2, digestA, map[string]string{"a": "fail", "b": "fail", "e": "pass", "d": "pass#h2"}),
		skipped("ubuntu-24.04", testCommit2, "image unavailable: gone"),
		scanned("alma-9", testCommit2, digestA, map[string]string{"a": "pass"}),
	)
	return oldDir, newDir
}

// @spec verdict-baseline
// @ac AC-01
func TestRecordWritesProvenanceAndSortedVerdicts(t *testing.T) {
	t.Run("verdict-baseline/AC-01/record-converts-scan", func(t *testing.T) {
		dir := t.TempDir()
		scan := filepath.Join(t.TempDir(), "scan.json")
		if err := os.WriteFile(scan, []byte(`{"HostID":"h","Outcomes":[
			{"RuleID":"zeta","Status":"fail","Detail":"x","Err":{}},
			{"RuleID":"alpha","Status":"skipped","Detail":"","SkipReason":"platform"}],
			"Platform":{"Family":"rhel","Version":"9.6"}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(dir, "rhel-9.json")
		code, _, stderr := runCLI(t, "record", "-os", "rhel-9", "-image", "redhat/ubi9:latest",
			"-digest", digestA, "-commit", testCommit, "-kensa-version", "kensa 0.14.0+g25f5fae21376", "-kensa-source", "commit", "-config", "embedded-defaults",
			"-scan", scan, "-expect-family", "rhel", "-expect-version", "9", "-out", out)
		if code != 0 {
			t.Fatalf("record exit %d: %s", code, stderr)
		}
		set, err := LoadSet(dir)
		if err != nil {
			t.Fatalf("LoadSet: %v", err)
		}
		vf := set.ByOS["rhel-9"]
		if vf.Schema != Schema || vf.Status != StatusScanned || vf.Commit != testCommit ||
			vf.ImageDigest != digestA || vf.KensaVersion != "kensa 0.14.0+g25f5fae21376" || vf.KensaSource != SourceCommit || vf.Config != ConfigEmbedded || vf.Image != "redhat/ubi9:latest" {
			t.Fatalf("provenance wrong: %+v", vf)
		}
		if vf.Platform == nil || vf.Platform.Family != "rhel" || vf.Platform.Version != "9.6" {
			t.Fatalf("platform wrong: %+v", vf.Platform)
		}
		if len(vf.Verdicts) != 2 || vf.Verdicts[0].RuleID != "alpha" || vf.Verdicts[1].RuleID != "zeta" {
			t.Fatalf("verdicts not sorted by rule id: %+v", vf.Verdicts)
		}
		sum := sha256.Sum256([]byte("\x00platform"))
		if want := hex.EncodeToString(sum[:])[:12]; vf.Verdicts[0].DetailHash != want {
			t.Fatalf("detail hash = %s, want %s", vf.Verdicts[0].DetailHash, want)
		}
		if vf.Verdicts[1].Verdict != "fail" || vf.Verdicts[0].Verdict != "skipped" {
			t.Fatalf("verdicts wrong: %+v", vf.Verdicts)
		}
	})
}

// @spec verdict-baseline
// @ac AC-02
func TestRecordRefusesUntrustworthyInput(t *testing.T) {
	t.Run("verdict-baseline/AC-02/record-refuses", func(t *testing.T) {
		good := `{"Outcomes":[{"RuleID":"a","Status":"pass"}],"Platform":{"Family":"rhel","Version":"9.6"}}`
		cases := []struct {
			name, scan, digest, commit string
		}{
			{"not-json", `not json`, digestA, testCommit},
			{"no-outcomes", `{"Outcomes":[],"Platform":{"Family":"rhel","Version":"9.6"}}`, digestA, testCommit},
			{"duplicate-rule", `{"Outcomes":[{"RuleID":"a","Status":"pass"},{"RuleID":"a","Status":"fail"}],"Platform":{"Family":"rhel","Version":"9.6"}}`, digestA, testCommit},
			{"unknown-verdict", `{"Outcomes":[{"RuleID":"a","Status":"unknown"}],"Platform":{"Family":"rhel","Version":"9.6"}}`, digestA, testCommit},
			{"empty-rule-id", `{"Outcomes":[{"RuleID":"","Status":"pass"}],"Platform":{"Family":"rhel","Version":"9.6"}}`, digestA, testCommit},
			{"wrong-family", `{"Outcomes":[{"RuleID":"a","Status":"pass"}],"Platform":{"Family":"ubuntu","Version":"24.04"}}`, digestA, testCommit},
			{"wrong-major", `{"Outcomes":[{"RuleID":"a","Status":"pass"}],"Platform":{"Family":"rhel","Version":"90.1"}}`, digestA, testCommit},
			{"short-digest", good, "sha256:abc", testCommit},
			{"short-commit", good, digestA, "25f5fae2"},
		}
		for _, c := range cases {
			dir := t.TempDir()
			scan := filepath.Join(dir, "scan.json")
			if err := os.WriteFile(scan, []byte(c.scan), 0o644); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(dir, "out.json")
			code, _, stderr := runCLI(t, "record", "-os", "rhel-9", "-image", "redhat/ubi9:latest",
				"-digest", c.digest, "-commit", c.commit, "-kensa-version", "k+g25f5fae21376", "-kensa-source", "commit", "-config", "embedded-defaults", "-scan", scan,
				"-expect-family", "rhel", "-expect-version", "9", "-out", out)
			if code != 2 || stderr == "" {
				t.Errorf("%s: exit %d stderr %q, want 2 with an error", c.name, code, stderr)
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Errorf("%s: output file was written", c.name)
			}
		}

		// An existing output file is never replaced.
		dir := t.TempDir()
		scan := filepath.Join(dir, "scan.json")
		out := filepath.Join(dir, "out.json")
		if err := os.WriteFile(scan, []byte(good), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, []byte("keep"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, _, _ := runCLI(t, "record", "-os", "rhel-9", "-image", "i", "-digest", digestA,
			"-commit", testCommit, "-kensa-version", "k+g25f5fae21376", "-kensa-source", "commit", "-config", "embedded-defaults", "-scan", scan, "-out", out)
		if b, _ := os.ReadFile(out); code != 2 || string(b) != "keep" {
			t.Errorf("existing file: exit %d content %q, want 2 and unchanged", code, b)
		}
	})
}

// @spec verdict-baseline
// @ac AC-03
func TestSkipRecordsReason(t *testing.T) {
	t.Run("verdict-baseline/AC-03/skip-needs-reason", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "ubuntu-26.04.json")
		code, _, stderr := runCLI(t, "skip", "-os", "ubuntu-26.04", "-image", "ubuntu:26.04",
			"-commit", testCommit, "-kensa-version", "k+g25f5fae21376", "-kensa-source", "commit", "-config", "embedded-defaults", "-reason", "image unavailable: not found", "-out", out)
		if code != 0 {
			t.Fatalf("skip exit %d: %s", code, stderr)
		}
		set, err := LoadSet(dir)
		if err != nil {
			t.Fatal(err)
		}
		vf := set.ByOS["ubuntu-26.04"]
		if vf.Status != StatusSkipped || vf.SkipReason != "image unavailable: not found" || len(vf.Verdicts) != 0 || vf.ImageDigest != "" {
			t.Fatalf("skip file wrong: %+v", vf)
		}
		b, _ := os.ReadFile(out)
		if !strings.Contains(string(b), `"verdicts": []`) {
			t.Fatalf("skip file must carry an empty verdict list: %s", b)
		}

		bad := filepath.Join(dir, "x.json")
		code, _, _ = runCLI(t, "skip", "-os", "x", "-image", "i", "-commit", testCommit,
			"-kensa-version", "k+g25f5fae21376", "-kensa-source", "commit", "-config", "embedded-defaults", "-reason", "   ", "-out", bad)
		if _, err := os.Stat(bad); code != 2 || !os.IsNotExist(err) {
			t.Fatalf("empty reason: exit %d, file exists %v; want 2 and no file", code, err == nil)
		}
	})
}

// @spec verdict-baseline
// @ac AC-04
func TestDiffListsEveryChange(t *testing.T) {
	t.Run("verdict-baseline/AC-04/diff-lists-changes", func(t *testing.T) {
		oldDir, newDir := ac04Sets(t)
		code, stdout, stderr := runCLI(t, "diff", "-subset", "-format", "json", oldDir, newDir)
		if code != 1 {
			t.Fatalf("diff exit %d, want 1: %s", code, stderr)
		}
		var r Report
		if err := json.Unmarshal([]byte(stdout), &r); err != nil {
			t.Fatal(err)
		}
		type key struct{ os, rule, from, to string }
		got := []key{}
		for _, c := range r.Changes {
			got = append(got, key{c.OS, c.RuleID, c.From, c.To})
		}
		want := []key{ // in matrix order
			{"rhel-9", "a", "pass", "fail"},
			{"rhel-9", "c", "pass", "absent"},
			{"rhel-9", "e", "absent", "pass"},
			{"alma-9", "", "absent", "scanned"},
			{"oracle-9", "", "scanned", "absent"},
			{"ubuntu-24.04", "", "scanned", "skipped"},
		}
		if len(got) != len(want) {
			t.Fatalf("changes = %+v, want %+v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("change %d = %+v, want %+v", i, got[i], want[i])
			}
		}
		if r.Unexplained != 6 {
			t.Fatalf("unexplained = %d, want 6", r.Unexplained)
		}
		if len(r.DetailChanges) != 1 || r.DetailChanges[0].RuleID != "d" || r.DetailChanges[0].OS != "rhel-9" {
			t.Fatalf("detail changes = %+v", r.DetailChanges)
		}
	})
}

// @spec verdict-baseline
// @ac AC-05
func TestDiffCleanAndDetailOnly(t *testing.T) {
	t.Run("verdict-baseline/AC-05/no-change-exits-zero", func(t *testing.T) {
		a := writeSet(t, scanned("rhel-9", testCommit, digestA, map[string]string{"a": "pass", "d": "fail#h1"}))
		code, _, stderr := runCLI(t, "diff", "-subset", a, a)
		if code != 0 {
			t.Fatalf("identical sets: exit %d: %s", code, stderr)
		}
		b := writeSet(t, scanned("rhel-9", testCommit2, digestA, map[string]string{"a": "pass", "d": "fail#h2"}))
		code, stdout, stderr := runCLI(t, "diff", "-subset", "-format", "json", a, b)
		if code != 0 {
			t.Fatalf("detail-only change: exit %d: %s", code, stderr)
		}
		var r Report
		if err := json.Unmarshal([]byte(stdout), &r); err != nil {
			t.Fatal(err)
		}
		if len(r.Changes) != 0 || len(r.DetailChanges) != 1 {
			t.Fatalf("detail-only: %+v", r)
		}
	})
}

// @spec verdict-baseline
// @ac AC-06
func TestDiffExplanations(t *testing.T) {
	t.Run("verdict-baseline/AC-06/explanations-cover-exactly", func(t *testing.T) {
		oldDir := writeSet(t, scanned("rhel-9", testCommit, digestA, map[string]string{"a": "pass"}))
		newDir := writeSet(t, scanned("rhel-9", testCommit2, digestA, map[string]string{"a": "fail"}))
		explain := func(entries ...map[string]string) string {
			p := filepath.Join(t.TempDir(), "explain.json")
			writeJSON(t, p, map[string]any{"explanations": entries})
			return p
		}
		covering := map[string]string{"os": "*", "rule_id": "a", "to": "fail", "reason": "check fixed"}
		extra := map[string]string{"os": "rhel-8", "rule_id": "z", "to": "pass", "reason": "r"}

		code, stdout, stderr := runCLI(t, "diff", "-subset", "-format", "json", "-explain", explain(covering, extra), oldDir, newDir)
		if code != 0 {
			t.Fatalf("covering: exit %d: %s", code, stderr)
		}
		var r Report
		if err := json.Unmarshal([]byte(stdout), &r); err != nil {
			t.Fatal(err)
		}
		if len(r.Unused) != 1 || r.Unused[0].RuleID != "z" || !r.Changes[0].Explained || r.Changes[0].Explanation != "check fixed" {
			t.Fatalf("report: %+v", r)
		}

		wrongTo := map[string]string{"os": "rhel-9", "rule_id": "a", "to": "error", "reason": "r"}
		if code, _, _ := runCLI(t, "diff", "-subset", "-explain", explain(wrongTo), oldDir, newDir); code != 1 {
			t.Fatalf("wrong to: exit %d, want 1", code)
		}
		wrongFrom := map[string]string{"os": "rhel-9", "rule_id": "a", "from": "skipped", "to": "fail", "reason": "r"}
		if code, _, _ := runCLI(t, "diff", "-subset", "-explain", explain(wrongFrom), oldDir, newDir); code != 1 {
			t.Fatalf("wrong from: exit %d, want 1", code)
		}
		wrongOS := map[string]string{"os": "rhel-8", "rule_id": "a", "to": "fail", "reason": "r"}
		if code, _, _ := runCLI(t, "diff", "-subset", "-explain", explain(wrongOS), oldDir, newDir); code != 1 {
			t.Fatalf("wrong os: exit %d, want 1", code)
		}
	})
}

// @spec verdict-baseline
// @ac AC-07
func TestDiffRefusesInvalidInput(t *testing.T) {
	t.Run("verdict-baseline/AC-07/diff-input-errors", func(t *testing.T) {
		good := writeSet(t, scanned("rhel-9", testCommit, digestA, map[string]string{"a": "pass"}))
		otherDigest := writeSet(t, scanned("rhel-9", testCommit2, digestB, map[string]string{"a": "pass"}))
		mixed := writeSet(t,
			scanned("rhel-9", testCommit, digestA, map[string]string{"a": "pass"}),
			scanned("rhel-8", testCommit2, digestA, map[string]string{"a": "pass"}))
		dupOS := writeSet(t, scanned("rhel-9", testCommit, digestA, map[string]string{"a": "pass"}))
		writeJSON(t, filepath.Join(dupOS, "copy.json"), scanned("rhel-9", testCommit, digestA, map[string]string{"a": "pass"}))
		unknownField := t.TempDir()
		writeJSON(t, filepath.Join(unknownField, "rhel-9.json"), map[string]any{"schema": Schema, "os": "rhel-9", "extra": 1})
		wrongSchema := t.TempDir()
		bad := scanned("rhel-9", testCommit, digestA, map[string]string{"a": "pass"})
		bad.Schema = "kensa-verdict-baseline/v0"
		writeJSON(t, filepath.Join(wrongSchema, "rhel-9.json"), bad)
		noReason := writeSet(t, skipped("rhel-9", testCommit, ""))
		empty := t.TempDir()

		explain := func(v any) string {
			p := filepath.Join(t.TempDir(), "e.json")
			writeJSON(t, p, v)
			return p
		}
		cases := map[string][]string{
			"different-digests": {good, otherDigest},
			"mixed-commits":     {good, mixed},
			"duplicate-os":      {good, dupOS},
			"unknown-field":     {good, unknownField},
			"wrong-schema":      {good, wrongSchema},
			"skip-no-reason":    {good, noReason},
			"empty-dir":         {good, empty},
			"explain-unknown-field": {"-explain", explain(map[string]any{"explanations": []map[string]string{
				{"os": "*", "rule_id": "a", "to": "fail", "reason": "r", "because": "x"}}}), good, good},
			"explain-no-reason": {"-explain", explain(map[string]any{"explanations": []map[string]string{
				{"os": "*", "rule_id": "a", "to": "fail"}}}), good, good},
			"explain-no-to": {"-explain", explain(map[string]any{"explanations": []map[string]string{
				{"os": "*", "rule_id": "a", "reason": "r"}}}), good, good},
			"explain-no-os": {"-explain", explain(map[string]any{"explanations": []map[string]string{
				{"rule_id": "a", "to": "fail", "reason": "r"}}}), good, good},
			"bad-format": {"-format", "yaml", good, good},
		}
		for name, args := range cases {
			if code, _, _ := runCLI(t, append([]string{"diff", "-subset"}, args...)...); code != 2 {
				t.Errorf("%s: exit %d, want 2", name, code)
			}
		}
	})
}

// @spec verdict-baseline
// @ac AC-08
func TestDiffOutputFormats(t *testing.T) {
	t.Run("verdict-baseline/AC-08/json-and-text", func(t *testing.T) {
		oldDir, newDir := ac04Sets(t)
		_, stdout, _ := runCLI(t, "diff", "-subset", "-format", "json", oldDir, newDir)
		var m map[string]json.RawMessage
		if err := json.Unmarshal([]byte(stdout), &m); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"old_commit", "new_commit", "changes", "detail_changes", "unused_explanations", "unexplained"} {
			if _, ok := m[k]; !ok {
				t.Errorf("json report lacks %q", k)
			}
		}
		_, text, _ := runCLI(t, "diff", "-subset", oldDir, newDir)
		for _, want := range []string{"[UNEXPLAINED] a: pass -> fail", "[UNEXPLAINED] (os): scanned -> skipped (image unavailable: gone)", "6 change(s), 6 unexplained"} {
			if !strings.Contains(text, want) {
				t.Errorf("text output lacks %q:\n%s", want, text)
			}
		}
		p := filepath.Join(t.TempDir(), "e.json")
		writeJSON(t, p, map[string]any{"explanations": []map[string]string{{"os": "rhel-9", "rule_id": "a", "to": "fail", "reason": "fixed"}}})
		_, text, _ = runCLI(t, "diff", "-subset", "-explain", p, oldDir, newDir)
		if !strings.Contains(text, "[explained] a: pass -> fail: fixed") {
			t.Errorf("text output lacks the explained tag:\n%s", text)
		}
	})
}

// @spec verdict-baseline
// @ac AC-09
func TestPinPrintsDigestReference(t *testing.T) {
	t.Run("verdict-baseline/AC-09/pin", func(t *testing.T) {
		rhel := scanned("rhel-9", testCommit, digestA, map[string]string{"a": "pass"})
		rhel.Image = "redhat/ubi9:latest"
		dir := writeSet(t, rhel, skipped("ubuntu-26.04", testCommit, "image unavailable"))
		code, stdout, _ := runCLI(t, "pin", dir, "rhel-9")
		if code != 0 || stdout != "redhat/ubi9@"+digestA+"\n" {
			t.Fatalf("pin rhel-9: exit %d out %q", code, stdout)
		}
		if code, _, _ := runCLI(t, "pin", dir, "ubuntu-26.04"); code != 2 {
			t.Fatalf("pin skipped without digest: exit %d, want 2", code)
		}
		if code, _, _ := runCLI(t, "pin", dir, "alma-9"); code != 2 {
			t.Fatalf("pin missing os: exit %d, want 2", code)
		}
	})
}
