package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These tests build verdict files as raw maps so each case states the exact
// bytes the diff reads.

var matrixIDs = []string{
	"rhel-8", "rhel-9", "rhel-10", "rocky-8", "rocky-9", "rocky-10",
	"alma-8", "alma-9", "alma-10", "oracle-8", "oracle-9", "oracle-10",
	"ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04",
}

const (
	gateOld = "aaaaaaaaaaaa1111111111111111111111111111"
	gateNew = "bbbbbbbbbbbb2222222222222222222222222222"
)

func gateDigest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// rawFile is a well-formed scanned verdict file built by this commit's scanner.
func rawFile(osID, commit string, rules map[string]string) map[string]any {
	vs := []map[string]string{}
	for _, rid := range sortedKeys(rules) {
		vs = append(vs, map[string]string{"rule_id": rid, "verdict": rules[rid], "detail_hash": "000000000000"})
	}
	return map[string]any{
		"schema": Schema, "os": osID, "image": "img/" + osID + ":tag", "image_digest": gateDigest("a"),
		"commit": commit, "kensa_version": "kensa 0.14.0+g" + commit[:12] + " (kensa)",
		"kensa_source": "commit", "config": "embedded-defaults",
		"status": "scanned", "platform": map[string]string{"family": "x", "version": "1"}, "verdicts": vs,
	}
}

func rawSkip(osID, commit, reason string) map[string]any {
	f := rawFile(osID, commit, nil)
	f["status"] = "skipped"
	f["skip_reason"] = reason
	delete(f, "platform")
	delete(f, "image_digest")
	return f
}

func sortedKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	for i := 1; i < len(ks); i++ {
		for j := i; j > 0 && ks[j] < ks[j-1]; j-- {
			ks[j], ks[j-1] = ks[j-1], ks[j]
		}
	}
	return ks
}

// fullSet writes all 15 matrix OSes; replace overrides or (nil) removes one.
func fullSet(t *testing.T, commit string, replace map[string]map[string]any) string {
	t.Helper()
	dir := t.TempDir()
	for _, id := range matrixIDs {
		f, ok := replace[id]
		if !ok {
			f = rawFile(id, commit, map[string]string{"r1": "pass"})
		}
		if f == nil {
			continue
		}
		writeJSON(t, filepath.Join(dir, id+".json"), f)
	}
	return dir
}

func explainFile(t *testing.T, entries ...map[string]string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "explain.json")
	writeJSON(t, p, map[string]any{"explanations": entries})
	return p
}

func diffJSON(t *testing.T, args ...string) (int, map[string]any, string) {
	t.Helper()
	code, stdout, stderr := runCLI(t, append([]string{"diff", "-format", "json"}, args...)...)
	var r map[string]any
	if code != 2 {
		if err := json.Unmarshal([]byte(stdout), &r); err != nil {
			t.Fatalf("diff output is not JSON (exit %d): %v\n%s\n%s", code, err, stdout, stderr)
		}
	}
	return code, r, stderr
}

func changeList(r map[string]any) []map[string]any {
	out := []map[string]any{}
	cs, _ := r["changes"].([]any)
	for _, c := range cs {
		out = append(out, c.(map[string]any))
	}
	return out
}

// @spec verdict-baseline
// @ac AC-12
func TestDiffGatesSkippedAndMissingOS(t *testing.T) {
	t.Run("verdict-baseline/AC-12/skipped-on-both-sides-is-listed", func(t *testing.T) {
		oldDir := fullSet(t, gateOld, map[string]map[string]any{"ubuntu-26.04": rawSkip("ubuntu-26.04", gateOld, "image unavailable")})
		newDir := fullSet(t, gateNew, map[string]map[string]any{"ubuntu-26.04": rawSkip("ubuntu-26.04", gateNew, "image unavailable")})
		code, r, stderr := diffJSON(t, oldDir, newDir)
		if code != 1 {
			t.Fatalf("both sides skipped: exit %d, want 1 (%s)", code, stderr)
		}
		cs := changeList(r)
		if len(cs) != 1 || cs[0]["os"] != "ubuntu-26.04" || cs[0]["from"] != "skipped" || cs[0]["to"] != "skipped" {
			t.Fatalf("changes = %v, want one skipped -> skipped for ubuntu-26.04", cs)
		}
		ok := explainFile(t, map[string]string{"os": "ubuntu-26.04", "to": "skipped", "reason": "no 26.04 image yet"})
		if code, _, stderr := diffJSON(t, "-explain", ok, oldDir, newDir); code != 0 {
			t.Fatalf("explained with the exact os: exit %d, want 0 (%s)", code, stderr)
		}
	})
	t.Run("verdict-baseline/AC-12/os-level-wildcard-refused", func(t *testing.T) {
		oldDir := fullSet(t, gateOld, map[string]map[string]any{"ubuntu-26.04": rawSkip("ubuntu-26.04", gateOld, "gone")})
		newDir := fullSet(t, gateNew, map[string]map[string]any{"ubuntu-26.04": rawSkip("ubuntu-26.04", gateNew, "gone")})
		star := explainFile(t, map[string]string{"os": "*", "to": "skipped", "reason": "r"})
		code, _, stderr := diffJSON(t, "-explain", star, oldDir, newDir)
		if code != 2 || !strings.Contains(stderr, "exact os") {
			t.Fatalf("\"*\" for an OS-level explanation: exit %d stderr %q, want 2 naming the exact-os rule", code, stderr)
		}
	})
	t.Run("verdict-baseline/AC-12/scanned-to-skipped-is-listed", func(t *testing.T) {
		oldDir := fullSet(t, gateOld, nil)
		newDir := fullSet(t, gateNew, map[string]map[string]any{"rhel-9": rawSkip("rhel-9", gateNew, "sshd did not start")})
		code, r, _ := diffJSON(t, oldDir, newDir)
		cs := changeList(r)
		if code != 1 || len(cs) != 1 || cs[0]["os"] != "rhel-9" || cs[0]["to"] != "skipped" {
			t.Fatalf("scanned -> skipped: exit %d changes %v", code, cs)
		}
	})
}

// @spec verdict-baseline
// @ac AC-13
func TestDiffMatrixCoverage(t *testing.T) {
	t.Run("verdict-baseline/AC-13/full-matrix-required", func(t *testing.T) {
		oldDir := fullSet(t, gateOld, map[string]map[string]any{"oracle-10": nil})
		newDir := fullSet(t, gateNew, map[string]map[string]any{"oracle-10": nil})
		code, _, stderr := diffJSON(t, oldDir, newDir)
		if code != 2 || !strings.Contains(stderr, "oracle-10") || !strings.Contains(stderr, "-subset") {
			t.Fatalf("matrix OS absent from both sets: exit %d stderr %q, want 2 naming oracle-10 and -subset", code, stderr)
		}
		newDir2 := fullSet(t, gateNew, nil)
		if code, _, stderr := diffJSON(t, oldDir, newDir2); code != 2 || !strings.Contains(stderr, "oracle-10") {
			t.Fatalf("matrix OS absent from one set: exit %d stderr %q, want 2", code, stderr)
		}
	})
	t.Run("verdict-baseline/AC-13/subset-is-loud", func(t *testing.T) {
		keep := map[string]bool{"rhel-9": true, "ubuntu-24.04": true}
		drop := map[string]map[string]any{}
		for _, id := range matrixIDs {
			if !keep[id] {
				drop[id] = nil
			}
		}
		oldDir := fullSet(t, gateOld, drop)
		newDir := fullSet(t, gateNew, drop)
		code, r, stderr := diffJSON(t, "-subset", oldDir, newDir)
		if code != 0 {
			t.Fatalf("subset with no change: exit %d (%s)", code, stderr)
		}
		nc, _ := r["not_compared"].([]any)
		if r["subset"] != true || len(nc) != 13 {
			t.Fatalf("subset report: subset=%v not_compared=%v", r["subset"], nc)
		}
		_, text, _ := runCLI(t, "diff", "-subset", oldDir, newDir)
		if !strings.HasPrefix(text, "WARNING: SUBSET") || !strings.Contains(text, "oracle-10") {
			t.Fatalf("text report must open with the subset warning and list what was not compared:\n%s", text)
		}
		// Under -subset an OS present on one side only is still a change.
		drop2 := map[string]map[string]any{}
		for k, v := range drop {
			drop2[k] = v
		}
		drop2["ubuntu-24.04"] = nil
		newDir2 := fullSet(t, gateNew, drop2)
		code, r, _ = diffJSON(t, "-subset", oldDir, newDir2)
		cs := changeList(r)
		if code != 1 || len(cs) != 1 || cs[0]["os"] != "ubuntu-24.04" || cs[0]["to"] != "absent" {
			t.Fatalf("subset, OS absent from the new set: exit %d changes %v", code, cs)
		}
	})
	t.Run("verdict-baseline/AC-13/unknown-os-refused", func(t *testing.T) {
		oldDir := fullSet(t, gateOld, nil)
		newDir := fullSet(t, gateNew, nil)
		writeJSON(t, filepath.Join(newDir, "debian-12.json"), rawFile("debian-12", gateNew, map[string]string{"r1": "pass"}))
		if code, _, stderr := diffJSON(t, oldDir, newDir); code != 2 || !strings.Contains(stderr, "debian-12") {
			t.Fatalf("OS outside the matrix: exit %d stderr %q, want 2", code, stderr)
		}
	})
}

// @spec verdict-baseline
// @ac AC-14
func TestDiffRepinnedOS(t *testing.T) {
	t.Run("verdict-baseline/AC-14/repin-is-a-listed-pin-change", func(t *testing.T) {
		oldDir := fullSet(t, gateOld, map[string]map[string]any{"rhel-10": rawSkip("rhel-10", gateOld, "image unavailable")})
		re := rawFile("rhel-10", gateNew, map[string]string{"r1": "pass"})
		re["image_digest"] = gateDigest("b")
		re["repin"] = map[string]string{"previous_digest": ""}
		newDir := fullSet(t, gateNew, map[string]map[string]any{"rhel-10": re})
		code, r, stderr := diffJSON(t, oldDir, newDir)
		if code != 1 {
			t.Fatalf("repinned OS: exit %d, want 1 (%s)", code, stderr)
		}
		var sawPin, sawStatus bool
		for _, c := range changeList(r) {
			if c["os"] == "rhel-10" && c["kind"] == "pin" && c["to"] == gateDigest("b") {
				sawPin = true
			}
			if c["os"] == "rhel-10" && c["kind"] == "os" && c["from"] == "skipped" && c["to"] == "scanned" {
				sawStatus = true
			}
		}
		if !sawPin || !sawStatus {
			t.Fatalf("want a pin change and a skipped -> scanned change for rhel-10: %v", changeList(r))
		}
		ok := explainFile(t,
			map[string]string{"os": "rhel-10", "to": gateDigest("b"), "reason": "ubi10 published"},
			map[string]string{"os": "rhel-10", "to": "scanned", "reason": "ubi10 published"})
		if code, _, stderr := diffJSON(t, "-explain", ok, oldDir, newDir); code != 0 {
			t.Fatalf("explained repin: exit %d (%s)", code, stderr)
		}
	})
	t.Run("verdict-baseline/AC-14/digest-change-without-matching-repin-refused", func(t *testing.T) {
		oldDir := fullSet(t, gateOld, nil)
		moved := rawFile("rhel-9", gateNew, map[string]string{"r1": "pass"})
		moved["image_digest"] = gateDigest("b")
		if code, _, stderr := diffJSON(t, oldDir, fullSet(t, gateNew, map[string]map[string]any{"rhel-9": moved})); code != 2 || !strings.Contains(stderr, "not comparable") {
			t.Fatalf("digest moved without repin: exit %d stderr %q", code, stderr)
		}
		moved["repin"] = map[string]string{"previous_digest": gateDigest("c")}
		if code, _, stderr := diffJSON(t, oldDir, fullSet(t, gateNew, map[string]map[string]any{"rhel-9": moved})); code != 2 || !strings.Contains(stderr, "repin") {
			t.Fatalf("repin from a digest the old set did not use: exit %d stderr %q", code, stderr)
		}
	})
}

// @spec verdict-baseline
// @ac AC-15
func TestScannerProvenance(t *testing.T) {
	t.Run("verdict-baseline/AC-15/record-refuses-foreign-version", func(t *testing.T) {
		scan := filepath.Join(t.TempDir(), "scan.json")
		if err := os.WriteFile(scan, []byte(`{"Outcomes":[{"RuleID":"a","Status":"pass"}],"Platform":{"Family":"rhel","Version":"9.6"}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(t.TempDir(), "rhel-9.json")
		code, _, stderr := runCLI(t, "record", "-os", "rhel-9", "-image", "i", "-digest", gateDigest("a"),
			"-commit", gateNew, "-kensa-version", "kensa 0.14.0+g"+gateOld[:12], "-kensa-source", "commit",
			"-config", "embedded-defaults", "-scan", scan, "-out", out)
		if code != 2 || !strings.Contains(stderr, "+g"+gateNew[:12]) {
			t.Fatalf("version built from another commit: exit %d stderr %q", code, stderr)
		}
	})
	t.Run("verdict-baseline/AC-15/diff-refuses-override-and-mismatch", func(t *testing.T) {
		good := fullSet(t, gateOld, nil)
		ov := rawFile("rhel-9", gateNew, map[string]string{"r1": "pass"})
		ov["kensa_source"] = "override"
		if code, _, stderr := diffJSON(t, good, fullSet(t, gateNew, map[string]map[string]any{"rhel-9": ov})); code != 2 || !strings.Contains(stderr, "override") {
			t.Fatalf("override set: exit %d stderr %q", code, stderr)
		}
		mis := rawFile("rhel-9", gateNew, map[string]string{"r1": "pass"})
		mis["kensa_version"] = "kensa 0.14.0+g" + gateOld[:12]
		if code, _, stderr := diffJSON(t, good, fullSet(t, gateNew, map[string]map[string]any{"rhel-9": mis})); code != 2 || !strings.Contains(stderr, "+g"+gateNew[:12]) {
			t.Fatalf("version not from the commit: exit %d stderr %q", code, stderr)
		}
	})
}

// @spec verdict-baseline
// @ac AC-16
func TestDiffRequiresEmbeddedDefaults(t *testing.T) {
	t.Run("verdict-baseline/AC-16/config-must-be-embedded-defaults", func(t *testing.T) {
		good := fullSet(t, gateOld, nil)
		op := rawFile("rhel-9", gateNew, map[string]string{"r1": "pass"})
		op["config"] = "operator"
		if code, _, stderr := diffJSON(t, good, fullSet(t, gateNew, map[string]map[string]any{"rhel-9": op})); code != 2 || !strings.Contains(stderr, "embedded-defaults") {
			t.Fatalf("operator config: exit %d stderr %q", code, stderr)
		}
	})
}

// @spec verdict-baseline
// @ac AC-18
func TestStrictJSONRejectsTrailingTokens(t *testing.T) {
	t.Run("verdict-baseline/AC-18/trailing-tokens", func(t *testing.T) {
		good := fullSet(t, gateOld, nil)
		for name, tail := range map[string]string{"brace": "}", "bracket": "]", "value": " {}"} {
			bad := fullSet(t, gateNew, nil)
			p := filepath.Join(bad, "rhel-9.json")
			b, _ := os.ReadFile(p)
			if err := os.WriteFile(p, append(b, []byte(tail)...), 0o644); err != nil {
				t.Fatal(err)
			}
			if code, _, stderr := diffJSON(t, good, bad); code != 2 || !strings.Contains(stderr, "trailing") {
				t.Errorf("verdict file with trailing %s: exit %d stderr %q", name, code, stderr)
			}
			ex := filepath.Join(t.TempDir(), "e.json")
			if err := os.WriteFile(ex, []byte(`{"explanations":[]}`+tail), 0o644); err != nil {
				t.Fatal(err)
			}
			if code, _, stderr := diffJSON(t, "-explain", ex, good, good); code != 2 || !strings.Contains(stderr, "trailing") {
				t.Errorf("explanations with trailing %s: exit %d stderr %q", name, code, stderr)
			}
		}
	})
}

// @spec verdict-baseline
// @ac AC-18
func TestDecodeStrictTrailingTokens(t *testing.T) {
	t.Run("verdict-baseline/AC-18/decode-strict", func(t *testing.T) {
		for _, in := range []string{`{"a":1}}`, `{"a":1}]`, `{"a":1} {}`, `{"a":1} 3`} {
			var v map[string]any
			if err := decodeStrict([]byte(in), &v); err == nil || !strings.Contains(err.Error(), "trailing") {
				t.Errorf("decodeStrict(%q) = %v, want a trailing-data error", in, err)
			}
		}
		var v map[string]any
		if err := decodeStrict([]byte("{\"a\":1}\n"), &v); err != nil {
			t.Errorf("a single value with a trailing newline must decode: %v", err)
		}
	})
}
