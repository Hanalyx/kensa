package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// @spec verdict-baseline
// @ac AC-14
func TestDiffRefusesRepinOfScannedOS(t *testing.T) {
	t.Run("verdict-baseline/AC-14/repin-of-scanned-os-refused", func(t *testing.T) {
		oldDir := fullSet(t, gateOld, nil) // rhel-9 scanned at digest a
		moved := rawFile("rhel-9", gateNew, map[string]string{"r1": "pass"})
		moved["image_digest"] = gateDigest("b")
		moved["repin"] = map[string]string{"previous_digest": gateDigest("a")}
		newDir := fullSet(t, gateNew, map[string]map[string]any{"rhel-9": moved})
		ok := explainFile(t, map[string]string{"os": "rhel-9", "to": gateDigest("b"), "reason": "newer image"})
		code, _, stderr := diffJSON(t, "-explain", ok, oldDir, newDir)
		if code != 2 || !strings.Contains(stderr, "scanned") {
			t.Fatalf("repin of an OS the old set scanned: exit %d stderr %q, want 2 naming the scanned old side", code, stderr)
		}
	})
}

// @spec verdict-baseline
// @ac AC-14
func TestBaselineScriptRepinOnlyUnscanned(t *testing.T) {
	t.Run("verdict-baseline/AC-14/script-refuses-repin-of-scanned-os", func(t *testing.T) {
		g := newGateScript(t)
		first := filepath.Join(g.tmp, "first")
		if code, log := g.run(first, "OS=alma-9 rocky-9"); code != 0 {
			t.Fatalf("first run: exit %d:\n%s", code, log)
		}
		code, log := g.run(filepath.Join(g.tmp, "second"), "OS=alma-9", "PINS="+first, "REPIN=alma-9")
		if code != 2 || !strings.Contains(log, "scanned") {
			t.Fatalf("REPIN of an OS PINS scanned: exit %d, want 2 naming the scanned pin:\n%s", code, log)
		}
	})
	t.Run("verdict-baseline/AC-14/script-dies-on-corrupt-pins", func(t *testing.T) {
		g := newGateScript(t)
		first := filepath.Join(g.tmp, "first")
		if code, log := g.run(first, "OS=rocky-9"); code != 0 {
			t.Fatalf("first run: exit %d:\n%s", code, log)
		}
		p := filepath.Join(first, "rocky-9.json")
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b[:len(b)/2], 0o644); err != nil {
			t.Fatal(err)
		}
		code, log := g.run(filepath.Join(g.tmp, "second"), "OS=rocky-9", "PINS="+first, "REPIN=rocky-9")
		if code != 2 || !strings.Contains(log, "rocky-9.json") {
			t.Fatalf("REPIN with a corrupt PINS file: exit %d, want 2 naming the file:\n%s", code, log)
		}
	})
}

// @spec verdict-baseline
// @ac AC-01
func TestSchemaVersionTwo(t *testing.T) {
	t.Run("verdict-baseline/AC-01/schema-v1-refused", func(t *testing.T) {
		if Schema != "kensa-verdict-baseline/v2" {
			t.Fatalf("Schema = %q, want kensa-verdict-baseline/v2", Schema)
		}
		good := fullSet(t, gateOld, nil)
		old := rawFile("rhel-9", gateNew, map[string]string{"r1": "pass"})
		old["schema"] = "kensa-verdict-baseline/v1"
		code, _, stderr := diffJSON(t, good, fullSet(t, gateNew, map[string]map[string]any{"rhel-9": old}))
		if code != 2 || !strings.Contains(stderr, "kensa-verdict-baseline/v1") {
			t.Fatalf("v1 file: exit %d stderr %q, want 2 naming the v1 schema", code, stderr)
		}
	})
}

// @spec verdict-baseline
// @ac AC-19
func TestMakeSubsetOnlyWhenOne(t *testing.T) {
	t.Run("verdict-baseline/AC-19/subset-flag-exactly-one", func(t *testing.T) {
		needTools(t, "make")
		root := repoRoot(t)
		for val, want := range map[string]bool{"1": true, "0": false, "yes": false, "": false} {
			out, err := exec.Command("make", "-s", "-n", "-C", root, "verdict-diff", "OLD=a", "NEW=b", "SUBSET="+val).CombinedOutput()
			if err != nil {
				t.Fatalf("make -n SUBSET=%q: %v\n%s", val, err, out)
			}
			if got := strings.Contains(string(out), "-subset"); got != want {
				t.Errorf("SUBSET=%q: -subset passed = %v, want %v\n%s", val, got, want, out)
			}
		}
		cmd := exec.Command("make", "-s", "-n", "-C", root, "verdict-diff", "OLD=a", "NEW=b")
		cmd.Env = append(os.Environ(), "SUBSET=0")
		if out, err := cmd.CombinedOutput(); err != nil || strings.Contains(string(out), "-subset") {
			t.Errorf("exported SUBSET=0 must not enable -subset: %v\n%s", err, out)
		}
	})
}
