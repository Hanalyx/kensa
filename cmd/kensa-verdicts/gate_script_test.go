package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Stubs for a run that reaches the scan. docker remembers the container it
// started; ssh answers with that container's hostname; kensa logs its
// arguments and configuration environment, then behaves per OS.
const gateDockerStub = `#!/usr/bin/env bash
d="${STUB_DIGEST:-c}"; d="$(printf "%064d" 0 | tr 0 "$d")"
case "$1" in
  pull) exit 0;;
  image) ref="${@: -1}"; repo="${ref%@*}"; repo="${repo%:*}"; echo "${repo}@sha256:$d"; exit 0;;
  build) exit 0;;
  run)
    shift
    while [ $# -gt 0 ]; do
      case "$1" in
        --name) printf '%s' "$2" | sed -E 's/^kensa-vb-(.*)-[0-9]+-[0-9]+$/\1/' >"$STUB_DIR/os"; shift;;
        --hostname) printf '%s' "$2" >"$STUB_DIR/host"; shift;;
      esac
      shift
    done
    exit 0;;
  port) echo "127.0.0.1:49999"; exit 0;;
  rm|rmi) exit 0;;
esac
exit 99
`

const gateSSHStub = `#!/usr/bin/env bash
case "${@: -1}" in
  true) exit 0;;
  /proc/sys/kernel/hostname) cat "$STUB_DIR/host"; exit 0;;
esac
exit 99
`

const gateKensaStub = `#!/usr/bin/env bash
if [ "$1" = version ]; then echo "$STUB_VERSION"; exit 0; fi
{
  echo "args: $*"
  echo "KENSA_CONFIG_DIR=${KENSA_CONFIG_DIR-<unset>}"
  echo "XDG_CONFIG_HOME=${XDG_CONFIG_HOME-<unset>}"
} >>"$STUB_DIR/kensa.log"
out=""; cfg=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="${2#json:}"; shift;;
    --config-dir) cfg="$2"; shift;;
  esac
  shift
done
echo "config-dir entries: $(ls -A "$cfg" 2>/dev/null | wc -l)" >>"$STUB_DIR/kensa.log"
case "$(cat "$STUB_DIR/os")" in
  rocky-9) echo '{"Outcomes":[{"RuleID":"r1","Status":"pass"}],"Platform":{"Family":"rocky","Version":"9.4"}}' >"$out"
           echo "kensa: transport lost" >&2; exit 3;;
  alma-9)  echo '{"Outcomes":[{"RuleID":"r1","Status":"pass"}],"Platform":{"Family":"almalinux","Version":"9.4"}}' >"$out"; exit 0;;
esac
exit 98
`

type gateScript struct {
	t        *testing.T
	tmp, dir string
	env      []string
}

func newGateScript(t *testing.T) *gateScript {
	t.Helper()
	needTools(t, "bash", "git", "tar", "ssh-keygen", "go")
	root := repoRoot(t)
	head, err := exec.Command("git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Skip("no git history to archive")
	}
	tmp := t.TempDir()
	stubDir := filepath.Join(tmp, "stub")
	bin := filepath.Join(tmp, "bin")
	for _, d := range []string{stubDir, bin} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeExec(t, filepath.Join(bin, "docker"), gateDockerStub)
	writeExec(t, filepath.Join(bin, "ssh"), gateSSHStub)
	writeExec(t, filepath.Join(tmp, "kensa"), gateKensaStub)
	verdicts := filepath.Join(tmp, "kensa-verdicts")
	if out, err := exec.Command("go", "build", "-o", verdicts, ".").CombinedOutput(); err != nil {
		t.Fatalf("build kensa-verdicts: %v\n%s", err, out)
	}
	sha := strings.TrimSpace(string(head))
	env := []string{}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "KENSA_CONFIG_DIR=") && !strings.HasPrefix(kv, "XDG_CONFIG_HOME=") {
			env = append(env, kv)
		}
	}
	env = append(env,
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"STUB_DIR="+stubDir,
		"STUB_VERSION=kensa 0.14.0+g"+sha[:12]+" (kensa)",
		"VB_KENSA_BIN="+filepath.Join(tmp, "kensa"),
		"VB_VERDICTS_BIN="+verdicts,
		"VB_SSH_TRIES=2",
		"COMMIT=HEAD",
		"IMAGES="+stubImages(t, tmp, 'c'),
	)
	return &gateScript{t: t, tmp: tmp, dir: stubDir, env: env}
}

func (g *gateScript) run(out string, extra ...string) (int, string) {
	g.t.Helper()
	cmd := exec.Command("bash", filepath.Join(repoRoot(g.t), "scripts", "verdict-baseline.sh"), out)
	cmd.Env = append(append([]string{}, g.env...), extra...)
	b, err := cmd.CombinedOutput()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(b)
		}
		g.t.Fatalf("run script: %v", err)
	}
	return 0, string(b)
}

func readRaw(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// @spec verdict-baseline
// @ac AC-16, AC-17
func TestBaselineScriptIsolatesConfigAndSkipsFailedScans(t *testing.T) {
	t.Run("verdict-baseline/AC-16/scan-uses-embedded-defaults-only", func(t *testing.T) {
		g := newGateScript(t)
		opcfg := filepath.Join(g.tmp, "opcfg")
		if err := os.Mkdir(opcfg, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(opcfg, "defaults.yml"), []byte("variables:\n  login_defs_pass_max_days: 99999\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(g.tmp, "out")
		code, log := g.run(out, "OS=alma-9 rocky-9", "KENSA_CONFIG_DIR="+opcfg, "XDG_CONFIG_HOME="+g.tmp)
		if code != 0 {
			t.Fatalf("script exit %d:\n%s", code, log)
		}
		klog, _ := os.ReadFile(filepath.Join(g.dir, "kensa.log"))
		s := string(klog)
		if !strings.Contains(s, "--config-dir ") || strings.Contains(s, "--config-dir "+opcfg) ||
			!strings.Contains(s, "KENSA_CONFIG_DIR=<unset>") || !strings.Contains(s, "XDG_CONFIG_HOME=<unset>") ||
			!strings.Contains(s, "config-dir entries: 0") || strings.Contains(s, "config-dir entries: 1") {
			t.Fatalf("scan must run with an empty --config-dir and no config environment:\n%s", s)
		}
		alma := readRaw(t, filepath.Join(out, "alma-9.json"))
		if alma["status"] != "scanned" || alma["config"] != "embedded-defaults" || alma["kensa_source"] != "commit" {
			t.Fatalf("alma-9 file: %v", alma)
		}
	})
	t.Run("verdict-baseline/AC-17/non-zero-kensa-exit-is-a-skip", func(t *testing.T) {
		g := newGateScript(t)
		out := filepath.Join(g.tmp, "out")
		if code, log := g.run(out, "OS=rocky-9"); code != 0 {
			t.Fatalf("script exit %d:\n%s", code, log)
		}
		rocky := readRaw(t, filepath.Join(out, "rocky-9.json"))
		reason, _ := rocky["skip_reason"].(string)
		if rocky["status"] != "skipped" || !strings.HasPrefix(reason, "kensa check exited 3") || !strings.Contains(reason, "transport lost") {
			t.Fatalf("rocky-9 must be skipped with kensa's exit status and error: %v", rocky)
		}
	})
}

// @spec verdict-baseline
// @ac AC-15
func TestBaselineScriptScannerProvenance(t *testing.T) {
	t.Run("verdict-baseline/AC-15/foreign-scanner-refused-unless-marked", func(t *testing.T) {
		g := newGateScript(t)
		foreign := "STUB_VERSION=kensa 0.14.0+g000000000000 (kensa)"
		code, log := g.run(filepath.Join(g.tmp, "out"), "OS=alma-9", foreign)
		if code != 2 || !strings.Contains(log, "VB_ALLOW_FOREIGN_BIN") {
			t.Fatalf("foreign scanner: exit %d, want 2 naming VB_ALLOW_FOREIGN_BIN:\n%s", code, log)
		}
		out := filepath.Join(g.tmp, "out2")
		if code, log := g.run(out, "OS=alma-9", foreign, "VB_ALLOW_FOREIGN_BIN=1"); code != 0 {
			t.Fatalf("allowed override: exit %d:\n%s", code, log)
		}
		if f := readRaw(t, filepath.Join(out, "alma-9.json")); f["kensa_source"] != "override" {
			t.Fatalf("override set must say so: %v", f)
		}
	})
}

// @spec verdict-baseline
// @ac AC-14
func TestBaselineScriptRepin(t *testing.T) {
	t.Run("verdict-baseline/AC-14/repin-resolves-a-new-digest", func(t *testing.T) {
		g := newGateScript(t)
		// rocky-9's stub scan exits 3, so the first set records it skipped
		// with digest c: an OS that was not scanned and may be re-pinned.
		first := filepath.Join(g.tmp, "first")
		if code, log := g.run(first, "OS=rocky-9"); code != 0 {
			t.Fatalf("first run: exit %d:\n%s", code, log)
		}
		second := filepath.Join(g.tmp, "second")
		if code, log := g.run(second, "OS=rocky-9", "PINS="+first, "REPIN=rocky-9", "STUB_DIGEST=d"); code != 0 {
			t.Fatalf("repin run: exit %d:\n%s", code, log)
		}
		f := readRaw(t, filepath.Join(second, "rocky-9.json"))
		rp, _ := f["repin"].(map[string]any)
		if f["image_digest"] != "sha256:"+strings.Repeat("d", 64) || rp == nil || rp["previous_digest"] != "sha256:"+strings.Repeat("c", 64) {
			t.Fatalf("repinned file: %v", f)
		}
		if code, _ := g.run(filepath.Join(g.tmp, "third"), "OS=rocky-9", "REPIN=rocky-9"); code != 2 {
			t.Fatalf("REPIN without PINS: exit %d, want 2", code)
		}
	})
}

// @spec verdict-baseline
// @ac AC-19
func TestMakeVerdictDiffReportsToolExit(t *testing.T) {
	t.Run("verdict-baseline/AC-19/make-runs-built-binary", func(t *testing.T) {
		needTools(t, "make", "go")
		root := repoRoot(t)
		dry, err := exec.Command("make", "-s", "-n", "-C", root, "verdict-diff", "OLD=a", "NEW=b").CombinedOutput()
		if err != nil || strings.Contains(string(dry), "go run") || !strings.Contains(string(dry), "go build -o bin/kensa-verdicts ./cmd/kensa-verdicts") {
			t.Fatalf("verdict-diff must build the binary, not go run: %v\n%s", err, dry)
		}
		oldDir := fullSet(t, gateOld, nil)
		changed := fullSet(t, gateNew, map[string]map[string]any{"rhel-9": rawFile("rhel-9", gateNew, map[string]string{"r1": "fail"})})
		bad := t.TempDir()
		for name, c := range map[string]struct {
			newDir, want string
		}{
			"unexplained": {changed, "kensa-verdicts diff exited 1"},
			"input-error": {bad, "kensa-verdicts diff exited 2"},
		} {
			out, err := exec.Command("make", "-s", "-C", root, "verdict-diff", "OLD="+oldDir, "NEW="+c.newDir).CombinedOutput()
			if err == nil || !strings.Contains(string(out), c.want) {
				t.Errorf("%s: make must fail and print %q: %v\n%s", name, c.want, err, out)
			}
		}
		if out, err := exec.Command("make", "-s", "-C", root, "verdict-diff", "OLD="+oldDir, "NEW="+oldDir).CombinedOutput(); err != nil {
			t.Errorf("no change: make must succeed: %v\n%s", err, out)
		}
	})
}
