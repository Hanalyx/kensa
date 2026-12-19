package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func needTools(t *testing.T, tools ...string) {
	t.Helper()
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not on PATH", tool)
		}
	}
}

// Stub docker: pull fails for ubi8, build fails for ubi9, everything else
// succeeds; the registry digest is fixed per repository.
const dockerStub = `#!/usr/bin/env bash
echo "docker $*" >>"$STUB_LOG"
case "$1" in
  pull) case "$*" in *ubi8*) echo "Error: manifest unknown" >&2; exit 1;; esac; exit 0;;
  image)
    ref="${@: -1}"; repo="${ref%@*}"; repo="${repo%:*}"
    echo "${repo}@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"; exit 0;;
  build) case "$*" in *ubi9*) echo "Error: dnf failed" >&2; exit 1;; esac; exit 0;;
  run) exit 0;;
  port) echo "127.0.0.1:49999"; exit 0;;
  rm|rmi) exit 0;;
esac
echo "unexpected docker $*" >&2; exit 99
`

// Stub ssh: accepts the key, then answers as some other host.
const sshStub = `#!/usr/bin/env bash
echo "ssh $*" >>"$STUB_LOG"
case "${@: -1}" in
  true) exit 0;;
  /proc/sys/kernel/hostname) echo other-host; exit 0;;
esac
echo "scan must not run" >&2; exit 99
`

const kensaStub = `#!/usr/bin/env bash
[ "$1" = version ] && { echo "$STUB_VERSION"; exit 0; }
echo "kensa stub must not scan" >&2; exit 99
`

// stubImages writes a copy of the committed images file whose digests are
// all sha256:<64 x ch>, the digest the docker stubs report, and returns its
// path.
func stubImages(t *testing.T, dir string, ch byte) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "verdict-images.txt"))
	if err != nil {
		t.Fatal(err)
	}
	out := regexp.MustCompile(`sha256:[0-9a-f]{64}`).ReplaceAll(b, []byte("sha256:"+strings.Repeat(string(ch), 64)))
	path := filepath.Join(dir, "images-"+string(ch)+".txt")
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeExec(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// @spec verdict-baseline
// @ac AC-10
func TestBaselineScriptRecordsSkips(t *testing.T) {
	t.Run("verdict-baseline/AC-10/script-skips-with-reasons", func(t *testing.T) {
		needTools(t, "bash", "git", "tar", "ssh-keygen", "go")
		root := repoRoot(t)
		head, err := exec.Command("git", "-C", root, "rev-parse", "--verify", "HEAD^{commit}").Output()
		if err != nil {
			t.Skip("no git history to archive")
		}
		tmp := t.TempDir()
		bin := filepath.Join(tmp, "bin")
		if err := os.Mkdir(bin, 0o755); err != nil {
			t.Fatal(err)
		}
		writeExec(t, filepath.Join(bin, "docker"), dockerStub)
		writeExec(t, filepath.Join(bin, "ssh"), sshStub)
		writeExec(t, filepath.Join(tmp, "kensa"), kensaStub)
		verdicts := filepath.Join(tmp, "kensa-verdicts")
		build := exec.Command("go", "build", "-o", verdicts, ".")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build kensa-verdicts: %v\n%s", err, out)
		}
		env := append(os.Environ(),
			"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"STUB_LOG="+filepath.Join(tmp, "stub.log"),
			"VB_KENSA_BIN="+filepath.Join(tmp, "kensa"),
			"VB_VERDICTS_BIN="+verdicts,
			"VB_SSH_TRIES=2",
			"STUB_VERSION=kensa stub+g"+strings.TrimSpace(string(head))[:12],
			"COMMIT=HEAD", "PINS=",
			"IMAGES="+stubImages(t, tmp, 'c'),
		)
		script := filepath.Join(root, "scripts", "verdict-baseline.sh")
		runScript := func(out string, osSel string) (int, string) {
			cmd := exec.Command("bash", script, out)
			cmd.Env = append(append([]string{}, env...), "OS="+osSel)
			b, err := cmd.CombinedOutput()
			if err != nil {
				if ee, ok := err.(*exec.ExitError); ok {
					return ee.ExitCode(), string(b)
				}
				t.Fatalf("run script: %v", err)
			}
			return 0, string(b)
		}

		out := filepath.Join(tmp, "out")
		code, log := runScript(out, "rhel-8 rhel-9 rhel-10")
		if code != 0 {
			t.Fatalf("script exit %d, want 0:\n%s", code, log)
		}
		set, err := LoadSet(out)
		if err != nil {
			t.Fatalf("LoadSet: %v\n%s", err, log)
		}
		want := map[string]string{
			"rhel-8":  "image unavailable",
			"rhel-9":  "cannot prepare SSH target",
			"rhel-10": "identity check failed",
		}
		if len(set.ByOS) != len(want) {
			t.Fatalf("files for %d OSes, want %d:\n%s", len(set.ByOS), len(want), log)
		}
		for osID, prefix := range want {
			vf := set.ByOS[osID]
			if vf == nil || vf.Status != StatusSkipped || !strings.HasPrefix(vf.SkipReason, prefix) {
				t.Errorf("%s: %+v, want skipped with reason %q", osID, vf, prefix)
			}
		}
		if set.ByOS["rhel-9"].ImageDigest == "" || set.ByOS["rhel-10"].ImageDigest == "" {
			t.Errorf("pulled images must record their digest")
		}
		if !strings.Contains(set.ByOS["rhel-10"].SkipReason, "other-host") {
			t.Errorf("identity reason must name the answering host: %q", set.ByOS["rhel-10"].SkipReason)
		}
		stubLog, _ := os.ReadFile(filepath.Join(tmp, "stub.log"))
		if !regexp.MustCompile(`BASE=redhat/ubi10@sha256:c{64}`).Match(stubLog) {
			t.Errorf("target must be built FROM the digest-pinned image:\n%s", stubLog)
		}

		if code, _ := runScript(out, "rhel-8"); code != 2 {
			t.Errorf("non-empty output directory: exit %d, want 2", code)
		}
		if code, _ := runScript(filepath.Join(tmp, "out2"), "rhel-11"); code != 2 {
			t.Errorf("unknown OS id: exit %d, want 2", code)
		}
	})
}

// @spec verdict-baseline
// @ac AC-11
func TestBaselineMatrixAndMakeTargets(t *testing.T) {
	t.Run("verdict-baseline/AC-11/matrix-and-make", func(t *testing.T) {
		root := repoRoot(t)
		b, err := os.ReadFile(filepath.Join(root, "scripts", "verdict-baseline.sh"))
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, m := range regexp.MustCompile(`(?m)^\s+"([a-z0-9.-]+)\|[^|]+\|(?:dnf|apt)\|[a-z]+\|[0-9.]+"$`).FindAllStringSubmatch(string(b), -1) {
			ids = append(ids, m[1])
		}
		want := strings.Join(Matrix, " ")
		if fixed := strings.Join(matrixIDs, " "); want != fixed {
			t.Fatalf("diff matrix = %q, want the supported 15: %q", want, fixed)
		}
		if got := strings.Join(ids, " "); got != want {
			t.Fatalf("matrix = %q, want %q", got, want)
		}

		needTools(t, "make")
		dry := func(args ...string) (string, error) {
			cmd := exec.Command("make", append([]string{"-s", "-n", "-C", root}, args...)...)
			out, err := cmd.CombinedOutput()
			return string(out), err
		}
		out, err := dry("verdict-baseline", "OUT=o", "COMMIT=c", "PINS=p", "OS=rhel-9")
		if err != nil || !strings.Contains(out, `COMMIT="c" PINS="p" REPIN="" REFRESH="" OS="rhel-9" bash scripts/verdict-baseline.sh "o"`) {
			t.Errorf("verdict-baseline dry run: %v\n%s", err, out)
		}
		out, err = dry("verdict-diff", "OLD=a", "NEW=b", "EXPLAIN=e", "JSON=1")
		if err != nil || !strings.Contains(out, `bin/kensa-verdicts diff -explain "e" -format json  "a" "b"`) {
			t.Errorf("verdict-diff dry run: %v\n%s", err, out)
		}
		cmd := exec.Command("make", "-s", "-C", root, "verdict-diff", "NEW=b")
		if b, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(b), "usage: make verdict-diff") {
			t.Errorf("verdict-diff without OLD must fail with usage: %v\n%s", err, b)
		}
	})
}
