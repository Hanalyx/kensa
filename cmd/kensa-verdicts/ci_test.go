package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Stubs for the committed-pin, two-scanner and CI-leg tests. docker logs
// every call to $STUB_DIR/docker.log; a build fails while
// $STUB_DIR/build-fails holds a positive count, or always when it holds
// "always". Each kensa stub logs its side and reports r2 with the verdict
// baked into it.
const ciDockerStub = `#!/usr/bin/env bash
echo "$*" >>"$STUB_DIR/docker.log"
d="${STUB_DIGEST:-c}"; d="$(printf "%064d" 0 | tr 0 "$d")"
case "$1" in
  pull) exit 0;;
  image) ref="${@: -1}"; repo="${ref%@*}"; repo="${repo%:*}"; echo "${repo}@sha256:$d"; exit 0;;
  build)
    n="$(cat "$STUB_DIR/build-fails" 2>/dev/null || echo 0)"
    if [ "$n" = always ]; then echo "Error: mirror down" >&2; exit 1; fi
    if [ "$n" -gt 0 ]; then echo $((n-1)) >"$STUB_DIR/build-fails"; echo "Error: mirror flaked" >&2; exit 1; fi
    exit 0;;
  run)
    shift
    while [ $# -gt 0 ]; do
      case "$1" in
        --name) printf '%s' "$2" | sed -E 's/^kensa-vb-(.*)-[0-9]+-[0-9]+$/\1/' >"$STUB_DIR/os"; shift;;
        --hostname) printf '%s' "$2" >"$STUB_DIR/host"; echo "$2" >>"$STUB_DIR/hosts.log"; shift;;
      esac
      shift
    done
    exit 0;;
  port) echo "127.0.0.1:49999"; exit 0;;
  rm|rmi) exit 0;;
esac
exit 99
`

const ciKensaStub = `#!/usr/bin/env bash
if [ "$1" = version ]; then v="STUB_VERSION_SIDE"; echo "${!v:-$STUB_VERSION}"; exit 0; fi
echo "SIDE" >>"$STUB_DIR/kensa.log"
out=""
while [ $# -gt 0 ]; do
  case "$1" in -o) out="${2#json:}"; shift;; esac
  shift
done
if [ "SIDE" = head ] && [ -n "${STUB_HEAD_FAIL:-}" ]; then echo "kensa: transport lost" >&2; exit 3; fi
case "$(cat "$STUB_DIR/os")" in
  alma-9) plat='{"Family":"almalinux","Version":"9.4"}';;
  rocky-9) plat='{"Family":"rocky","Version":"9.4"}';;
  *) exit 98;;
esac
echo '{"Outcomes":[{"RuleID":"r1","Status":"pass"},{"RuleID":"r2","Status":"R2"}],"Platform":'"$plat"'}' >"$out"
`

type ciHarness struct {
	t                 *testing.T
	root, tmp, stub   string
	images, verdicts  string
	env               []string
	baseBin, headBin  string
	imagesD           string
	githubSummaryPath string
}

// newCIHarness builds kensa-verdicts and the stubs. The base scanner reports
// r2 as baseR2 and the head scanner as headR2.
func newCIHarness(t *testing.T, baseR2, headR2 string) *ciHarness {
	t.Helper()
	needTools(t, "bash", "git", "tar", "ssh-keygen", "go")
	root := repoRoot(t)
	head, err := exec.Command("git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Skip("no git history to archive")
	}
	tmp := t.TempDir()
	h := &ciHarness{t: t, root: root, tmp: tmp, stub: filepath.Join(tmp, "stub")}
	bin := filepath.Join(tmp, "bin")
	for _, d := range []string{h.stub, bin} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeExec(t, filepath.Join(bin, "docker"), ciDockerStub)
	writeExec(t, filepath.Join(bin, "ssh"), gateSSHStub)
	h.baseBin = filepath.Join(tmp, "kensa-base")
	h.headBin = filepath.Join(tmp, "kensa-head")
	writeExec(t, h.baseBin, strings.NewReplacer("SIDE", "base", "R2", baseR2).Replace(ciKensaStub))
	writeExec(t, h.headBin, strings.NewReplacer("SIDE", "head", "R2", headR2).Replace(ciKensaStub))
	h.verdicts = filepath.Join(tmp, "kensa-verdicts")
	if out, err := exec.Command("go", "build", "-o", h.verdicts, ".").CombinedOutput(); err != nil {
		t.Fatalf("build kensa-verdicts: %v\n%s", err, out)
	}
	h.images = stubImages(t, tmp, 'c')
	h.imagesD = stubImages(t, tmp, 'd')
	h.githubSummaryPath = filepath.Join(tmp, "step-summary.md")
	sha := strings.TrimSpace(string(head))
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "KENSA_CONFIG_DIR=") && !strings.HasPrefix(kv, "XDG_CONFIG_HOME=") &&
			!strings.HasPrefix(kv, "GITHUB_STEP_SUMMARY=") && !strings.HasPrefix(kv, "VB_") {
			h.env = append(h.env, kv)
		}
	}
	h.env = append(h.env,
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"STUB_DIR="+h.stub,
		"STUB_VERSION=kensa 0.14.0+g"+sha[:12]+" (kensa)",
		"VB_KENSA_BIN="+h.headBin,
		"VB_VERDICTS_BIN="+h.verdicts,
		"VB_SSH_TRIES=2",
		"VB_RETRY_SLEEP=0",
		"COMMIT=HEAD",
		"IMAGES="+h.images,
	)
	return h
}

func (h *ciHarness) exec(script string, args []string, extra ...string) (int, string) {
	h.t.Helper()
	cmd := exec.Command("bash", append([]string{filepath.Join(h.root, "scripts", script)}, args...)...)
	cmd.Env = append(append([]string{}, h.env...), extra...)
	b, err := cmd.CombinedOutput()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(b)
		}
		h.t.Fatalf("run %s: %v", script, err)
	}
	return 0, string(b)
}

func (h *ciHarness) stubLog(name string) string {
	b, _ := os.ReadFile(filepath.Join(h.stub, name))
	return string(b)
}

func (h *ciHarness) reset() {
	for _, n := range []string{"docker.log", "kensa.log", "hosts.log", "build-fails"} {
		_ = os.Remove(filepath.Join(h.stub, n))
	}
}

func countLines(s, prefix string) int {
	n := 0
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

func loadOne(t *testing.T, dir, osID string) *VerdictFile {
	t.Helper()
	s, err := LoadSet(dir)
	if err != nil {
		t.Fatalf("LoadSet %s: %v", dir, err)
	}
	vf := s.ByOS[osID]
	if vf == nil {
		t.Fatalf("%s has no %s", dir, osID)
	}
	return vf
}

// @spec verdict-baseline
// @ac AC-20
func TestCommittedImagePins(t *testing.T) {
	t.Run("verdict-baseline/AC-20/committed-file-matches-matrix", func(t *testing.T) {
		root := repoRoot(t)
		script, err := os.ReadFile(filepath.Join(root, "scripts", "verdict-baseline.sh"))
		if err != nil {
			t.Fatal(err)
		}
		tags := map[string]string{}
		for _, m := range regexp.MustCompile(`(?m)^\s+"([a-z0-9.-]+)\|([^|]+)\|(?:dnf|apt)\|`).FindAllStringSubmatch(string(script), -1) {
			tags[m[1]] = m[2]
		}
		f, err := os.Open(filepath.Join(root, "scripts", "verdict-images.txt"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		var ids []string
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
				continue
			}
			if len(fields) != 3 {
				t.Fatalf("line %q: want id, tag and digest", sc.Text())
			}
			ids = append(ids, fields[0])
			if tags[fields[0]] != fields[1] {
				t.Errorf("%s: tag %s, the script's matrix scans %q", fields[0], fields[1], tags[fields[0]])
			}
			if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(fields[2]) {
				t.Errorf("%s: digest %q is not sha256:<64 hex>", fields[0], fields[2])
			}
		}
		if got, want := strings.Join(ids, " "), strings.Join(Matrix, " "); got != want {
			t.Fatalf("pinned ids = %q, want the matrix in order %q", got, want)
		}
	})

	h := newCIHarness(t, "pass", "pass")

	t.Run("verdict-baseline/AC-20/pulls-by-committed-digest", func(t *testing.T) {
		h.reset()
		out := filepath.Join(h.tmp, "match")
		if code, log := h.exec("verdict-baseline.sh", []string{out}, "OS=alma-9"); code != 0 {
			t.Fatalf("exit %d:\n%s", code, log)
		}
		vf := loadOne(t, out, "alma-9")
		if vf.Status != StatusScanned || vf.ImageDigest != gateDigest("c") {
			t.Fatalf("alma-9 status %s digest %s, want scanned at the pin", vf.Status, vf.ImageDigest)
		}
		if !strings.Contains(h.stubLog("docker.log"), "pull -q almalinux@"+gateDigest("c")) {
			t.Fatalf("not pulled by digest:\n%s", h.stubLog("docker.log"))
		}
	})

	t.Run("verdict-baseline/AC-20/different-pulled-digest-skips", func(t *testing.T) {
		h.reset()
		out := filepath.Join(h.tmp, "mismatch")
		if code, log := h.exec("verdict-baseline.sh", []string{out}, "OS=alma-9", "IMAGES="+h.imagesD); code != 0 {
			t.Fatalf("exit %d:\n%s", code, log)
		}
		vf := loadOne(t, out, "alma-9")
		if vf.Status != StatusSkipped || !strings.Contains(vf.SkipReason, "differs from pin") {
			t.Fatalf("alma-9 status %s reason %q, want a skip naming the pin", vf.Status, vf.SkipReason)
		}
	})

	t.Run("verdict-baseline/AC-20/refresh-resolves-the-tag", func(t *testing.T) {
		h.reset()
		out := filepath.Join(h.tmp, "refresh")
		code, log := h.exec("verdict-baseline.sh", []string{out}, "OS=alma-9", "REFRESH=1", "IMAGES=/nonexistent")
		if code != 0 {
			t.Fatalf("exit %d:\n%s", code, log)
		}
		if vf := loadOne(t, out, "alma-9"); vf.Status != StatusScanned {
			t.Fatalf("alma-9 %s, want scanned", vf.Status)
		}
		if !strings.Contains(h.stubLog("docker.log"), "pull -q almalinux:9") {
			t.Fatalf("REFRESH did not pull the tag:\n%s", h.stubLog("docker.log"))
		}
	})

	t.Run("verdict-baseline/AC-20/malformed-file-stops-before-pull", func(t *testing.T) {
		good, err := os.ReadFile(h.images)
		if err != nil {
			t.Fatal(err)
		}
		almaLine := regexp.MustCompile(`(?m)^alma-9 .*$`)
		cases := map[string]string{
			"missing":    regexp.MustCompile(`(?m)^alma-10 .*\n`).ReplaceAllString(string(good), ""),
			"repeated":   string(good) + almaLine.FindString(string(good)) + "\n",
			"unknown":    string(good) + "debian-12 debian:12 " + gateDigest("c") + "\n",
			"wrong-tag":  almaLine.ReplaceAllString(string(good), "alma-9 almalinux:latest "+gateDigest("c")),
			"bad-digest": almaLine.ReplaceAllString(string(good), "alma-9 almalinux:9 sha256:abc"),
			"extra":      almaLine.ReplaceAllString(string(good), "alma-9 almalinux:9 "+gateDigest("c")+" extra"),
		}
		for name, body := range cases {
			h.reset()
			p := filepath.Join(h.tmp, "images-"+name+".txt")
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			code, log := h.exec("verdict-baseline.sh", []string{filepath.Join(h.tmp, "bad-"+name)}, "OS=alma-9", "IMAGES="+p)
			if code != 2 {
				t.Errorf("%s: exit %d, want 2:\n%s", name, code, log)
			}
			if h.stubLog("docker.log") != "" {
				t.Errorf("%s: docker was called before the refusal:\n%s", name, h.stubLog("docker.log"))
			}
		}
	})

	t.Run("verdict-baseline/AC-20/refresh-misuse-refused", func(t *testing.T) {
		pins := filepath.Join(h.tmp, "match")
		for i, extra := range [][]string{
			{"REFRESH=yes"},
			{"REFRESH=1", "PINS=" + pins},
			{"REFRESH=1", "BASE=HEAD"},
		} {
			code, log := h.exec("verdict-baseline.sh", append([]string{filepath.Join(h.tmp, fmt.Sprintf("misuse-%d", i))}, "OS=alma-9"), extra...)
			if code != 2 {
				t.Errorf("%v: exit %d, want 2:\n%s", extra, code, log)
			}
		}
	})
}

// @spec verdict-baseline
// @ac AC-21
func TestBaselineTwoScanners(t *testing.T) {
	h := newCIHarness(t, "pass", "fail")
	two := []string{"BASE=HEAD", "VB_BASE_KENSA_BIN=" + h.baseBin}

	t.Run("verdict-baseline/AC-21/one-build-two-fresh-containers", func(t *testing.T) {
		h.reset()
		out := filepath.Join(h.tmp, "two")
		if code, log := h.exec("verdict-baseline.sh", []string{out}, append(two, "OS=alma-9")...); code != 0 {
			t.Fatalf("exit %d:\n%s", code, log)
		}
		base, head := loadOne(t, filepath.Join(out, "base"), "alma-9"), loadOne(t, filepath.Join(out, "head"), "alma-9")
		if base.Status != StatusScanned || head.Status != StatusScanned {
			t.Fatalf("statuses %s/%s, want scanned on both sides", base.Status, head.Status)
		}
		verdictOf := func(vf *VerdictFile) string {
			for _, v := range vf.Verdicts {
				if v.RuleID == "r2" {
					return v.Verdict
				}
			}
			return ""
		}
		if verdictOf(base) != "pass" || verdictOf(head) != "fail" {
			t.Fatalf("r2 base %q head %q: each side must use its own scanner", verdictOf(base), verdictOf(head))
		}
		dl := h.stubLog("docker.log")
		if b, r := countLines(dl, "build "), countLines(dl, "run "); b != 1 || r != 2 {
			t.Fatalf("docker build %d run %d, want 1 and 2:\n%s", b, r, dl)
		}
		hosts := strings.Fields(h.stubLog("hosts.log"))
		if len(hosts) != 2 || hosts[0] == hosts[1] {
			t.Fatalf("hostnames %v, want two distinct", hosts)
		}
		if got := strings.Fields(h.stubLog("kensa.log")); strings.Join(got, " ") != "base head" {
			t.Fatalf("scan order %v, want base then head", got)
		}
	})

	t.Run("verdict-baseline/AC-21/build-retried", func(t *testing.T) {
		h.reset()
		if err := os.WriteFile(filepath.Join(h.stub, "build-fails"), []byte("2"), 0o644); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(h.tmp, "flaky")
		if code, log := h.exec("verdict-baseline.sh", []string{out}, append(two, "OS=alma-9", "VB_BUILD_TRIES=3")...); code != 0 {
			t.Fatalf("exit %d:\n%s", code, log)
		}
		if n := countLines(h.stubLog("docker.log"), "build "); n != 3 {
			t.Fatalf("docker build ran %d times, want 3", n)
		}
		for _, side := range []string{"base", "head"} {
			if vf := loadOne(t, filepath.Join(out, side), "alma-9"); vf.Status != StatusScanned {
				t.Fatalf("%s: %s, want scanned after the retry", side, vf.Status)
			}
		}
	})

	t.Run("verdict-baseline/AC-21/broken-build-skips-both-sides", func(t *testing.T) {
		h.reset()
		if err := os.WriteFile(filepath.Join(h.stub, "build-fails"), []byte("always"), 0o644); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(h.tmp, "broken")
		if code, log := h.exec("verdict-baseline.sh", []string{out}, append(two, "OS=alma-9", "VB_BUILD_TRIES=3")...); code != 0 {
			t.Fatalf("exit %d:\n%s", code, log)
		}
		if n := countLines(h.stubLog("docker.log"), "build "); n != 3 {
			t.Fatalf("docker build ran %d times, want 3", n)
		}
		for _, side := range []string{"base", "head"} {
			vf := loadOne(t, filepath.Join(out, side), "alma-9")
			if vf.Status != StatusSkipped || !strings.HasPrefix(vf.SkipReason, "cannot prepare SSH target") {
				t.Fatalf("%s: %s %q, want a build skip", side, vf.Status, vf.SkipReason)
			}
		}
	})

	t.Run("verdict-baseline/AC-21/scan-never-retried", func(t *testing.T) {
		h.reset()
		out := filepath.Join(h.tmp, "scanfail")
		if code, log := h.exec("verdict-baseline.sh", []string{out}, append(two, "OS=rocky-9", "VB_BUILD_TRIES=3", "STUB_HEAD_FAIL=1")...); code != 0 {
			t.Fatalf("exit %d:\n%s", code, log)
		}
		if n := countLines(h.stubLog("kensa.log"), "head"); n != 1 {
			t.Fatalf("head scanner ran %d times, want 1", n)
		}
		vf := loadOne(t, filepath.Join(out, "head"), "rocky-9")
		if vf.Status != StatusSkipped || !strings.HasPrefix(vf.SkipReason, "kensa check exited 3") {
			t.Fatalf("head rocky-9: %s %q, want the scan failure", vf.Status, vf.SkipReason)
		}
	})
}

// classify runs the classifier over paths.
func classify(t *testing.T, paths ...string) string {
	t.Helper()
	cmd := exec.Command("bash", filepath.Join(repoRoot(t), "scripts", "verdict-ci-paths.sh"), "classify")
	cmd.Stdin = strings.NewReader(strings.Join(paths, "\n"))
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("classify %v: %v", paths, err)
	}
	return strings.TrimSpace(string(b))
}

// @spec verdict-diff-ci
// @ac AC-01
func TestVerdictCIPathClassifier(t *testing.T) {
	needTools(t, "bash")
	t.Run("verdict-diff-ci/AC-01/skip-list-only", func(t *testing.T) {
		skip := []string{"docs/guide/01-install.md", "specs/x.spec.yaml", "man/kensa.1", ".workflow/a",
			".github/workflows/release.yml", ".github/dependabot.yml", "README.md",
			"internal/check/x_test.go", "internal/check/testdata/a.json", "testdata/b"}
		if got := classify(t, skip...); got != "false" {
			t.Fatalf("skip-list-only change: %s, want false", got)
		}
		for _, p := range skip {
			if got := classify(t, p); got != "false" {
				t.Errorf("%s alone: %s, want false", p, got)
			}
		}
	})
	t.Run("verdict-diff-ci/AC-01/anything-else-scans", func(t *testing.T) {
		for _, p := range []string{".github/workflows/ci.yml", "internal/check/x.go", "rules/os/a.yml",
			"scripts/verdict-baseline.sh", "Makefile", "go.mod", "unknown/path",
			"rules/access-control/testdata/x.yml", "rules/README.md", "rules/x_test.go"} {
			if got := classify(t, p); got != "true" {
				t.Errorf("%s: %s, want true", p, got)
			}
		}
		if got := classify(t, "docs/a.md", "internal/check/x.go"); got != "true" {
			t.Errorf("mixed change: %s, want true", got)
		}
		if got := classify(t); got != "true" {
			t.Errorf("empty change: %s, want true", got)
		}
	})
	t.Run("verdict-diff-ci/AC-01/no-embedded-file-on-the-skip-list", func(t *testing.T) {
		root := repoRoot(t)
		embed := regexp.MustCompile(`^//go:embed\s+(.+)$`)
		var checked int
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case ".git", "node_modules", ".golangci-cache", ".tools", "bin":
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, line := range strings.Split(string(b), "\n") {
				m := embed.FindStringSubmatch(strings.TrimSpace(line))
				if m == nil {
					continue
				}
				for _, pat := range strings.Fields(m[1]) {
					matches, _ := filepath.Glob(filepath.Join(filepath.Dir(p), pat))
					for _, f := range matches {
						rel, _ := filepath.Rel(root, f)
						checked++
						if classify(t, filepath.ToSlash(rel)) != "true" {
							t.Errorf("%s embeds %s, which the skip list covers", p, rel)
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if checked == 0 {
			t.Fatal("found no embedded file; the walk is vacuous")
		}
	})
}

// gitRepo makes a throwaway repository with deterministic identity and no
// user or system configuration.
type gitRepo struct {
	t   *testing.T
	dir string
	env []string
}

func newGitRepo(t *testing.T) *gitRepo {
	t.Helper()
	g := &gitRepo{t: t, dir: t.TempDir()}
	g.env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
	g.git("init", "-q", "-b", "main")
	return g
}

func (g *gitRepo) git(args ...string) string {
	g.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir, cmd.Env = g.dir, g.env
	b, err := cmd.CombinedOutput()
	if err != nil {
		g.t.Fatalf("git %v: %v\n%s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

func (g *gitRepo) write(rel, body string) {
	g.t.Helper()
	p := filepath.Join(g.dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		g.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		g.t.Fatal(err)
	}
}

func (g *gitRepo) commit() string {
	g.git("add", "-A")
	g.git("commit", "-q", "--no-verify", "-m", "x")
	return g.git("rev-parse", "HEAD")
}

func (g *gitRepo) commitMsg(msg string) string {
	g.git("add", "-A")
	g.git("commit", "-q", "--no-verify", "--allow-empty", "-m", msg)
	return g.git("rev-parse", "HEAD")
}

// @spec verdict-diff-ci
// @ac AC-02
func TestVerdictCITrailers(t *testing.T) {
	h := newCIHarness(t, "pass", "fail")
	g := newGitRepo(t)
	g.write("keep", "x")
	root := g.commitMsg("root")
	// A trailer already on the base's history.
	base := g.commitMsg("old change\n\nVerdict-change: r2 alma-9 pass->fail")

	leg := func(name, from, head string) (int, string) {
		t.Helper()
		out := filepath.Join(h.tmp, "trailers-"+name)
		code, log := h.exec("verdict-ci-leg.sh", []string{"alma-9", out}, "VERDICT_SUBJECT="+g.dir,
			"BASE="+from, "COMMIT="+head, "VB_BASE_KENSA_BIN="+h.baseBin,
			"STUB_VERSION_base=kensa 0.14.0+g"+from[:12], "STUB_VERSION_head=kensa 0.14.0+g"+head[:12])
		if txt, err := os.ReadFile(filepath.Join(out, "report.txt")); err == nil {
			log += string(txt)
		}
		return code, log
	}

	t.Run("verdict-diff-ci/AC-02/base-history-trailer-does-not-count", func(t *testing.T) {
		g.git("checkout", "-q", "-B", "pr1", base)
		head := g.commitMsg("unrelated work")
		if code, log := leg("old", base, head); code != 1 || !strings.Contains(log, "[UNEXPLAINED] r2") {
			t.Fatalf("exit %d, want 1:\n%s", code, log)
		}
	})
	t.Run("verdict-diff-ci/AC-02/pr-commit-trailer-explains", func(t *testing.T) {
		g.git("checkout", "-q", "-B", "pr2", base)
		g.commitMsg("tighten r2\n\nThe reason.\n\nVerdict-change: r2 alma-9 pass->fail\nSigned-off-by: t <t@example.invalid>")
		head := g.commitMsg("follow-up")
		code, log := leg("new", base, head)
		if code != 0 || !strings.Contains(log, "[explained] r2: pass -> fail: ") || !strings.Contains(log, " tighten r2") {
			t.Fatalf("exit %d, want 0 naming the commit:\n%s", code, log)
		}
	})
	t.Run("verdict-diff-ci/AC-02/refused-trailers", func(t *testing.T) {
		for name, msg := range map[string]string{
			"malformed":       "x\n\nVerdict-change: r2 alma-9 pass to fail",
			"unknown-os":      "x\n\nVerdict-change: r2 plan9 pass->fail",
			"outside-trailer": "x\n\nVerdict-change: r2 alma-9 pass->fail\n\nMore prose after it.",
		} {
			g.git("checkout", "-q", "-B", "bad-"+name, base)
			head := g.commitMsg(msg)
			if code, log := leg(name, base, head); code != 2 {
				t.Errorf("%s: exit %d, want 2:\n%s", name, code, log)
			}
		}
	})
	t.Run("verdict-diff-ci/AC-02/base-must-be-an-ancestor", func(t *testing.T) {
		g.git("checkout", "-q", "-B", "side", root)
		head := g.commitMsg("side")
		if code, log := leg("side", base, head); code != 2 || !strings.Contains(log, "not an ancestor") {
			t.Fatalf("exit %d, want 2:\n%s", code, log)
		}
	})
}

// workflow reads .github/workflows/ci.yml as generic YAML.
func workflow(t *testing.T) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var wf map[string]any
	if err := yaml.Unmarshal(b, &wf); err != nil {
		t.Fatal(err)
	}
	return wf
}

func job(t *testing.T, wf map[string]any, name string) map[string]any {
	t.Helper()
	j, ok := wf["jobs"].(map[string]any)[name].(map[string]any)
	if !ok {
		t.Fatalf("ci.yml has no job %s", name)
	}
	return j
}

func steps(j map[string]any) []map[string]any {
	var out []map[string]any
	for _, s := range j["steps"].([]any) {
		out = append(out, s.(map[string]any))
	}
	return out
}

// jobCancelled is the result GitHub Actions reports for a job stopped early.
const jobCancelled = "cancelled" //nolint:misspell // GitHub's spelling of the job result

// @spec verdict-diff-ci
// @ac AC-03
func TestVerdictGateDecision(t *testing.T) {
	needTools(t, "bash")
	gate := steps(job(t, workflow(t), "verdict-gate"))
	if len(gate) != 1 || gate[0]["name"] != "Decide" {
		t.Fatalf("verdict-gate steps = %v, want the single Decide step", gate)
	}
	script := filepath.Join(t.TempDir(), "decide.sh")
	if err := os.WriteFile(script, []byte(gate[0]["run"].(string)), 0o644); err != nil {
		t.Fatal(err)
	}
	allLegs := ""
	for _, id := range Matrix {
		allLegs += "os=" + id + " "
	}
	run := func(event, changes, scan, scanResult string, stars ...string) (int, string) {
		st := allLegs
		if len(stars) > 0 {
			st = stars[0]
		}
		summary := filepath.Join(t.TempDir(), "summary.md")
		// GitHub runs a run: body with bash -e.
		cmd := exec.Command("bash", "-e", script)
		cmd.Env = append(os.Environ(), "EVENT="+event, "CHANGES_RESULT="+changes, "SCAN="+scan,
			"SCAN_RESULT="+scanResult, "STARS="+st, "GITHUB_STEP_SUMMARY="+summary)
		err := cmd.Run()
		b, _ := os.ReadFile(summary)
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				return ee.ExitCode(), string(b)
			}
			t.Fatal(err)
		}
		return 0, string(b)
	}

	t.Run("verdict-diff-ci/AC-03/every-combination", func(t *testing.T) {
		results := []string{"success", "failure", jobCancelled, "skipped"}
		n := 0
		for _, event := range []string{"pull_request", "push", "schedule", "workflow_dispatch"} {
			for _, changes := range results {
				for _, scan := range []string{"true", "false", ""} {
					for _, scanResult := range results {
						n++
						pass := event != "pull_request" ||
							(changes == "success" && (scan == "false" || (scan == "true" && scanResult == "success")))
						want, word := 1, "fail"
						if pass {
							want, word = 0, "pass"
						}
						code, summary := run(event, changes, scan, scanResult)
						if code != want || !strings.Contains(summary, "Verdict diff (15 OS): "+word) {
							t.Errorf("%s/%s/%q/%s: exit %d, summary %q; want %d (%s)",
								event, changes, scan, scanResult, code, summary, want, word)
						}
					}
				}
			}
		}
		if n != 192 {
			t.Fatalf("enumerated %d combinations, want 192", n)
		}
	})
	t.Run("verdict-diff-ci/AC-03/star-entries-aggregate-across-legs", func(t *testing.T) {
		k1, k2 := strings.Repeat("a", 12), strings.Repeat("b", 12)
		fourteen := strings.Replace(allLegs, "os=rhel-8 ", "", 1)
		for _, c := range []struct {
			name, stars string
			want        int
		}{
			{"used on one leg", allLegs + k1 + "=0 " + k1 + "=1 " + k1 + "=0", 0},
			{"two entries both used", allLegs + k1 + "=1 " + k2 + "=0 " + k2 + "=1", 0},
			{"used on no leg", allLegs + k1 + "=0 " + k1 + "=0", 1},
			{"one of two unused", allLegs + k1 + "=1 " + k2 + "=0", 1},
			{"a leg did not report", fourteen + k1 + "=1", 1},
			{"a leg reported twice", fourteen + "os=rhel-9 " + k1 + "=1", 1},
			{"no reports", "", 1},
			{"malformed key", allLegs + "zz=1", 1},
			{"malformed token", allLegs + "*", 1},
			{"malformed os", allLegs + "os=Bad!", 1},
		} {
			if code, summary := run("pull_request", "success", "true", "success", c.stars); code != c.want {
				t.Errorf("%s: exit %d, want %d: %s", c.name, code, c.want, summary)
			}
		}
	})
	t.Run("verdict-diff-ci/AC-03/a-leg-that-did-not-succeed-fails", func(t *testing.T) {
		for _, r := range []string{"failure", jobCancelled, "skipped"} {
			if code, _ := run("pull_request", "success", "true", r); code != 1 {
				t.Errorf("scan result %s: exit %d, want 1", r, code)
			}
		}
	})
}

type legResult struct {
	code    int
	log     string
	out     string
	summary string
}

func (h *ciHarness) leg(name string, extra ...string) legResult {
	h.t.Helper()
	out := filepath.Join(h.tmp, "leg-"+name)
	summary := filepath.Join(h.tmp, "summary-"+name+".md")
	env := append([]string{"BASE=HEAD", "VB_BASE_KENSA_BIN=" + h.baseBin, "GITHUB_STEP_SUMMARY=" + summary}, extra...)
	code, log := h.exec("verdict-ci-leg.sh", []string{"alma-9", out}, env...)
	b, _ := os.ReadFile(summary)
	return legResult{code: code, log: log, out: out, summary: string(b)}
}

// trailerSHA is the commit the leg tests' trailers claim to come from.
var trailerSHA = strings.Repeat("ab", 20)

// trailers writes a trailers file, one line per value, all from trailerSHA
// with the given subject.
func (h *ciHarness) trailers(name, subject string, values ...string) string {
	h.t.Helper()
	var b strings.Builder
	for _, v := range values {
		b.WriteString(trailerSHA + "\t" + subject + "\t" + v + "\n")
	}
	p := filepath.Join(h.tmp, name+".trailers")
	if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
		h.t.Fatal(err)
	}
	return p
}

// trailerKey is the content key of a trailer written by h.trailers.
func trailerKey(osID, rule, from, to, subject string) string {
	return Explanation{OS: osID, RuleID: rule, From: from, To: to, Reason: trailerSHA[:12] + " " + subject}.Key()
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// @spec verdict-diff-ci
// @ac AC-04
func TestVerdictCILeg(t *testing.T) {
	h := newCIHarness(t, "pass", "fail")
	const covering = "r2 alma-9 pass->fail"

	t.Run("verdict-diff-ci/AC-04/planted-change-fails", func(t *testing.T) {
		r := h.leg("planted", "VB_TRAILERS=")
		if r.code != 1 {
			t.Fatalf("exit %d, want 1:\n%s", r.code, r.log)
		}
		if !strings.Contains(r.summary, "### Verdict diff: alma-9: FAIL") {
			t.Fatalf("summary:\n%s", r.summary)
		}
		if txt := readFile(t, filepath.Join(r.out, "report.txt")); !strings.Contains(txt, "[UNEXPLAINED] r2: pass -> fail") {
			t.Fatalf("report.txt:\n%s", txt)
		}
		for _, f := range []string{"report.json", "report.txt", "summary.md", "baseline.log",
			"sets/base/alma-9.json", "sets/head/alma-9.json"} {
			if _, err := os.Stat(filepath.Join(r.out, f)); err != nil {
				t.Errorf("output lacks %s: %v", f, err)
			}
		}
		var rep map[string]any
		if err := json.Unmarshal([]byte(readFile(t, filepath.Join(r.out, "report.json"))), &rep); err != nil || rep["os"] != "alma-9" {
			t.Fatalf("report.json: %v %v", err, rep["os"])
		}
	})

	t.Run("verdict-diff-ci/AC-04/explained-change-passes", func(t *testing.T) {
		p := h.trailers("covering", "planted", covering)
		r := h.leg("explained", "VB_TRAILERS="+p)
		if r.code != 0 || !strings.Contains(r.summary, "alma-9: PASS") {
			t.Fatalf("exit %d, summary:\n%s\n%s", r.code, r.summary, r.log)
		}
		if !strings.Contains(r.summary, "Verdict-change trailers in this pull request: 1.") ||
			!strings.Contains(r.summary, "[explained] r2: pass -> fail: "+trailerSHA[:12]+" planted") {
			t.Fatalf("summary does not show the trailer's commit:\n%s", r.summary)
		}
	})

	t.Run("verdict-diff-ci/AC-04/unused-entry-for-this-os-fails", func(t *testing.T) {
		p := h.trailers("stale", "stale", covering, "r9 alma-9 pass->fail")
		if r := h.leg("unused-exact", "VB_TRAILERS="+p); r.code != 1 {
			t.Fatalf("exit %d, want 1:\n%s", r.code, r.log)
		}
	})

	t.Run("verdict-diff-ci/AC-04/unused-star-entry-warns", func(t *testing.T) {
		p := h.trailers("star", "elsewhere", covering, "r9 * pass->fail")
		r := h.leg("unused-star", "VB_TRAILERS="+p)
		if r.code != 0 {
			t.Fatalf("exit %d, want 0:\n%s", r.code, r.log)
		}
		if txt := readFile(t, filepath.Join(r.out, "report.txt")); !strings.Contains(txt, "fails in CI unless another OS uses it") {
			t.Fatalf("report.txt lacks the warning:\n%s", txt)
		}
		if got, want := strings.TrimSpace(readFile(t, filepath.Join(r.out, "stars.txt"))), "os=alma-9 "+trailerKey("*", "r9", "pass", "fail", "elsewhere")+"=0"; got != want {
			t.Fatalf("stars.txt = %q, want %q", got, want)
		}
		used := h.trailers("star-used", "everywhere", "r2 * pass->fail")
		r = h.leg("used-star", "VB_TRAILERS="+used, "GITHUB_OUTPUT="+filepath.Join(h.tmp, "gh-output"))
		key := trailerKey("*", "r2", "pass", "fail", "everywhere")
		if r.code != 0 || !strings.Contains(readFile(t, filepath.Join(h.tmp, "gh-output")), "stars_alma-9=os=alma-9 "+key+"=1\n") {
			t.Fatalf("exit %d, GITHUB_OUTPUT %q; want 0 and the used key", r.code, readFile(t, filepath.Join(h.tmp, "gh-output")))
		}
	})

	t.Run("verdict-diff-ci/AC-04/unscanned-side-is-an-error", func(t *testing.T) {
		p := h.trailers("covering2", "planted", covering)
		r := h.leg("unscanned", "VB_TRAILERS="+p, "STUB_HEAD_FAIL=1")
		if r.code != 2 || !strings.Contains(r.summary, "alma-9: ERROR") {
			t.Fatalf("exit %d, summary:\n%s\n%s", r.code, r.summary, r.log)
		}
		if txt := readFile(t, filepath.Join(r.out, "report.txt")); !strings.Contains(txt, "kensa check exited 3") {
			t.Fatalf("report.txt does not name the failed scan:\n%s", txt)
		}
	})

	t.Run("verdict-diff-ci/AC-04/summary-capped", func(t *testing.T) {
		r := h.leg("capped", "VB_TRAILERS=", "VB_SUMMARY_MAX=200")
		if r.code != 1 {
			t.Fatalf("exit %d, want 1:\n%s", r.code, r.log)
		}
		note := `Run the leg locally for the full report (CONTRIBUTING.md, "Verdict changes").`
		idx := strings.Index(r.summary, "\n```\n\nSummary cut at 200 of ")
		if idx != 200 || !strings.HasSuffix(strings.TrimSpace(r.summary), note) {
			t.Fatalf("job summary not cut at 200 bytes with the note (cut at %d):\n%s", idx, r.summary)
		}
		if full := readFile(t, filepath.Join(r.out, "summary.md")); len(full) <= 200 || strings.Contains(full, "Summary cut") {
			t.Fatalf("summary.md must stay whole (%d bytes)", len(full))
		}
	})
}

// @spec verdict-diff-ci
// @ac AC-05
func TestVerdictCIWorkflowContract(t *testing.T) {
	wf := workflow(t)
	t.Run("verdict-diff-ci/AC-05/jobs", func(t *testing.T) {
		on := wf["on"].(map[string]any)
		for trig, v := range on {
			if m, ok := v.(map[string]any); ok {
				for _, k := range []string{"paths", "paths-ignore"} {
					if _, has := m[k]; has {
						t.Errorf("trigger %s has a %s filter; a skipped workflow leaves required checks pending", trig, k)
					}
				}
			}
		}

		changes := job(t, wf, "verdict-changes")
		if changes["if"] != "github.event_name == 'pull_request'" || changes["outputs"].(map[string]any)["scan"] == nil {
			t.Errorf("verdict-changes: if %v outputs %v", changes["if"], changes["outputs"])
		}

		scan := job(t, wf, "verdict-scan")
		if scan["needs"] != "verdict-changes" || scan["if"] != "needs.verdict-changes.outputs.scan == 'true'" || scan["timeout-minutes"] != 25 {
			t.Errorf("verdict-scan: needs %v if %v timeout %v", scan["needs"], scan["if"], scan["timeout-minutes"])
		}
		strategy := scan["strategy"].(map[string]any)
		var legs []string
		for _, o := range strategy["matrix"].(map[string]any)["os"].([]any) {
			legs = append(legs, o.(string))
		}
		if strategy["fail-fast"] != false || strings.Join(legs, " ") != strings.Join(Matrix, " ") {
			t.Errorf("verdict-scan: fail-fast %v, matrix %v; want false and %v", strategy["fail-fast"], legs, Matrix)
		}
		var sawLeg, fullDepth bool
		for _, s := range steps(scan) {
			if run, _ := s["run"].(string); strings.Contains(run, "verdict-ci-leg.sh") {
				sawLeg = s["id"] == "leg" && s["env"].(map[string]any)["OSID"] == "${{ matrix.os }}" &&
					run == `VERDICT_SUBJECT="$GITHUB_WORKSPACE" bash "$VERDICT_TOOLS/scripts/verdict-ci-leg.sh" "$OSID" "$RUNNER_TEMP/verdicts"`
			}
			if uses, _ := s["uses"].(string); strings.HasPrefix(uses, "actions/checkout@") {
				with, _ := s["with"].(map[string]any)
				fullDepth = with["fetch-depth"] == 0
			}
		}
		if !sawLeg || !fullDepth {
			t.Errorf("verdict-scan: leg step wired through env %v, checkout fetch-depth 0 %v", sawLeg, fullDepth)
		}
		for _, name := range []string{"verdict-changes", "verdict-scan", "verdict-gate"} {
			for _, s := range steps(job(t, wf, name)) {
				if uses, _ := s["uses"].(string); strings.HasPrefix(uses, "actions/upload-artifact@") {
					t.Errorf("%s uploads an artifact; verdict results stay in the job summary", name)
				}
			}
		}
		outs, _ := scan["outputs"].(map[string]any)
		if len(outs) != len(Matrix) {
			t.Errorf("verdict-scan outputs %v, want one per OS", outs)
		}
		for _, id := range Matrix {
			k := "stars_" + strings.ReplaceAll(id, ".", "_")
			if outs[k] != "${{ steps.leg.outputs."+k+" }}" {
				t.Errorf("verdict-scan output %s = %v", k, outs[k])
			}
		}

		// Both jobs that run verdict tooling take it from a worktree of the
		// base, falling back to the tree under test only when the base has
		// none, and only call it through $VERDICT_TOOLS.
		for _, name := range []string{"verdict-changes", "verdict-scan"} {
			var prep int
			for _, s := range steps(job(t, wf, name)) {
				run, _ := s["run"].(string)
				if s["name"] == "Use the base commit's measuring tools" {
					prep++
					for _, want := range []string{`git worktree add --detach "$tools" HEAD^1`,
						`[ ! -f "$tools/scripts/verdict-ci-leg.sh" ] || [ ! -f "$tools/scripts/verdict-ci-paths.sh" ]`,
						"::warning title=Verdict tools from the tree under test::", `>>"$GITHUB_STEP_SUMMARY"`,
						`echo "VERDICT_TOOLS=$tools" >>"$GITHUB_ENV"`} {
						if !strings.Contains(run, want) {
							t.Errorf("%s tools step lacks %q", name, want)
						}
					}
					continue
				}
				for _, m := range regexp.MustCompile(`\S*scripts/verdict-ci-\S+`).FindAllString(run, -1) {
					if !strings.HasPrefix(m, `"$VERDICT_TOOLS/scripts/`) {
						t.Errorf("%s calls %s outside $VERDICT_TOOLS", name, m)
					}
				}
			}
			if prep != 1 {
				t.Errorf("%s has %d base-tools steps, want 1", name, prep)
			}
		}

		gate := job(t, wf, "verdict-gate")
		needs, _ := gate["needs"].([]any)
		if gate["name"] != "Verdict diff (15 OS)" || gate["if"] != "always()" || len(needs) != 2 ||
			needs[0] != "verdict-changes" || needs[1] != "verdict-scan" {
			t.Errorf("verdict-gate: name %v if %v needs %v", gate["name"], gate["if"], needs)
		}
		env := steps(gate)[0]["env"].(map[string]any)
		wantEnv := map[string]string{
			"EVENT":          "${{ github.event_name }}",
			"CHANGES_RESULT": "${{ needs.verdict-changes.result }}",
			"SCAN":           "${{ needs.verdict-changes.outputs.scan }}",
			"SCAN_RESULT":    "${{ needs.verdict-scan.result }}",
			"STARS":          "${{ join(needs.verdict-scan.outputs.*, ' ') }}",
		}
		if len(env) != len(wantEnv) {
			t.Errorf("verdict-gate env %v, want %v", env, wantEnv)
		}
		for k, v := range wantEnv {
			if env[k] != v {
				t.Errorf("verdict-gate env %s = %v, want %s", k, env[k], v)
			}
		}

		for _, name := range []string{"verdict-changes", "verdict-scan", "verdict-gate"} {
			j := job(t, wf, name)
			if _, ok := j["timeout-minutes"].(int); !ok {
				t.Errorf("%s has no timeout-minutes", name)
			}
			if _, ok := j["permissions"]; ok {
				t.Errorf("%s widens permissions", name)
			}
			for _, s := range steps(j) {
				if uses, _ := s["uses"].(string); name == "verdict-gate" && strings.HasPrefix(uses, "actions/checkout@") {
					t.Errorf("verdict-gate checks out code; its logic must stay inline")
				}
				if run, _ := s["run"].(string); strings.Contains(run, "${{") {
					t.Errorf("%s step %v interpolates an expression into its run body", name, s["name"])
				}
				b, _ := yaml.Marshal(s)
				if strings.Contains(string(b), "secrets.") {
					t.Errorf("%s step %v references a secret", name, s["name"])
				}
			}
		}
	})
	t.Run("verdict-diff-ci/AC-05/contributor-guide", func(t *testing.T) {
		root := repoRoot(t)
		guide := readFile(t, filepath.Join(root, "CONTRIBUTING.md"))
		i := strings.Index(guide, "## Verdict changes\n")
		if i < 0 {
			t.Fatal("CONTRIBUTING.md has no Verdict changes section")
		}
		sec := guide[i:]
		if j := strings.Index(sec[3:], "\n## "); j >= 0 {
			sec = sec[:j+3]
		}
		for _, want := range []string{"Verdict-change: ssh-ciphers-fips rhel-9 pass->fail", "`Verdict-change: RULE OS FROM->TO`",
			"Only the commits between the base and the pull request's head count", "covers nothing on any OS fails the gate",
			"tools of the base commit", "leave the `Verdict-change` trailers out", "Nothing is uploaded"} {
			if !strings.Contains(sec, want) {
				t.Errorf("Verdict changes section lacks %q", want)
			}
		}
		if _, err := os.Stat(filepath.Join(root, "verdict-explanations")); !os.IsNotExist(err) {
			t.Error("verdict-explanations/ exists; verdict explanations live in commit trailers, not files")
		}
	})
}
