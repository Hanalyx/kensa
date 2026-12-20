package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const repoRoot = "../.."

func loadShipped(t *testing.T) *Data {
	t.Helper()
	d, err := Load(repoRoot, filepath.Join(repoRoot, "testdata", "check-fixtures"))
	if err != nil {
		t.Fatalf("shipped fixture data: %v", err)
	}
	return d
}

// writeData writes a minimal valid fixture set under a temporary repository
// root, after applying edit to the case file text, and returns the root.
func writeData(t *testing.T, images, cases string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "testdata", "check-fixtures")
	for _, p := range []string{filepath.Join(dir, "cases"), filepath.Join(root, "r")} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		filepath.Join(dir, "images.yaml"):         images,
		filepath.Join(dir, "cases", "a.yaml"):     cases,
		filepath.Join(root, "r", "one.yml"):       "id: one\n",
		filepath.Join(root, "r", "two.yml"):       "id: two\n",
		filepath.Join(root, "r", "one-again.yml"): "id: one\n",
	}
	for p, s := range files {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// The public digest of the ubuntu:24.04 image, not a secret.
const ubuntuDigest = "b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18" // pragma: allowlist secret

const okImages = `controller:
  image: ubuntu@sha256:` + ubuntuDigest + `
  packages: [openssh-client]
os:
  - id: el9
    family: el
    image: rockylinux/rockylinux@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4
    packages: [openssh-server]
  - id: ubuntu-24.04
    family: ubuntu
    image: ubuntu@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18
    packages: [openssh-server]
`

const okCases = `cases:
  - id: c1
    os: [all]
    rules: [r/one.yml, r/two.yml]
    setup: "true"
    expect:
      root: {one: PASS, two: {el: ERROR, ubuntu: FAIL}}
      kfx: {one: ERROR, two: {default: ERROR, ubuntu-24.04: PASS}}
`

// The shipped data loads and validates, and a defect of each kind in the
// data is refused with an error naming it.
//
// @spec system-check-fixtures
// @ac AC-01
func TestFixtureDataIsValid(t *testing.T) {
	t.Run("system-check-fixtures/AC-01", func(t *testing.T) {
		d := loadShipped(t)
		if len(d.Images.OS) != 6 {
			t.Errorf("images.yaml lists %d OS, want 6", len(d.Images.OS))
		}
		if _, err := Load(writeData(t, okImages, okCases), "/nonexistent"); err == nil {
			t.Error("a missing data directory loaded")
		}
		root := writeData(t, okImages, okCases)
		if _, err := Load(root, filepath.Join(root, "testdata", "check-fixtures")); err != nil {
			t.Fatalf("the valid sample was refused: %v", err)
		}
		bad := []struct{ name, images, cases, want string }{
			{"image by tag", strings.Replace(okImages, "rockylinux/rockylinux@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4", "rockylinux/rockylinux:9", 1), okCases, "not pinned by digest"},
			{"controller by tag", strings.Replace(okImages, "ubuntu@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18\n  packages", "ubuntu:24.04\n  packages", 1), okCases, "controller image"},
			{"bad family", strings.Replace(okImages, "family: el", "family: suse", 1), okCases, "family"},
			{"shell in a package name", strings.Replace(okImages, "[openssh-client]", "[\"openssh-client;id\"]", 1), okCases, "bad package name"},
			{"unknown field", okImages, strings.Replace(okCases, "setup:", "setpu:", 1), "setpu"},
			{"unknown status", okImages, strings.Replace(okCases, "one: PASS", "one: OK", 1), "unknown status"},
			{"missing expectation", okImages, strings.Replace(okCases, "root: {one: PASS, ", "root: {", 1), "no expectation for rule one"},
			{"expectation for an unscanned rule", okImages, strings.Replace(okCases, "rules: [r/one.yml, r/two.yml]", "rules: [r/two.yml]", 1), "does not scan"},
			{"no expectation on one OS", okImages, strings.Replace(okCases, "two: {el: ERROR, ubuntu: FAIL}", "two: {el: ERROR}", 1), "no expectation on ubuntu-24.04"},
			{"unknown selector", okImages, strings.Replace(okCases, "ubuntu: FAIL", "suse: FAIL", 1), "unknown selector"},
			{"unknown user", okImages, strings.Replace(okCases, "kfx:", "nobody:", 1), "unknown user"},
			{"unknown os", okImages, strings.Replace(okCases, "os: [all]", "os: [el7]", 1), "unknown os selector"},
			{"rule outside the repository", okImages, strings.Replace(okCases, "r/one.yml", "../one.yml", 1), "inside the repository"},
			{"same rule twice", okImages, strings.Replace(okCases, "r/two.yml]", "r/two.yml, r/one-again.yml]", 1), "listed twice"},
			{"duplicate case", okImages, okCases + strings.Replace(okCases, "cases:\n", "", 1), "duplicate case id"},
			{"empty setup", okImages, strings.Replace(okCases, `setup: "true"`, `setup: " "`, 1), "no setup"},
			{"no case for an OS", okImages, strings.Replace(strings.Replace(okCases, "os: [all]", "os: [el]", 1), "two: {el: ERROR, ubuntu: FAIL}", "two: ERROR", 1), "ubuntu-24.04: no case applies"},
		}
		for _, tc := range bad {
			t.Run(tc.name, func(t *testing.T) {
				root := writeData(t, tc.images, tc.cases)
				_, err := Load(root, filepath.Join(root, "testdata", "check-fixtures"))
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("got %v, want an error containing %q", err, tc.want)
				}
			})
		}
	})
}

// The matcher reports a cell as a mismatch when the status differs, when the
// rule has no outcome or more than one, and when an outcome names a rule the
// case does not expect. A run with a failed step or no compared outcome does
// not pass.
//
// @spec system-check-fixtures
// @ac AC-02
func TestMatcher(t *testing.T) {
	t.Run("system-check-fixtures/AC-02", func(t *testing.T) {
		want := map[string]string{"a": "PASS", "b": "ERROR"}
		cases := []struct {
			name string
			got  []Outcome
			bad  map[string]string // rule -> got, for each mismatch
		}{
			{"all match, any case", []Outcome{{RuleID: "a", Status: "pass"}, {RuleID: "b", Status: "Error"}}, map[string]string{}},
			{"status differs", []Outcome{{RuleID: "a", Status: "fail"}, {RuleID: "b", Status: "error"}}, map[string]string{"a": "FAIL"}},
			{"missing outcome", []Outcome{{RuleID: "a", Status: "pass"}}, map[string]string{"b": "(missing)"}},
			{"duplicate outcome", []Outcome{{RuleID: "a", Status: "pass"}, {RuleID: "a", Status: "pass"}, {RuleID: "b", Status: "error"}}, map[string]string{"a": "(2 outcomes)"}},
			{"unexpected rule", []Outcome{{RuleID: "a", Status: "pass"}, {RuleID: "b", Status: "error"}, {RuleID: "c", Status: "pass"}}, map[string]string{"c": "PASS"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rows := compare("k", "root", want, tc.got)
				got := map[string]string{}
				for _, r := range rows {
					if !r.OK() {
						got[r.Rule] = r.Got
					}
				}
				if len(got) != len(tc.bad) {
					t.Fatalf("mismatches %v, want %v", got, tc.bad)
				}
				for k, v := range tc.bad {
					if got[k] != v {
						t.Errorf("rule %s: got %q, want %q", k, got[k], v)
					}
				}
			})
		}
		for _, raw := range []string{"", "{", `{"HostID":"h"}`, "[]"} {
			if _, err := parseOutcomes([]byte(raw)); err == nil {
				t.Errorf("parseOutcomes(%q) accepted a result with no outcomes", raw)
			}
		}
		if o, err := parseOutcomes([]byte(`{"Outcomes":[{"RuleID":"a","Status":"pass"}]}`)); err != nil || len(o) != 1 {
			t.Errorf("parseOutcomes on a valid result: %v %v", o, err)
		}
		sum := Summary(&Runner{OS: OSImage{ID: "el9"}, CaseResults: []CaseResult{{ID: "c1", OK: true}, {ID: "c2"}},
			Rows: []Row{{Case: "c2", Rule: "r", Want: "PASS", Got: "FAIL", Detail: "host detail"}}})
		if !strings.Contains(sum, "| c1 | pass |") || !strings.Contains(sum, "| c2 | FAIL |") || strings.Contains(sum, "host detail") || strings.Contains(sum, "| r |") {
			t.Errorf("the summary must hold only pass or fail per case:\n%s", sum)
		}
		ok := &Runner{Rows: []Row{{Want: "PASS", Got: "PASS"}}}
		if !ok.Passed() {
			t.Error("a run with every cell matching did not pass")
		}
		for name, r := range map[string]*Runner{
			"mismatch":    {Rows: []Row{{Want: "PASS", Got: "PASS"}, {Want: "PASS", Got: "FAIL"}}},
			"failed step": {Rows: []Row{{Want: "PASS", Got: "PASS"}}, Failures: []string{"setup"}},
			"nothing ran": {},
		} {
			if r.Passed() {
				t.Errorf("%s: the run passed", name)
			}
		}
	})
}

// uncovered returns the OS ids that lack a root case or a discriminating
// non-root ERROR: kfx must see ERROR on a rule that some case on the same OS
// expects to be PASS or FAIL.
func uncovered(d *Data) []string {
	var bad []string
	for _, o := range d.Images.OS {
		verdict := map[string]bool{}
		for _, c := range d.Cases {
			if !c.AppliesTo(o) {
				continue
			}
			for _, rules := range c.Expect {
				for id, w := range rules {
					if s, _ := w.Resolve(o); s == "PASS" || s == "FAIL" {
						verdict[id] = true
					}
				}
			}
		}
		root, denied := false, false
		for _, c := range d.Cases {
			if !c.AppliesTo(o) {
				continue
			}
			if _, ok := c.Expect[userRoot]; ok {
				root = true
			}
			for id, w := range c.Expect[userKfx] {
				if s, _ := w.Resolve(o); s == "ERROR" && verdict[id] {
					denied = true
				}
			}
		}
		if !root || !denied {
			bad = append(bad, o.ID)
		}
	}
	return bad
}

// Every OS has a case scanned as root and a case scanned as the non-root
// user in which a denied read must report ERROR. A non-root ERROR counts only
// for a rule that some case on that OS expects to be PASS or FAIL, so a rule
// that is ERROR everywhere cannot satisfy it. The reader tests run
// as root and as a non-root uid that must not skip the real denied-read test.
//
// @spec system-check-fixtures
// @ac AC-03
func TestEveryOSCoversRootAndDeniedNonRoot(t *testing.T) {
	t.Run("system-check-fixtures/AC-03", func(t *testing.T) {
		d := loadShipped(t)
		if bad := uncovered(d); len(bad) > 0 {
			t.Errorf("no root case or no discriminating non-root ERROR on: %v", bad)
		}
		// The check must be able to fail: without the cases that expect a
		// non-root ERROR, the shipped data no longer covers every OS.
		cut := &Data{Images: d.Images}
		for _, c := range d.Cases {
			if _, nonRoot := c.Expect[userKfx]; !nonRoot {
				cut.Cases = append(cut.Cases, c)
			}
		}
		if len(uncovered(cut)) == 0 {
			t.Error("coverage holds with the non-root cases removed; the check cannot fail")
		}
		if readerNonRootTest != "TestConfigValueDeniedSourcesReal" || readerPattern != "ConfigValue|CheckConfigValue" {
			t.Error("the reader-test selection changed; update the spec")
		}
		src, err := os.ReadFile("run.go")
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{`"0:0", "65534:65534"`, `"--network", "none"`, `"sh", "-ec", c.Setup`, `"-u", u,`} {
			if !strings.Contains(string(src), want) {
				t.Errorf("run.go no longer contains %s", want)
			}
		}
	})
}

type workflow struct {
	On          map[string]any    `yaml:"on"`
	Permissions map[string]string `yaml:"permissions"`
	Jobs        map[string]struct {
		Name           string         `yaml:"name"`
		If             string         `yaml:"if"`
		Needs          any            `yaml:"needs"`
		TimeoutMinutes int            `yaml:"timeout-minutes"`
		Permissions    any            `yaml:"permissions"`
		Strategy       map[string]any `yaml:"strategy"`
		Steps          []struct {
			Name string            `yaml:"name"`
			Uses string            `yaml:"uses"`
			Run  string            `yaml:"run"`
			With map[string]any    `yaml:"with"`
			Env  map[string]string `yaml:"env"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// The CI workflow runs the fixtures on every OS of images.yaml, bounded and
// without secrets, and a gate job that always runs fails unless every leg
// succeeded.
//
// @spec system-check-fixtures
// @ac AC-04
func TestWorkflowRunsTheFixtures(t *testing.T) {
	t.Run("system-check-fixtures/AC-04", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
		if err != nil {
			t.Fatal(err)
		}
		var wf workflow
		if err := yaml.Unmarshal(raw, &wf); err != nil {
			t.Fatal(err)
		}
		if len(wf.Permissions) != 1 || wf.Permissions["contents"] != "read" {
			t.Errorf("workflow permissions %v, want contents: read only", wf.Permissions)
		}
		for _, ev := range []string{"pull_request", "push"} {
			e, ok := wf.On[ev]
			if !ok {
				t.Errorf("workflow does not run on %s", ev)
				continue
			}
			if m, ok := e.(map[string]any); ok {
				for _, k := range []string{"paths", "paths-ignore"} {
					if _, has := m[k]; has {
						t.Errorf("%s has a %s filter; the check must run on every change", ev, k)
					}
				}
			}
		}
		if _, ok := wf.On["pull_request_target"]; ok {
			t.Error("workflow runs on pull_request_target")
		}
		leg, ok := wf.Jobs["check-fixtures"]
		if !ok {
			t.Fatal("no check-fixtures job")
		}
		if leg.TimeoutMinutes <= 0 || leg.TimeoutMinutes > 30 {
			t.Errorf("check-fixtures timeout-minutes %d, want 1..30", leg.TimeoutMinutes)
		}
		if leg.Permissions != nil {
			t.Error("check-fixtures widens permissions")
		}
		if leg.Strategy["fail-fast"] != false {
			t.Error("check-fixtures matrix must set fail-fast: false")
		}
		matrix, _ := leg.Strategy["matrix"].(map[string]any)
		var got []string
		if list, ok := matrix["os"].([]any); ok {
			for _, v := range list {
				s, _ := v.(string)
				got = append(got, s)
			}
		}
		var want []string
		for _, o := range loadShipped(t).Images.OS {
			want = append(want, o.ID)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("matrix os %v, want images.yaml order %v", got, want)
		}
		runs, checkout := "", false
		for _, s := range leg.Steps {
			runs += s.Run + "\n"
			if strings.HasPrefix(s.Uses, "actions/checkout@") {
				checkout = s.With["persist-credentials"] == false
			}
			for k := range s.Env {
				if strings.Contains(strings.ToUpper(k), "TOKEN") || strings.Contains(strings.ToUpper(k), "SECRET") {
					t.Errorf("step %q sets %s", s.Name, k)
				}
			}
		}
		if !checkout {
			t.Error("check-fixtures checkout does not set persist-credentials: false")
		}
		if !strings.Contains(runs, "make check-fixtures OS=${{ matrix.os }}") {
			t.Error("check-fixtures does not run make check-fixtures OS=${{ matrix.os }}")
		}
		for _, s := range leg.Steps {
			text := s.Run
			for k, v := range s.Env {
				text += k + v
			}
			for k, v := range s.With {
				text += fmt.Sprint(k, v)
			}
			if strings.Contains(text, "secrets.") || strings.Contains(text, "github.token") {
				t.Errorf("step %q reads a secret or token", s.Name)
			}
		}

		gate, ok := wf.Jobs["check-fixtures-gate"]
		if !ok {
			t.Fatal("no check-fixtures-gate job")
		}
		if gate.Name != "Check fixtures" {
			t.Errorf("gate job name %q, want \"Check fixtures\"", gate.Name)
		}
		if !strings.HasPrefix(gate.If, "always()") {
			t.Errorf("gate job if %q, want it to start with always()", gate.If)
		}
		if n, _ := gate.Needs.(string); n != "check-fixtures" {
			if l, ok := gate.Needs.([]any); !ok || len(l) != 1 || l[0] != "check-fixtures" {
				t.Errorf("gate job needs %v, want check-fixtures", gate.Needs)
			}
		}
		if gate.TimeoutMinutes <= 0 || gate.TimeoutMinutes > 5 {
			t.Errorf("gate timeout-minutes %d, want 1..5", gate.TimeoutMinutes)
		}
		gateOK := false
		for _, s := range gate.Steps {
			if s.Env["RESULT"] == "${{ needs.check-fixtures.result }}" && strings.Contains(s.Run, `test "$RESULT" = success`) {
				gateOK = true
			}
		}
		if !gateOK {
			t.Error("the gate does not require needs.check-fixtures.result to equal success")
		}

		mk, err := os.ReadFile(filepath.Join(repoRoot, "Makefile"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(mk), "\ncheck-fixtures: build ") || !strings.Contains(string(mk), "go run ./cmd/kensa-fixtures -os \"$(OS)\"") {
			t.Error("Makefile check-fixtures target does not build and run cmd/kensa-fixtures")
		}
	})
}
