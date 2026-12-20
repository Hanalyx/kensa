package check

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

const (
	sudoVCmd    = "LC_ALL=C sudo -V 2>/dev/null"
	sudoVErrCmd = "LC_ALL=C sudo -V 2>&1 >/dev/null"
	nsswitchCmd = `grep -E '^[[:space:]]*sudoers[[:space:]]*:' /etc/nsswitch.conf`
	cvtCmd      = "LC_ALL=C cvtsudoers -f json '/etc/sudoers'"
)

var sudoImages = []string{"rockylinux-8", "rockylinux-9", "rockylinux-10", "ubuntu-22.04", "ubuntu-24.04"}

// sudoFixture reads one measured scenario (testdata/sudo/README.md) into an
// observation, with no nsswitch sudoers line (the measured stock state).
func sudoFixture(t *testing.T, image, scenario string) sudoDefaultsObservation {
	t.Helper()
	dir := filepath.Join("testdata", "sudo", image)
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, scenario+"."+name))
		if err != nil {
			t.Fatalf("fixture %s/%s.%s: %v", image, scenario, name, err)
		}
		return strings.TrimRight(string(b), "\n")
	}
	atoi := func(s string) int {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			t.Fatalf("fixture rc %q: %v", s, err)
		}
		return n
	}
	obs := sudoDefaultsObservation{
		sudoVExit:   atoi(read("sudoV.rc")),
		sudoVStdout: read("sudoV.stdout"),
		nsswitchRun: true,
		nsswitchRC:  1,
	}
	if scenario == "nonroot" {
		return obs
	}
	obs.sudoVStderr = read("sudoV.err")
	obs.cvtRun = true
	obs.cvtExit = atoi(read("cvt.rc"))
	obs.cvtStdout = read("cvt.json")
	return obs
}

// The specs a rule in the corpus asks for, plus the reauth variant.
var (
	specTimeout5   = sudoDefaultsSpec{option: "timestamp_timeout", max: 5, hasMax: true, requireExplicit: true}
	specTimeout0   = sudoDefaultsSpec{option: "timestamp_timeout", max: 0, hasMax: true, requireExplicit: true}
	specUsePty     = sudoDefaultsSpec{option: "use_pty", requireExplicit: true}
	specLogfile    = sudoDefaultsSpec{option: "logfile", requireExplicit: true}
	specNotNegImpl = sudoDefaultsSpec{option: "timestamp_timeout", requireExplicit: false}
)

// @spec check-sudo-defaults
// @ac AC-01
func TestSudoDefaultsParams(t *testing.T) {
	t.Run("check-sudo-defaults/AC-01", func(t *testing.T) {})
	bad := []api.Params{
		{},
		{"option": ""},
		{"option": "env_reset"},
		{"option": "use_pty", "max": 5},
		{"option": "logfile", "max": 0},
		{"option": "timestamp_timeout", "max": "5"},
		{"option": "timestamp_timeout", "max": -1},
		{"option": "timestamp_timeout", "max": math.NaN()},
		{"option": "timestamp_timeout", "max": math.Inf(1)},
		{"option": "timestamp_timeout", "require_explicit": "yes"},
	}
	for _, p := range bad {
		if _, err := parseSudoDefaultsParams(p); err == nil {
			t.Errorf("params %v: want an error", p)
		}
		// A bad parameter is a rule error, never a verdict, and reads nothing.
		ft := &fakeTransport{}
		if _, _, err := checkSudoDefaults(context.Background(), ft, p); err == nil {
			t.Errorf("checkSudoDefaults(%v): want an error", p)
		}
	}
	good := map[string]sudoDefaultsSpec{
		"timestamp max 5":   specTimeout5,
		"timestamp max 0":   specTimeout0,
		"use_pty":           specUsePty,
		"logfile":           specLogfile,
		"timestamp default": specNotNegImpl,
		"max float":         {option: "timestamp_timeout", max: 2.5, hasMax: true, requireExplicit: true},
	}
	params := map[string]api.Params{
		"timestamp max 5":   {"option": "timestamp_timeout", "max": 5},
		"timestamp max 0":   {"option": "timestamp_timeout", "max": 0},
		"use_pty":           {"option": "use_pty"},
		"logfile":           {"option": "logfile", "require_explicit": true},
		"timestamp default": {"option": "timestamp_timeout", "require_explicit": false},
		"max float":         {"option": "timestamp_timeout", "max": 2.5},
	}
	for name, want := range good {
		got, err := parseSudoDefaultsParams(params[name])
		if err != nil || got != want {
			t.Errorf("%s: got %+v, %v; want %+v", name, got, err, want)
		}
	}
}

type sudoRow struct {
	name   string
	spec   sudoDefaultsSpec
	obs    sudoDefaultsObservation
	pass   bool
	reason string // a substring the detail must contain
}

func checkSudoRows(t *testing.T, rows []sudoRow) {
	t.Helper()
	for _, r := range rows {
		pass, detail := sudoDefaultsVerdict(r.spec, r.obs)
		if pass != r.pass || !strings.Contains(detail, r.reason) {
			t.Errorf("%s: got (%v, %q); want (%v, ...%q...)", r.name, pass, detail, r.pass, r.reason)
		}
	}
}

func allSpecs() map[string]sudoDefaultsSpec {
	return map[string]sudoDefaultsSpec{"timeout5": specTimeout5, "timeout0": specTimeout0, "use_pty": specUsePty, "logfile": specLogfile, "notneg": specNotNegImpl}
}

// @spec check-sudo-defaults
// @ac AC-02
func TestSudoDefaultsR2SudoVFails(t *testing.T) {
	t.Run("check-sudo-defaults/AC-02", func(t *testing.T) {})
	var rows []sudoRow
	for name, spec := range allSpecs() {
		for _, rc := range []int{1, 127, 126} {
			rows = append(rows, sudoRow{name + "/rc" + strconv.Itoa(rc), spec, sudoDefaultsObservation{sudoVExit: rc}, false, "cannot read sudo's effective defaults"})
		}
	}
	checkSudoRows(t, rows)

	// R2 stops before any further read: only sudo -V runs.
	ft := &fakeTransport{cmdResult: map[string]api.CommandResult{sudoVCmd: result(127, "")}}
	res, err := Run(context.Background(), ft, api.Check{Method: "sudo_defaults", Params: api.Params{"option": "use_pty"}})
	if err != nil || res.Passed || len(res.Evidence) != 1 || res.Evidence[0].Command != sudoVCmd {
		t.Errorf("R2: got %+v, %v; want FAIL after the sudo -V read only", res, err)
	}
	// The diagnostic invocation can fail even after a compliant policy dump.
	for _, image := range sudoImages {
		t.Run(image, func(t *testing.T) {
			o := sudoFixture(t, image, "explicit")
			ft := &fakeTransport{cmdResult: map[string]api.CommandResult{
				sudoVCmd: result(0, o.sudoVStdout), sudoVErrCmd: result(1, ""),
				nsswitchCmd: result(1, ""), cvtCmd: result(0, o.cvtStdout),
			}}
			res, err := Run(context.Background(), ft, api.Check{Method: "sudo_defaults", Params: api.Params{"option": "use_pty"}})
			if err != nil || res.Passed || !strings.Contains(res.Detail, "sudo -V exit 1") ||
				len(res.Evidence) != 2 || res.Evidence[0].Command != sudoVCmd || res.Evidence[1].Command != sudoVErrCmd {
				t.Errorf("passed=%t detail=%v commands=%d err=%v, want FAIL after both sudo reads", res.Passed, res.Detail, len(res.Evidence), err)
			}
		})
	}
}

// @spec check-sudo-defaults
// @ac AC-03
func TestSudoDefaultsR3NoPolicyDump(t *testing.T) {
	t.Run("check-sudo-defaults/AC-03", func(t *testing.T) {})
	var rows []sudoRow
	for _, img := range sudoImages {
		for name, spec := range allSpecs() {
			rows = append(rows, sudoRow{img + "/nonroot/" + name, spec, sudoFixture(t, img, "nonroot"), false, "printed no policy defaults"})
		}
	}
	// The sentinel without a sudoers path, and the path without the sentinel.
	stock := sudoFixture(t, "rockylinux-9", "explicit")
	noPath := stock
	noPath.sudoVStdout = strings.ReplaceAll(stock.sudoVStdout, "Sudoers path: /etc/sudoers", "")
	noSentinel := stock
	noSentinel.sudoVStdout = strings.ReplaceAll(stock.sudoVStdout, sudoSentinel, "Authentication timeout:")
	indented := stock
	indented.sudoVStdout = strings.ReplaceAll(stock.sudoVStdout, sudoSentinel, " "+sudoSentinel)
	rows = append(rows,
		sudoRow{"no sudoers path", specUsePty, noPath, false, "printed no policy defaults"},
		sudoRow{"no sentinel", specUsePty, noSentinel, false, "printed no policy defaults"},
		sudoRow{"sentinel not at line start", specUsePty, indented, false, "printed no policy defaults"},
		sudoRow{"sudo-rs style", specUsePty, sudoDefaultsObservation{sudoVStdout: "sudo-rs 0.2.5"}, false, "printed no policy defaults"},
	)
	checkSudoRows(t, rows)
}

// @spec check-sudo-defaults
// @ac AC-04
func TestSudoDefaultsR4Stderr(t *testing.T) {
	t.Run("check-sudo-defaults/AC-04", func(t *testing.T) {})
	var rows []sudoRow
	for _, img := range sudoImages {
		for name, spec := range allSpecs() {
			rows = append(rows,
				sudoRow{img + "/syntaxerr/" + name, spec, sudoFixture(t, img, "syntaxerr"), false, "syntax error"},
				sudoRow{img + "/fraction/" + name, spec, sudoFixture(t, img, "fraction"), false, `must start with a '/'`},
				sudoRow{img + "/worldwritable/" + name, spec, func() sudoDefaultsObservation {
					o := sudoFixture(t, img, "explicit")
					o.sudoVStderr = mustRead(t, img, "worldwritable.sudoV.err")
					return o
				}(), false, "is world writable"},
			)
		}
	}
	// Whitespace-only stderr is not a problem report.
	ok := sudoFixture(t, "rockylinux-9", "explicit")
	ok.sudoVStderr = " \n"
	rows = append(rows, sudoRow{"blank stderr", specUsePty, ok, true, "use_pty = on"})
	checkSudoRows(t, rows)
}

func mustRead(t *testing.T, img, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "sudo", img, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// @spec check-sudo-defaults
// @ac AC-05
func TestSudoDefaultsR5Nsswitch(t *testing.T) {
	t.Run("check-sudo-defaults/AC-05", func(t *testing.T) {})
	base := sudoFixture(t, "rockylinux-9", "explicit")
	with := func(rc int, out string) sudoDefaultsObservation {
		o := base
		o.nsswitchRC, o.nsswitchOut = rc, out
		return o
	}
	notRun := base
	notRun.nsswitchRun = false
	rows := []sudoRow{
		{"files only", specUsePty, with(0, "sudoers: files"), true, "use_pty = on"},
		{"files with action and comment", specUsePty, with(0, "sudoers:   files [NOTFOUND=return] # local"), true, "use_pty = on"},
		{"no line", specUsePty, with(1, ""), true, "use_pty = on"},
		{"sss", specUsePty, with(0, "sudoers: files sss"), false, "sudoers also come from sss"},
		{"ldap first", specLogfile, with(0, "sudoers: ldap files"), false, "sudoers also come from ldap"},
		{"second line", specUsePty, with(0, "sudoers: files\nsudoers: sss"), false, "sss"},
		{"multi-token action then sss", specUsePty, with(0, "sudoers: files [ NOTFOUND=return ] sss"), false, "sss"},
		{"unreadable", specUsePty, with(2, ""), false, "cannot read /etc/nsswitch.conf"},
		{"not run", specUsePty, notRun, false, "cannot read /etc/nsswitch.conf"},
	}
	checkSudoRows(t, rows)
}

// @spec check-sudo-defaults
// @ac AC-06
func TestSudoDefaultsR6Cvtsudoers(t *testing.T) {
	t.Run("check-sudo-defaults/AC-06", func(t *testing.T) {})
	base := sudoFixture(t, "rockylinux-9", "explicit")
	notRun := base
	notRun.cvtRun = false
	failed := base
	failed.cvtExit = 1
	missing := base
	missing.cvtExit = 127
	garbage := base
	garbage.cvtStdout = "Defaults use_pty"
	rows := []sudoRow{
		{"not run", specUsePty, notRun, false, "cannot enumerate sudoers entries"},
		{"exit 1", specUsePty, failed, false, "cannot enumerate sudoers entries (cvtsudoers exit 1)"},
		{"not installed", specLogfile, missing, false, "cvtsudoers exit 127"},
		{"not JSON", specTimeout5, garbage, false, "not JSON"},
	}
	for _, img := range sudoImages {
		implicit := sudoFixture(t, img, "stock")
		implicit.cvtStdout = "{}"
		rows = append(rows, sudoRow{img + "/no Defaults", specNotNegImpl, implicit, true, "timestamp_timeout = "})
		implicit.cvtStdout = " null\n"
		rows = append(rows, sudoRow{img + "/null", specNotNegImpl, implicit, false, "cannot enumerate sudoers entries"})

		// The measured syntax-error JSON (exit 1, empty) is caught by R4 first.
		o := sudoFixture(t, img, "syntaxerr")
		o.sudoVStderr = ""
		rows = append(rows, sudoRow{img + "/syntaxerr cvtsudoers", specUsePty, o, false, "cannot enumerate sudoers entries"})
	}
	checkSudoRows(t, rows)
}

// @spec check-sudo-defaults
// @ac AC-07
func TestSudoDefaultsR7Scoped(t *testing.T) {
	t.Run("check-sudo-defaults/AC-07", func(t *testing.T) {})
	var rows []sudoRow
	for _, img := range sudoImages {
		o := sudoFixture(t, img, "scoped")
		rows = append(rows,
			sudoRow{img + "/timeout", specTimeout5, o, false, `scoped Defaults for timestamp_timeout ([{"username":"alice"}], [{"username":"root"}])`},
			sudoRow{img + "/notneg", specNotNegImpl, o, false, "scoped Defaults for timestamp_timeout"},
			sudoRow{img + "/use_pty", specUsePty, o, false, `scoped Defaults for use_pty ([{"username":"alice"}], [{"command":"/bin/ls"}])`},
			sudoRow{img + "/logfile", specLogfile, o, false, `scoped Defaults for logfile ([{"hostname":"localhost"}], [{"usergroup":"wheel"}])`},
		)
	}
	// One fail-closed outcome: even a stricter scoped value FAILs.
	strict := sudoFixture(t, "rockylinux-9", "explicit")
	strict.cvtStdout = `{"Defaults":[{"Options":[{"timestamp_timeout":"0"}]},{"Binding":[{"username":"alice"}],"Options":[{"timestamp_timeout":"0"}]}]}`
	rows = append(rows, sudoRow{"stricter scoped value", specTimeout0, strict, false, "scoped Defaults for timestamp_timeout"})
	// A scoped entry for another option does not affect this one.
	other := sudoFixture(t, "rockylinux-9", "explicit")
	other.cvtStdout = `{"Defaults":[{"Options":[{"use_pty":true}]},{"Binding":[{"username":"alice"}],"Options":[{"env_reset":true}]}]}`
	rows = append(rows, sudoRow{"scoped other option", specUsePty, other, true, "use_pty = on"})
	checkSudoRows(t, rows)
}

// @spec check-sudo-defaults
// @ac AC-08
func TestSudoDefaultsR8Explicit(t *testing.T) {
	t.Run("check-sudo-defaults/AC-08", func(t *testing.T) {})
	var rows []sudoRow
	for _, img := range sudoImages {
		o := sudoFixture(t, img, "stock")
		rows = append(rows,
			sudoRow{img + "/timeout", specTimeout5, o, false, "timestamp_timeout is not set explicitly in sudoers (compiled default: "},
			sudoRow{img + "/logfile", specLogfile, o, false, "logfile is not set explicitly in sudoers (compiled default: not set)"},
			// Without require_explicit the compiled default is judged (5 or 15, non-negative).
			sudoRow{img + "/notneg", specNotNegImpl, o, true, "timestamp_timeout = "},
		)
		if strings.HasPrefix(img, "ubuntu") {
			// Ubuntu's stock /etc/sudoers sets Defaults use_pty explicitly.
			rows = append(rows, sudoRow{img + "/use_pty", specUsePty, o, true, "use_pty = on"})
		} else {
			rows = append(rows, sudoRow{img + "/use_pty", specUsePty, o, false, "use_pty is not set explicitly"})
		}
	}
	// Rocky 9 and 10 compile use_pty on, Rocky 8 off: the detail says which.
	checkSudoRows(t, append(rows,
		sudoRow{"rocky9 default on", specUsePty, sudoFixture(t, "rockylinux-9", "stock"), false, "(compiled default: on)"},
		sudoRow{"rocky8 default off", specUsePty, sudoFixture(t, "rockylinux-8", "stock"), false, "(compiled default: off)"},
	))
}

// @spec check-sudo-defaults
// @ac AC-09
func TestSudoDefaultsR9Predicates(t *testing.T) {
	t.Run("check-sudo-defaults/AC-09", func(t *testing.T) {})
	var rows []sudoRow
	for _, img := range sudoImages {
		o := sudoFixture(t, img, "negated")
		rows = append(rows,
			sudoRow{img + "/neg timeout5", specTimeout5, o, false, "timestamp_timeout = -1.0 minutes; a negative value never expires"},
			sudoRow{img + "/neg timeout0", specTimeout0, o, false, "never expires"},
			sudoRow{img + "/neg notneg", specNotNegImpl, o, false, "never expires"},
			sudoRow{img + "/neg use_pty", specUsePty, o, false, "use_pty is off"},
			sudoRow{img + "/neg logfile", specLogfile, o, false, "logfile is not set"},
		)
	}
	// Boundaries on a synthetic sudo -V line, with an explicit entry present.
	at := func(v string) sudoDefaultsObservation {
		o := sudoFixture(t, "rockylinux-9", "explicit")
		o.sudoVStdout = strings.Replace(o.sudoVStdout, "Authentication timestamp timeout: 0.0 minutes", "Authentication timestamp timeout: "+v+" minutes", 1)
		return o
	}
	logAt := func(line string) sudoDefaultsObservation {
		o := sudoFixture(t, "rockylinux-9", "explicit")
		o.sudoVStdout = strings.Replace(o.sudoVStdout, "Path to log file: /var/log/sudo.log", line, 1)
		return o
	}
	rows = append(rows,
		sudoRow{"5.0 max 5", specTimeout5, at("5.0"), true, "timestamp_timeout = 5.0 minutes"},
		sudoRow{"5.1 max 5", specTimeout5, at("5.1"), false, "expected at most 5"},
		sudoRow{"6.0 max 5", specTimeout5, at("6.0"), false, "expected at most 5"},
		sudoRow{"0.0 max 0", specTimeout0, at("0.0"), true, "timestamp_timeout = 0.0 minutes"},
		sudoRow{"0.5 max 0", specTimeout0, at("0.5"), false, "expected at most 0"},
		sudoRow{"60.0 no max", specNotNegImpl, at("60.0"), true, "timestamp_timeout = 60.0"},
		sudoRow{"-0.5 no max", specNotNegImpl, at("-0.5"), false, "never expires"},
		sudoRow{"unparseable", specTimeout5, at("five"), false, "timestamp_timeout is unreadable"},
		sudoRow{"relative logfile", specLogfile, logAt("Path to log file: sudo.log"), false, `"sudo.log", not an absolute path`},
		sudoRow{"empty logfile", specLogfile, logAt("Path to log file: "), false, "not an absolute path"},
		sudoRow{"other log line only", specLogfile, logAt("Length at which to wrap log file lines (0 for no wrap): 80"), false, "logfile is not set"},
		sudoRow{"use_pty line indented", specUsePty, func() sudoDefaultsObservation {
			o := sudoFixture(t, "rockylinux-9", "explicit")
			o.sudoVStdout = strings.Replace(o.sudoVStdout, sudoUsePtyLine, "  "+sudoUsePtyLine, 1)
			return o
		}(), false, "use_pty is off"},
	)
	checkSudoRows(t, rows)
}

// @spec check-sudo-defaults
// @ac AC-10
func TestSudoDefaultsR10Pass(t *testing.T) {
	t.Run("check-sudo-defaults/AC-10", func(t *testing.T) {})
	var rows []sudoRow
	for _, img := range sudoImages {
		o := sudoFixture(t, img, "explicit")
		rows = append(rows,
			sudoRow{img + "/timeout5", specTimeout5, o, true, "timestamp_timeout = 0.0 minutes"},
			sudoRow{img + "/timeout0", specTimeout0, o, true, "timestamp_timeout = 0.0 minutes"},
			sudoRow{img + "/notneg", specNotNegImpl, o, true, "timestamp_timeout = 0.0 minutes"},
			sudoRow{img + "/use_pty", specUsePty, o, true, "use_pty = on"},
			sudoRow{img + "/logfile", specLogfile, o, true, "logfile = /var/log/sudo.log"},
		)
	}
	checkSudoRows(t, rows)
}

// @spec check-sudo-defaults
// @ac AC-11
func TestSudoDefaultsCommands(t *testing.T) {
	t.Run("check-sudo-defaults/AC-11", func(t *testing.T) {})
	o := sudoFixture(t, "rockylinux-9", "explicit")
	ft := &fakeTransport{cmdResult: map[string]api.CommandResult{
		sudoVCmd:    result(0, o.sudoVStdout),
		sudoVErrCmd: result(0, ""),
		nsswitchCmd: result(1, ""),
		cvtCmd:      result(0, o.cvtStdout),
	}}
	res, err := Run(context.Background(), ft, api.Check{Method: "sudo_defaults", Params: api.Params{"option": "logfile"}})
	if err != nil || !res.Passed {
		t.Fatalf("got %+v, %v; want PASS", res.Detail, err)
	}
	var got []string
	for _, e := range res.Evidence {
		got = append(got, e.Command)
	}
	want := []string{sudoVCmd, sudoVErrCmd, nsswitchCmd, cvtCmd}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("commands:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// The transport's own stderr is not read as sudo's: only the 2>&1 run's
	// stdout counts.
	ft.cmdResult[sudoVCmd] = api.CommandResult{ExitCode: 0, Stdout: o.sudoVStdout, Stderr: "sudo: unable to resolve host x"}
	if res, err := Run(context.Background(), ft, api.Check{Method: "sudo_defaults", Params: api.Params{"option": "logfile"}}); err != nil || !res.Passed {
		t.Errorf("transport stderr leaked into the verdict: %+v, %v", res.Detail, err)
	}
	// A transport error on any read is an error, never a verdict.
	for _, c := range want {
		ft := &fakeTransport{cmdResult: map[string]api.CommandResult{
			sudoVCmd: result(0, o.sudoVStdout), sudoVErrCmd: result(0, ""), nsswitchCmd: result(1, ""), cvtCmd: result(0, o.cvtStdout),
		}, errOn: map[string]error{c: errors.New("connection lost")}}
		res, err := Run(context.Background(), ft, api.Check{Method: "sudo_defaults", Params: api.Params{"option": "use_pty"}})
		if err == nil || res.Passed {
			t.Errorf("transport error on %q: got %+v, %v; want an error", c, res, err)
		}
	}
	// The sudoers path comes from sudo -V and is shell-quoted.
	odd := strings.Replace(o.sudoVStdout, "Sudoers path: /etc/sudoers", "Sudoers path: /etc/sud'oers", 1)
	ft = &fakeTransport{cmdResult: map[string]api.CommandResult{
		sudoVCmd: result(0, odd), sudoVErrCmd: result(0, ""), nsswitchCmd: result(1, ""),
		`LC_ALL=C cvtsudoers -f json '/etc/sud'\''oers'`: result(0, o.cvtStdout),
	}}
	if res, err := Run(context.Background(), ft, api.Check{Method: "sudo_defaults", Params: api.Params{"option": "use_pty"}}); err != nil || !res.Passed {
		t.Errorf("quoted sudoers path: %+v, %v", res.Detail, err)
	}
}

// Row order: where several rows apply, the earliest decides the reason.
//
// @spec check-sudo-defaults
// @ac AC-02
func TestSudoDefaultsRowOrder(t *testing.T) {
	t.Run("check-sudo-defaults/AC-02", func(t *testing.T) {})
	scoped := sudoFixture(t, "rockylinux-9", "scoped")
	withErr := scoped
	withErr.sudoVStderr = "/etc/sudoers.d/x:1:2: syntax error"
	withNss := scoped
	withNss.nsswitchRC, withNss.nsswitchOut = 0, "sudoers: files sss"
	withCvt := scoped
	withCvt.cvtExit = 1
	stockNeg := sudoFixture(t, "rockylinux-9", "stock")
	stockNeg.sudoVStdout = strings.Replace(stockNeg.sudoVStdout, "Authentication timestamp timeout: 5.0 minutes", "Authentication timestamp timeout: -1.0 minutes", 1)
	checkSudoRows(t, []sudoRow{
		{"R2 before R3", specUsePty, sudoDefaultsObservation{sudoVExit: 1, sudoVStdout: "x"}, false, "sudo -V exit 1"},
		{"R4 before R7", specUsePty, withErr, false, "syntax error"},
		{"R5 before R7", specUsePty, withNss, false, "sss"},
		{"R6 before R7", specUsePty, withCvt, false, "cvtsudoers exit 1"},
		{"R7 before R8/R9", specTimeout5, scoped, false, "scoped Defaults"},
		{"R8 before R9", specTimeout5, stockNeg, false, "not set explicitly"},
	})
}

// @spec check-sudo-defaults
// @ac AC-09
func TestSudoDefaultsAuthenticate(t *testing.T) {
	spec, err := parseSudoDefaultsParams(api.Params{"option": "authenticate", "require_explicit": false})
	if err != nil {
		t.Fatal(err)
	}
	for _, image := range sudoImages {
		obs := sudoFixture(t, image, "stock")
		for _, tc := range []struct {
			name, policy   string
			disabled, want bool
		}{
			{"default", "{}", false, true},
			{"explicit", `{"Defaults":[{"Options":[{"authenticate":true}]}]}`, false, true},
			{"disabled by include", `{"Defaults":[{"Options":[{"authenticate":false}]}]}`, true, false},
			{"negation later reversed", `{"Defaults":[{"Options":[{"authenticate":false}]},{"Options":[{"authenticate":true}]}]}`, false, false},
			{"scoped", `{"Defaults":[{"Binding":[{"username":"alice"}],"Options":[{"authenticate":false}]}]}`, false, false},
			{"unknown boolean", `{"Defaults":[{"Options":[{"authenticate":null}]}]}`, false, false},
			{"missing effective line", "{}", true, false},
		} {
			t.Run(image+"/"+tc.name, func(t *testing.T) {
				o := obs
				o.cvtStdout = tc.policy
				if tc.disabled {
					o.sudoVStdout = strings.ReplaceAll(o.sudoVStdout, "Require users to authenticate by default", "")
				}
				if got, detail := sudoDefaultsVerdict(spec, o); got != tc.want {
					t.Errorf("got %v, want %v (%s)", got, tc.want, detail)
				}
			})
		}
	}
}
