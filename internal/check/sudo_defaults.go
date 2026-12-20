package check

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

// sudo_defaults judges one sudoers Defaults option by the value sudo itself
// uses, not by the presence of a line in a file. sudoers applies the last
// matching Defaults entry, and #includedir reads /etc/sudoers.d in sorted order
// after the main file, so a grep for "any matching line" passes while a later
// file overrides it. The method therefore asks sudo (sudo -V, run as root, for
// the global value) and sudo's own parser (cvtsudoers, for every entry and its
// scope) and decides by the ordered list in sudoDefaultsVerdict.
//
// Spec: specs/check/sudo-defaults.spec.yaml.

// sudoSentinel is the sudo -V line every sudoers plugin dump carries when run as
// root. Its absence means the output is not one this method can judge: a
// non-root caller, sudo-rs, or an unknown format.
const sudoSentinel = "Authentication timestamp timeout:"

var (
	sudoTimeoutLineRE = regexp.MustCompile(`^Authentication timestamp timeout: (-?[0-9]+(?:\.[0-9]+)?) minutes$`)
	sudoPathLineRE    = regexp.MustCompile(`^Sudoers path: (/\S+)$`)
	sudoLogfileLineRE = regexp.MustCompile(`^Path to log file: (.*)$`)
)

// sudoUsePtyLine is the sudo -V line present exactly when use_pty is on.
const sudoUsePtyLine = "Always run commands in a pseudo-tty"

// sudoDefaultsOptions is the closed set of options this method judges.
var sudoDefaultsOptions = map[string]bool{
	"timestamp_timeout": true,
	"authenticate":      true,
	"use_pty":           true,
	"logfile":           true,
}

// sudoDefaultsSpec is a validated set of sudo_defaults parameters.
type sudoDefaultsSpec struct {
	option string
	// max is the largest compliant timestamp_timeout in minutes; hasMax false
	// means any non-negative value complies.
	max    float64
	hasMax bool
	// requireExplicit makes the check FAIL when no unscoped Defaults entry sets
	// the option, so that only sudo's compiled-in default applies.
	requireExplicit bool
}

// sudoDefaultsObservation is what the host reported. The verdict is a pure
// function of it, so every row is testable without a host.
type sudoDefaultsObservation struct {
	sudoVExit   int
	sudoVStdout string
	// sudoVStderr is sudo -V's own stderr, captured on stdout of a separate
	// run (2>&1 >/dev/null) so the transport's stderr cannot leak into it.
	sudoVStderr string
	nsswitchRun bool
	nsswitchRC  int
	nsswitchOut string
	cvtRun      bool
	cvtExit     int
	cvtStdout   string
}

// parseSudoDefaultsParams validates option, max and require_explicit.
func parseSudoDefaultsParams(params api.Params) (sudoDefaultsSpec, error) {
	opt, err := stringParam(params, "option")
	if err != nil {
		return sudoDefaultsSpec{}, err
	}
	if !sudoDefaultsOptions[opt] {
		return sudoDefaultsSpec{}, fmt.Errorf("check sudo_defaults: unsupported option %q (supported: authenticate, logfile, timestamp_timeout, use_pty)", opt)
	}
	spec := sudoDefaultsSpec{option: opt, requireExplicit: true}
	if v, ok := params["max"]; ok {
		if opt != "timestamp_timeout" {
			return sudoDefaultsSpec{}, fmt.Errorf("check sudo_defaults: param \"max\" applies only to timestamp_timeout")
		}
		switch n := v.(type) {
		case int:
			spec.max = float64(n)
		case int64:
			spec.max = float64(n)
		case float64:
			spec.max = n
		default:
			return sudoDefaultsSpec{}, fmt.Errorf("check sudo_defaults: param \"max\" must be a number, got %T", v)
		}
		if math.IsNaN(spec.max) || math.IsInf(spec.max, 0) || spec.max < 0 {
			return sudoDefaultsSpec{}, fmt.Errorf("check sudo_defaults: param \"max\" must be finite and non-negative")
		}
		spec.hasMax = true
	}
	if v, ok := params["require_explicit"]; ok {
		b, isBool := v.(bool)
		if !isBool {
			return sudoDefaultsSpec{}, fmt.Errorf("check sudo_defaults: param \"require_explicit\" must be a boolean, got %T", v)
		}
		spec.requireExplicit = b
	}
	return spec, nil
}

// checkSudoDefaults reads the host and returns sudoDefaultsVerdict's answer.
// Params: option (timestamp_timeout, authenticate, use_pty or logfile), max (timestamp_timeout
// only), require_explicit (default true).
func checkSudoDefaults(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	spec, err := parseSudoDefaultsParams(params)
	if err != nil {
		return false, "", err
	}
	obs, err := observeSudoDefaults(ctx, transport)
	if err != nil {
		return false, "", fmt.Errorf("check sudo_defaults: transport error: %w", err)
	}
	passed, detail := sudoDefaultsVerdict(spec, obs)
	return passed, detail, nil
}

// observeSudoDefaults runs the fixed read commands. No rule text reaches a
// command; the only host-derived text is the sudoers path, shell-quoted.
func observeSudoDefaults(ctx context.Context, transport api.Transport) (sudoDefaultsObservation, error) {
	var obs sudoDefaultsObservation
	res, err := transport.Run(ctx, "LC_ALL=C sudo -V 2>/dev/null")
	if err != nil {
		return obs, err
	}
	obs.sudoVExit, obs.sudoVStdout = res.ExitCode, res.Stdout
	if obs.sudoVExit != 0 {
		return obs, nil
	}
	res, err = transport.Run(ctx, "LC_ALL=C sudo -V 2>&1 >/dev/null")
	if err != nil {
		return obs, err
	}
	if res.ExitCode != 0 {
		obs.sudoVExit = res.ExitCode
		return obs, nil
	}
	obs.sudoVStderr = res.Stdout
	res, err = transport.Run(ctx, `grep -E '^[[:space:]]*sudoers[[:space:]]*:' /etc/nsswitch.conf`)
	if err != nil {
		return obs, err
	}
	obs.nsswitchRun, obs.nsswitchRC, obs.nsswitchOut = true, res.ExitCode, res.Stdout
	path := sudoersPath(obs.sudoVStdout)
	if path == "" {
		return obs, nil
	}
	res, err = transport.Run(ctx, "LC_ALL=C cvtsudoers -f json "+shellQuote(path))
	if err != nil {
		return obs, err
	}
	obs.cvtRun, obs.cvtExit, obs.cvtStdout = true, res.ExitCode, res.Stdout
	return obs, nil
}

// sudoersPath returns the path on sudo -V's "Sudoers path:" line, or "".
func sudoersPath(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if m := sudoPathLineRE.FindStringSubmatch(strings.TrimRight(l, "\r")); m != nil {
			return m[1]
		}
	}
	return ""
}

// sudoVLine returns the first sudo -V line matching re, or nil.
func sudoVLine(out string, re *regexp.Regexp) []string {
	for _, l := range strings.Split(out, "\n") {
		if m := re.FindStringSubmatch(strings.TrimRight(l, "\r")); m != nil {
			return m
		}
	}
	return nil
}

// hasSudoVLine reports whether sudo -V printed exactly line.
func hasSudoVLine(out, line string) bool {
	for _, l := range strings.Split(out, "\n") {
		if strings.TrimRight(l, "\r") == line {
			return true
		}
	}
	return false
}

// hasSudoVLinePrefix reports whether a sudo -V line starts with prefix.
func hasSudoVLinePrefix(out, prefix string) bool {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, prefix) {
			return true
		}
	}
	return false
}

// nonFilesSudoersSources returns the nsswitch sources for sudoers other than
// "files". Bracketed action items such as [NOTFOUND=return] are not sources.
func nonFilesSudoersSources(out string) []string {
	var srcs []string
	for _, l := range strings.Split(out, "\n") {
		if i := strings.IndexByte(l, '#'); i >= 0 {
			l = l[:i]
		}
		i := strings.IndexByte(l, ':')
		if i < 0 {
			continue
		}
		inAction := false
		for _, f := range strings.Fields(l[i+1:]) {
			switch {
			case strings.HasPrefix(f, "["):
				inAction = !strings.HasSuffix(f, "]")
				continue
			case inAction:
				inAction = !strings.HasSuffix(f, "]")
				continue
			}
			if f != "files" {
				srcs = append(srcs, f)
			}
		}
	}
	return srcs
}

// cvtsudoersDoc is the part of cvtsudoers' JSON this method reads: each
// Defaults entry, its optional Binding (the scope), and its options.
type cvtsudoersDoc struct {
	Defaults []struct {
		Binding []map[string]interface{} `json:"Binding"`
		Options []map[string]interface{} `json:"Options"`
	} `json:"Defaults"`
}

// sudoDefaultsEntries reports whether any unscoped entry sets option, and the
// bindings of every scoped entry that sets it.
func sudoDefaultsEntries(doc cvtsudoersDoc, option string) (explicit bool, scoped []string) {
	for _, d := range doc.Defaults {
		names := false
		for _, o := range d.Options {
			if _, ok := o[option]; ok {
				names = true
			}
		}
		if !names {
			continue
		}
		if d.Binding == nil {
			explicit = true
			continue
		}
		b, _ := json.Marshal(d.Binding)
		scoped = append(scoped, string(b))
	}
	return explicit, scoped
}

// sudoDefaultsVerdict is the ordered first-match verdict list (spec C-02).
// Every case that is not a proven compliant value FAILs.
func sudoDefaultsVerdict(spec sudoDefaultsSpec, obs sudoDefaultsObservation) (bool, string) {
	// R2: sudo missing, or sudo -V failed.
	if obs.sudoVExit != 0 {
		return false, fmt.Sprintf("sudo_defaults: cannot read sudo's effective defaults (sudo -V exit %d)", obs.sudoVExit)
	}
	// R3: no policy-plugin dump: not root, not sudo's sudoers plugin, or no sudoers path.
	if !hasSudoVLinePrefix(obs.sudoVStdout, sudoSentinel) || sudoersPath(obs.sudoVStdout) == "" {
		return false, "sudo_defaults: sudo -V printed no policy defaults (not root, or not sudo's sudoers plugin)"
	}
	// R4: sudo reported a problem reading sudoers, so it dropped or skipped content.
	if s := strings.TrimSpace(obs.sudoVStderr); s != "" {
		return false, fmt.Sprintf("sudo_defaults: sudo reported a problem reading sudoers: %s", firstLine(s))
	}
	// R5: sudoers also come from a directory service Kensa cannot read.
	if !obs.nsswitchRun || obs.nsswitchRC > 1 {
		return false, fmt.Sprintf("sudo_defaults: cannot read /etc/nsswitch.conf (exit %d)", obs.nsswitchRC)
	}
	if obs.nsswitchRC == 0 {
		if srcs := nonFilesSudoersSources(obs.nsswitchOut); len(srcs) > 0 {
			return false, fmt.Sprintf("sudo_defaults: sudoers also come from %s; Kensa judges local sudoers files only", strings.Join(srcs, ", "))
		}
	}
	// R6: sudo's parser could not enumerate the entries.
	if !obs.cvtRun || obs.cvtExit != 0 {
		return false, fmt.Sprintf("sudo_defaults: cannot enumerate sudoers entries (cvtsudoers exit %d)", obs.cvtExit)
	}
	var doc *cvtsudoersDoc
	if err := json.Unmarshal([]byte(obs.cvtStdout), &doc); err != nil {
		return false, fmt.Sprintf("sudo_defaults: cannot enumerate sudoers entries (cvtsudoers output is not JSON: %v)", err)
	}
	if doc == nil {
		return false, "sudo_defaults: cannot enumerate sudoers entries (cvtsudoers returned null)"
	}
	explicit, scoped := sudoDefaultsEntries(*doc, spec.option)
	// R7: a scoped entry for the option; per-user values are not judged.
	if len(scoped) > 0 {
		return false, fmt.Sprintf("sudo_defaults: scoped Defaults for %s (%s); Kensa does not judge per-user, per-host, runas or command values", spec.option, strings.Join(scoped, ", "))
	}
	value, ok := sudoEffectiveValue(spec.option, obs.sudoVStdout)
	// R8: only sudo's compiled-in default applies.
	if spec.requireExplicit && !explicit {
		return false, fmt.Sprintf("sudo_defaults: %s is not set explicitly in sudoers (compiled default: %s)", spec.option, value)
	}
	// R9: the value sudo uses fails the predicate.
	if !ok {
		return false, fmt.Sprintf("sudo_defaults: %s is %s", spec.option, value)
	}
	if spec.option == "timestamp_timeout" {
		v, _ := strconv.ParseFloat(value, 64)
		if v < 0 {
			return false, fmt.Sprintf("sudo_defaults: timestamp_timeout = %s minutes; a negative value never expires the credential", value)
		}
		if spec.hasMax && v > spec.max {
			return false, fmt.Sprintf("sudo_defaults: timestamp_timeout = %s minutes, expected at most %s", value, strconv.FormatFloat(spec.max, 'f', -1, 64))
		}
		return true, fmt.Sprintf("sudo_defaults: timestamp_timeout = %s minutes", value)
	}
	// An included negation violates the reauthentication rule even if
	// a later entry turns authentication back on for the global default.
	if spec.option == "authenticate" {
		for _, d := range doc.Defaults {
			for _, o := range d.Options {
				if v, found := o["authenticate"]; found && v != true {
					return false, "sudo_defaults: disabled or unknown authentication setting"
				}
			}
		}
	}
	// R10.
	return true, fmt.Sprintf("sudo_defaults: %s = %s", spec.option, value)
}

// sudoEffectiveValue returns the option's value as sudo -V prints it and
// whether it is a value the option can comply with: a parsed number for
// timestamp_timeout, "on" for authenticate and use_pty, an absolute path for logfile. When ok
// is false, value describes what was found, for the detail.
func sudoEffectiveValue(option, out string) (value string, ok bool) {
	switch option {
	case "timestamp_timeout":
		if m := sudoVLine(out, sudoTimeoutLineRE); m != nil {
			return m[1], true
		}
		return "unreadable", false
	case "authenticate":
		if hasSudoVLine(out, "Require users to authenticate by default") {
			return "on", true
		}
		return "off or unreadable", false
	case "use_pty":
		if hasSudoVLine(out, sudoUsePtyLine) {
			return "on", true
		}
		return "off", false
	case "logfile":
		if m := sudoVLine(out, sudoLogfileLineRE); m != nil {
			if strings.HasPrefix(m[1], "/") {
				return m[1], true
			}
			return fmt.Sprintf("%q, not an absolute path", m[1]), false
		}
		return "not set", false
	}
	return "unsupported", false
}
