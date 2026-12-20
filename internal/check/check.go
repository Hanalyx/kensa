// Package check dispatches read-only checks against a remote host to
// determine whether a rule's desired state is already satisfied.
// Each check method maps to one [api.Check.Method] string; multi-check
// composition uses AND semantics via the [api.Check.Checks] slice.
package check

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
)

// compareValue reports whether got satisfies (comparator) expected.
//
// comparator defaults to "==" when empty. For "=="/"!=" the eqInsensitive flag
// selects case-insensitive equality (config_value, which has always used
// strings.EqualFold) vs exact equality (sysctl_value) — preserving the
// existing per-method asymmetry. For the numeric comparators (<,<=,>,>=) both
// operands are parsed as int64; if either side is non-numeric the comparison
// returns false (the check is non-compliant, not an error). The set of valid
// comparators is enforced at rule-load by the value-domain validator, so an
// unrecognized operator here is defensively treated as non-compliant.
func compareValue(got, expected, comparator string, eqInsensitive bool) bool {
	switch comparator {
	case "", "==":
		if eqInsensitive {
			return strings.EqualFold(got, expected)
		}
		return got == expected
	case "!=":
		if eqInsensitive {
			return !strings.EqualFold(got, expected)
		}
		return got != expected
	case "in":
		// expected lists the accepted values, separated by "|".
		for _, m := range strings.Split(expected, "|") {
			if got == m || (eqInsensitive && strings.EqualFold(got, m)) {
				return true
			}
		}
		return false
	case "<", "<=", ">", ">=":
		g, gerr := strconv.ParseInt(strings.TrimSpace(got), 10, 64)
		e, eerr := strconv.ParseInt(strings.TrimSpace(expected), 10, 64)
		if gerr != nil || eerr != nil {
			return false
		}
		switch comparator {
		case "<":
			return g < e
		case "<=":
			return g <= e
		case ">":
			return g > e
		default: // ">="
			return g >= e
		}
	default:
		return false
	}
}

// Run dispatches chk to the appropriate check method and returns a [Result]
// carrying the verdict, a human-readable detail, and the structured
// observation evidence (one [api.CheckEvidence] per command executed). When
// chk.Checks is non-empty the check uses AND composition: all child checks
// must pass and their evidence is concatenated. Individual method dispatch
// errors are returned as errors; transport-level failures are surfaced via the
// error return rather than the bool.
//
// Evidence is captured by wrapping transport in a recorder before dispatch, so
// the individual check functions need no change — they call transport.Run as
// before and the recorder captures what they ran and observed.
func Run(ctx context.Context, transport api.Transport, chk api.Check) (Result, error) {
	if len(chk.Checks) > 0 {
		return runMulti(ctx, transport, chk.Checks)
	}
	rec := &recordingTransport{inner: transport}
	passed, detail, err := dispatch(ctx, rec, chk)
	return Result{Passed: passed, Detail: detail, Evidence: buildEvidence(chk, rec.cmds)}, err
}

// dispatch routes a single check to its method implementation. The check
// functions are unchanged; they each return (passed, detail, error).
func dispatch(ctx context.Context, transport api.Transport, chk api.Check) (bool, string, error) {
	// An invalid definition is ERROR before any command is sent.
	if problems := DefinitionProblems(chk.Method, chk.Params); len(problems) > 0 {
		return false, "", definitionError(chk.Method, problems)
	}
	switch chk.Method {
	case "config_value":
		return checkConfigValue(ctx, transport, chk.Params)
	case "sysctl_value":
		return checkSysctlValue(ctx, transport, chk.Params)
	case "package_installed":
		return checkPackageInstalled(ctx, transport, chk.Params)
	case "package_absent":
		return checkPackageAbsent(ctx, transport, chk.Params)
	case "package_state":
		return checkPackageState(ctx, transport, chk.Params)
	case "dpkg_installed":
		return checkDpkgInstalled(ctx, transport, chk.Params)
	case "dpkg_absent":
		return checkDpkgAbsent(ctx, transport, chk.Params)
	case "apparmor_state":
		return checkApparmorState(ctx, transport, chk.Params)
	case "file_exists":
		return checkFileExists(ctx, transport, chk.Params)
	case "file_absent":
		return checkFileAbsent(ctx, transport, chk.Params)
	case "file_permissions", "file_permission":
		return checkFilePermissions(ctx, transport, chk.Params)
	case "file_content_match":
		return checkFileContentMatch(ctx, transport, chk.Params)
	case "file_content":
		return checkFileContent(ctx, transport, chk.Params)
	case "service_enabled":
		return checkServiceEnabled(ctx, transport, chk.Params)
	case "service_active":
		return checkServiceActive(ctx, transport, chk.Params)
	case "service_state":
		return checkServiceState(ctx, transport, chk.Params)
	case "audit_rule_exists":
		return checkAuditRuleExists(ctx, transport, chk.Params)
	case "sshd_effective_config":
		return checkSshdEffectiveConfig(ctx, transport, chk.Params)
	case "sudo_defaults":
		return checkSudoDefaults(ctx, transport, chk.Params)
	case "mount_option":
		return checkMountOption(ctx, transport, chk.Params)
	case "kernel_module_state":
		return checkKernelModuleState(ctx, transport, chk.Params)
	case "grub_parameter":
		return checkGrubParameter(ctx, transport, chk.Params)
	case "selinux_state":
		return checkSelinuxState(ctx, transport, chk.Params)
	case "systemd_target":
		return checkSystemdTarget(ctx, transport, chk.Params)
	case "set_compare":
		return checkSetCompare(ctx, transport, chk.Params)
	case "pam_stack":
		return checkPAMStack(ctx, transport, chk.Params)
	case "command":
		return checkCommand(ctx, transport, chk.Params)
	default:
		return false, "", fmt.Errorf("check: unknown method %q", chk.Method)
	}
}

// runMulti executes each child check and returns Passed=true only when every
// child passes (AND semantics). Detail combines the individual details,
// separated by semicolons; Evidence concatenates every child's evidence (each
// child's Run wraps the transport in its own recorder, so commands are
// attributed to the right sub-check method).
//
// A child that got no answer (completion.ErrConnectionLost) makes the whole
// check an error, even when another child cleanly failed: a check that got
// no answer reports ERROR, never PASS or FAIL, so a caller sees the missing
// answer and handles it as one. Otherwise a child that cleanly fails
// decides the result even when another child returned an error: under AND,
// one proven failure makes the whole check fail, whatever the other child
// could not establish. Only when no child failed are the errors returned:
// every child's, joined, so errors.Is finds a sentinel such as
// ErrAmbiguousEvidence at any position or depth.
func runMulti(ctx context.Context, transport api.Transport, checks []api.Check) (Result, error) {
	var details []string
	var evidence []api.CheckEvidence
	// Every child error is kept, joined, so errors.Is finds a sentinel such as
	// ErrAmbiguousEvidence whatever its position or nesting depth.
	var errs []error
	allPass := true
	for _, c := range checks {
		sub, err := Run(ctx, transport, c)
		evidence = append(evidence, sub.Evidence...)
		if err != nil {
			errs = append(errs, err)
			details = append(details, err.Error())
			continue
		}
		if sub.Detail != "" {
			details = append(details, sub.Detail)
		}
		if !sub.Passed {
			allPass = false
		}
	}
	for _, err := range errs {
		if errors.Is(err, completion.ErrConnectionLost) {
			return Result{Detail: strings.Join(details, "; "), Evidence: evidence}, joinedError(errs)
		}
	}
	if allPass && len(errs) > 0 {
		return Result{}, joinedError(errs)
	}
	return Result{Passed: allPass, Detail: strings.Join(details, "; "), Evidence: evidence}, nil
}

// joinedError is errors.Join with its parts separated by "; " instead of a
// newline, so a multi check's error stays on one output row.
type joinedError []error

func (e joinedError) Error() string {
	parts := make([]string, len(e))
	for i, err := range e {
		parts[i] = err.Error()
	}
	return strings.Join(parts, "; ")
}

// Unwrap returns the parts, so errors.Is and errors.As search each one.
func (e joinedError) Unwrap() []error { return e }

// stringParam extracts a required string parameter from params.
func stringParam(params api.Params, key string) (string, error) {
	v, ok := params[key]
	if !ok {
		return "", fmt.Errorf("check: missing required param %q", key)
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return "", fmt.Errorf("check: param %q must be a non-empty string, got %T", key, v)
	}
	return s, nil
}

// optionalStringParam extracts an optional string parameter from
// params, returning def when the key is absent or empty.
func optionalStringParam(params api.Params, key, def string) string {
	if v, ok := params[key]; ok {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return def
}

// stringParamPresent returns the string value at key and whether the key was
// present at all — distinct from present-but-empty, which optionalStringParam
// folds into its default. A non-string value reports present with "".
func stringParamPresent(params api.Params, key string) (string, bool) {
	v, ok := params[key]
	if !ok {
		return "", false
	}
	s, _ := v.(string)
	return s, true
}

// firstLine returns the first line of s, trimmed and length-capped, for use in
// a failure detail message.
func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

// checkSysctlValue checks a kernel parameter's running value, read from
// its /proc/sys file (sysctlProcPath). Params: key, expected, comparator.
func checkSysctlValue(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	key, err := stringParam(params, "key")
	if err != nil {
		return false, "", err
	}
	expected, err := stringParam(params, "expected")
	if err != nil {
		return false, "", err
	}
	path, err := sysctlProcPath(key)
	if err != nil {
		return false, "", err
	}
	// The kernel's value is the /proc/sys file sysctl itself reads. A file
	// that is missing or cannot be read holds no value to judge
	// (check-outcome-contract C-03). A read that succeeds with no output is
	// an empty value: the kernel prints only a newline, and the transports
	// drop it.
	res, err := transport.Run(ctx, sysctlCommand(path))
	if err != nil {
		return false, "", fmt.Errorf("check sysctl_value: transport error: %w", err)
	}
	if res.ExitCode != 0 {
		return false, "", fmt.Errorf("check sysctl_value: cannot read %s for %s: the read exited %d: %s",
			path, key, res.ExitCode, brief(res.Stdout, res.Stderr))
	}
	got := strings.TrimSpace(res.Stdout)
	comparator := optionalStringParam(params, "comparator", "==")
	if !compareValue(got, expected, comparator, false) {
		return false, fmt.Sprintf("sysctl_value: %s = %q, expected %s %q", key, got, comparator, expected), nil
	}
	return true, fmt.Sprintf("sysctl_value: %s = %q (%s %q)", key, got, comparator, expected), nil
}

// checkPackageInstalled checks whether a package is installed, trying
// rpm first (RHEL/EL) then dpkg (Debian/Ubuntu). Params: name.
func checkPackageInstalled(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	name, err := stringParam(params, "name")
	if err != nil {
		return false, "", err
	}
	return packagePresence(ctx, transport, "package_installed", name, true)
}

// checkPackageAbsent checks that a package is installed in neither the rpm
// nor the dpkg database. Params: name.
//
// A database answers only when it lists its own package (rpm or dpkg); one
// that does not, on a host that keeps its packages in the other family, is
// left out. The package is absent when at least one database answered and
// none lists it. A query that failed, or a host where no database answered,
// is an error: "not installed" from a database that could not be read is not
// an answer (check-outcome-contract C-01).
func checkPackageAbsent(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	name, err := stringParam(params, "name")
	if err != nil {
		return false, "", err
	}
	return packageAbsence(ctx, transport, "package_absent", name, true)
}

// packageAbsence runs the dpkg query, and the rpm query when withRPM, and
// decides as checkPackageAbsent describes.
func packageAbsence(ctx context.Context, transport api.Transport, method, name string, withRPM bool) (bool, string, error) {
	type reader struct {
		tool  string
		cmd   string
		parse func(string, *api.CommandResult) (pkgFamily, error)
	}
	var readers []reader
	if withRPM {
		readers = append(readers, reader{"rpm", rpmAbsenceCommand(name), parseRPMAbsence})
	}
	readers = append(readers, reader{"dpkg", dpkgAbsenceCommand(name), parseDpkgAbsence})
	var errs []string
	var answered, installedIn []string
	for _, r := range readers {
		res, err := transport.Run(ctx, r.cmd)
		if err != nil {
			return false, "", fmt.Errorf("check %s: transport error: %w", method, err)
		}
		fam, err := r.parse(name, res)
		switch {
		case err != nil:
			errs = append(errs, err.Error())
		case fam == famInstalled:
			answered = append(answered, r.tool)
			installedIn = append(installedIn, r.tool)
		case fam == famAbsent:
			answered = append(answered, r.tool)
		}
	}
	if len(errs) > 0 {
		return false, "", fmt.Errorf("check %s: cannot read the package database for %s: %s", method, name, strings.Join(errs, "; "))
	}
	if len(answered) == 0 {
		return false, "", fmt.Errorf("check %s: no package database on the host answered for %s", method, name)
	}
	if len(installedIn) > 0 {
		return false, fmt.Sprintf("%s: %s is installed but should be absent (%s)", method, name, strings.Join(installedIn, ", ")), nil
	}
	return true, fmt.Sprintf("%s: %s is not installed (%s)", method, name, strings.Join(answered, ", ")), nil
}

// checkDpkgInstalled checks whether a dpkg package is installed.
// Use this in Ubuntu-specific rule implementations as an explicit
// alternative to package_installed. Params: name.
func checkDpkgInstalled(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	name, err := stringParam(params, "name")
	if err != nil {
		return false, "", err
	}
	return packagePresence(ctx, transport, "dpkg_installed", name, false)
}

// checkDpkgAbsent checks that a package is not installed in the dpkg
// database, which must answer for it. Params: name.
func checkDpkgAbsent(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	name, err := stringParam(params, "name")
	if err != nil {
		return false, "", err
	}
	return packageAbsence(ctx, transport, "dpkg_absent", name, false)
}

// checkApparmorState checks whether AppArmor is loaded and enforcing.
// Used on Ubuntu in place of selinux_state. Params: none required;
// optional state (default "enforcing") — "enforcing" or "loaded".
func checkApparmorState(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	want := optionalStringParam(params, "state", "enforcing")
	if want != "enforcing" && want != "loaded" {
		return false, "", fmt.Errorf("check apparmor_state: unsupported state %q (want enforcing or loaded)", want)
	}
	res, err := transport.Run(ctx, aaStatusCommand)
	if err != nil {
		return false, "", fmt.Errorf("check apparmor_state: transport error: %w", err)
	}
	// aa-status(8) defines its exit status: 0 enabled with policy loaded,
	// 1 not enabled, 2 enabled with no policy. 3 (control files not
	// available), 4 (insufficient privileges) and anything else are reads
	// that failed.
	switch {
	case res.ExitCode == 0, res.ExitCode == 2 && want == "loaded":
		return true, fmt.Sprintf("apparmor_state: AppArmor is %s", want), nil
	case res.ExitCode == 1, res.ExitCode == 2:
		return false, fmt.Sprintf("apparmor_state: AppArmor is not %s (aa-status exit %d)", want, res.ExitCode), nil
	}
	return false, "", fmt.Errorf("check apparmor_state: cannot read the AppArmor state: aa-status exited %d", res.ExitCode)
}

// checkFileExists checks whether a path exists on the remote host.
// Params: path.
func checkFileExists(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	path, err := stringParam(params, "path")
	if err != nil {
		return false, "", err
	}
	// `[ -e PATH ]` is also false when the scan identity cannot reach PATH,
	// so absence needs kensa_absent's proof (check-outcome-contract C-02).
	res, err := transport.Run(ctx, fileAbsentCommand(path))
	if err != nil {
		return false, "", fmt.Errorf("check file_exists: transport error: %w", err)
	}
	answers, err := parsePathAnswers(res, 1)
	if err != nil {
		return false, "", fmt.Errorf("check file_exists: cannot tell whether %s exists: %w", path, err)
	}
	switch answers[0] {
	case pathPresent:
		return true, fmt.Sprintf("file_exists: %s exists", path), nil
	case pathAbsent:
		return false, fmt.Sprintf("file_exists: %s does not exist", path), nil
	}
	return false, "", fmt.Errorf("check file_exists: the scan identity cannot read or search the directory that would hold %s, so it cannot tell whether the path exists", path)
}

// checkFileAbsent checks that a path does not exist on the remote host.
// Params: path.
//
// `[ ! -e PATH ]` is also true when a directory above PATH cannot be
// searched or PATH's attributes cannot be read, so the check passes only on
// kensa_absent's proof that the path is missing (a listing that could be
// read and does not hold it), and a path it cannot prove either way is an
// error (check-outcome-contract C-01).
func checkFileAbsent(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	path, err := stringParam(params, "path")
	if err != nil {
		return false, "", err
	}
	res, err := transport.Run(ctx, fileAbsentCommand(path))
	if err != nil {
		return false, "", fmt.Errorf("check file_absent: transport error: %w", err)
	}
	answers, err := parsePathAnswers(res, 1)
	if err != nil {
		return false, "", fmt.Errorf("check file_absent: cannot tell whether %s exists: %w", path, err)
	}
	switch answers[0] {
	case pathPresent:
		return false, fmt.Sprintf("file_absent: %s exists but should be absent", path), nil
	case pathDenied:
		return false, "", fmt.Errorf("check file_absent: the scan identity cannot read or search the directory that would hold %s, so it cannot tell whether the path exists", path)
	}
	return true, fmt.Sprintf("file_absent: %s is absent", path), nil
}

// checkFilePermissions checks the permissions, and optionally the
// owner and group, of a file. Params: path, optionally mode (octal
// string like "0644"), owner, and group. At least one of mode, owner,
// or group must be specified.
func checkFilePermissions(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	path, err := stringParam(params, "path")
	if err != nil {
		return false, "", err
	}
	mode := optionalStringParam(params, "mode", "")
	owner := optionalStringParam(params, "owner", "")
	group := optionalStringParam(params, "group", "")
	if mode == "" && owner == "" && group == "" {
		return false, "", fmt.Errorf("check file_permissions: at least one of 'mode', 'owner', or 'group' is required")
	}

	res, err := transport.Run(ctx, fileStatCommand(path))
	if err != nil {
		return false, "", fmt.Errorf("check file_permissions: transport error: %w", err)
	}
	answer, rest, err := fileAnswer(res)
	if err != nil {
		return false, "", fmt.Errorf("check file_permissions: cannot read %s: %w", path, err)
	}
	switch answer {
	case pathAbsent:
		return false, fmt.Sprintf("file_permissions: %s does not exist", path), nil
	case pathDenied:
		return false, "", fmt.Errorf("check file_permissions: the scan identity cannot reach %s, so its mode and owner cannot be read", path)
	}
	var m []string
	if len(rest) == 1 {
		m = statLine.FindStringSubmatch(rest[0])
	}
	if m == nil {
		return false, "", fmt.Errorf("check file_permissions: stat gave no mode and owner for %s: %s", path, brief(strings.Join(rest, "\n"), res.Stderr))
	}
	gotMode, gotOwner, gotGroup := m[1], m[2], m[3]

	// Normalize: strip leading zeros from both sides for comparison.
	wantMode := strings.TrimLeft(mode, "0")
	if wantMode == "" {
		wantMode = "0"
	}
	gotModeNorm := strings.TrimLeft(gotMode, "0")
	if gotModeNorm == "" {
		gotModeNorm = "0"
	}

	var failures []string
	if mode != "" && gotModeNorm != wantMode {
		failures = append(failures, fmt.Sprintf("mode %s (want %s)", gotMode, mode))
	}
	if owner != "" && gotOwner != owner {
		failures = append(failures, fmt.Sprintf("owner %s (want %s)", gotOwner, owner))
	}
	if group != "" && gotGroup != group {
		failures = append(failures, fmt.Sprintf("group %s (want %s)", gotGroup, group))
	}
	if len(failures) > 0 {
		return false, fmt.Sprintf("file_permissions: %s: %s", path, strings.Join(failures, ", ")), nil
	}
	return true, fmt.Sprintf("file_permissions: %s mode=%s owner=%s group=%s", path, gotMode, gotOwner, gotGroup), nil
}

// checkFileContentMatch checks whether a file's content matches a
// regular expression. Params: path, pattern.
func checkFileContentMatch(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	path, err := stringParam(params, "path")
	if err != nil {
		return false, "", err
	}
	pattern, err := stringParam(params, "pattern")
	if err != nil {
		return false, "", err
	}
	found, err := fileGrep(ctx, transport, "file_content_match", path, "-qE", pattern)
	if err != nil {
		return false, "", err
	}
	if !found {
		return false, fmt.Sprintf("file_content_match: pattern %q not found in %s", pattern, path), nil
	}
	return true, fmt.Sprintf("file_content_match: pattern %q found in %s", pattern, path), nil
}

// fileGrep reports whether grep with flags finds pattern in path. A path
// proved absent has no match; one the scan identity cannot reach or read,
// or a grep that exits with neither 0 (match) nor 1 (no match), is an error.
func fileGrep(ctx context.Context, transport api.Transport, method, path, flags, pattern string) (bool, error) {
	res, err := transport.Run(ctx, fileGrepCommand(path, flags, pattern))
	if err != nil {
		return false, fmt.Errorf("check %s: transport error: %w", method, err)
	}
	answer, rest, err := fileAnswer(res)
	if err != nil {
		return false, fmt.Errorf("check %s: cannot read %s: %w", method, path, err)
	}
	switch answer {
	case pathAbsent:
		return false, nil
	case pathDenied:
		return false, fmt.Errorf("check %s: the scan identity cannot reach %s, so its content cannot be read", method, path)
	}
	if len(rest) == 1 {
		switch rest[0] {
		case "kensa-grep 0":
			return true, nil
		case "kensa-grep 1":
			return false, nil
		}
	}
	return false, fmt.Errorf("check %s: cannot read %s: grep gave no answer: %s", method, path, brief(strings.Join(rest, "\n"), res.Stderr))
}

// serviceCountsAsEnabled classifies `systemctl is-enabled` output for a
// "must be enabled" control. A unit with no [Install] section cannot be
// `enabled`, yet these states are on-by-design and satisfy the requirement:
//
//	static    — socket/bus/dependency-activated (e.g. systemd-journald on RHEL)
//	generated — created by a systemd generator (e.g. an fstab-derived mount)
//
// A naive strings.Contains(out,"enabled") FALSE-FAILs both — the
// journald-service-enabled false-FAIL on compliant RHEL hosts.
//
// `indirect` and `alias` are deliberately NOT here: per systemd, `indirect`
// means the queried unit itself is NOT [Install]-enabled (it merely has a
// non-empty Also=), and `alias` does not guarantee the target is enabled —
// counting either as enabled would turn a genuine "not enabled" FAIL into a
// false PASS. disabled, masked, and linked do NOT count as enabled.
func serviceCountsAsEnabled(status string) bool {
	switch strings.TrimSpace(status) {
	case "enabled", "enabled-runtime", "static", "generated":
		return true
	}
	return false
}

// serviceExplicitlyEnabled reports whether a unit is enabled VIA an [Install]
// section — the only states a "must be disabled" control may FAIL on. A static
// or indirect unit cannot be disabled and is not explicitly enabled, so it must
// NOT trip a "should not be enabled" assertion.
func serviceExplicitlyEnabled(status string) bool {
	switch strings.TrimSpace(status) {
	case "enabled", "enabled-runtime":
		return true
	}
	return false
}

// checkServiceEnabled checks whether a systemd service is enabled.
// Params: name.
func checkServiceEnabled(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	name, err := stringParam(params, "name")
	if err != nil {
		return false, "", err
	}
	out, err := enabledState(ctx, transport, "service_enabled", name, serviceCountsAsEnabled)
	if err != nil {
		return false, "", err
	}
	if !serviceCountsAsEnabled(out) {
		return false, fmt.Sprintf("service_enabled: %s is not enabled (status: %q)", name, out), nil
	}
	return true, fmt.Sprintf("service_enabled: %s is enabled", name), nil
}

// enabledState returns the state `systemctl is-enabled` prints for name.
// When decides(state) is false, the state settles the requirement only if
// systemctl saw every unit directory: it skips one it cannot read, so it
// can miss the link that enables the unit or the one that masks it
// (unitFilesReadable). No state, or "not-found", also needs proof that no
// directory holds the unit's file: systemd before 254 answers for a unit
// with no file with nothing on stdout and exit 1, the same as for a read
// that failed, and later versions print "not-found" also for a file they
// could not reach. A unit proved absent is "not-found".
func enabledState(ctx context.Context, transport api.Transport, method, name string, decides func(string) bool) (string, error) {
	res, err := transport.Run(ctx, isEnabledCommand(name))
	if err != nil {
		return "", fmt.Errorf("check %s: transport error: %w", method, err)
	}
	out := strings.TrimSpace(res.Stdout)
	if decides(out) {
		return out, nil
	}
	noState := !isEnabledStates[out] || out == "not-found"
	if noState && (res.ExitCode == 0 || res.ExitCode == 126 || res.ExitCode == 127 || (out != "" && out != "not-found")) {
		return "", fmt.Errorf("check %s: cannot read whether %s is enabled: systemctl is-enabled exited %d with no unit state: %s",
			method, name, res.ExitCode, brief(res.Stdout, res.Stderr))
	}
	if err := unitFilesReadable(ctx, transport, name, noState); err != nil {
		return "", fmt.Errorf("check %s: cannot read whether %s is enabled: %w", method, name, err)
	}
	if noState {
		out = "not-found"
	}
	return out, nil
}

// checkServiceActive checks whether a systemd service is active.
// Params: name.
func checkServiceActive(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	name, err := stringParam(params, "name")
	if err != nil {
		return false, "", err
	}
	res, err := transport.Run(ctx, isActiveCommand(name))
	if err != nil {
		return false, "", fmt.Errorf("check service_active: transport error: %w", err)
	}
	out, err := isActiveAnswer("service_active", name, res)
	if err != nil {
		return false, "", err
	}
	if res.ExitCode != 0 {
		return false, fmt.Sprintf("service_active: %s is not active (status: %q)", name, out), nil
	}
	return true, fmt.Sprintf("service_active: %s is active", name), nil
}

// checkCommand runs an arbitrary command and checks the exit code and
// optionally the output. Params:
//
//	cmd / run           string  command to execute (required; "run" is the corpus alias)
//	expected_output /
//	  expected_stdout   string  optional output assertion: an empty value asserts
//	                            the command produced no output (the "find ... |
//	                            head -1" no-violations idiom); a non-empty value
//	                            asserts that value appears as a substring of stdout
//	expected_exit       int     optional expected exit code (default 0)
func checkCommand(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	// Accept both "cmd" (internal) and "run" (corpus convention).
	rawCmd := optionalStringParam(params, "cmd", "")
	if rawCmd == "" {
		rawCmd = optionalStringParam(params, "run", "")
	}
	if rawCmd == "" {
		return false, "", fmt.Errorf("check: missing required param \"cmd\"")
	}

	// Accept both "expected_output" and "expected_stdout" (output wins when both
	// keys are set). Key presence is read directly because an explicitly empty
	// value is a real assertion ("produced no output") distinct from the key
	// being absent — a distinction optionalStringParam cannot express.
	expectedOutput, expectOutput := stringParamPresent(params, "expected_output")
	if !expectOutput {
		expectedOutput, expectOutput = stringParamPresent(params, "expected_stdout")
	}

	// Optional expected exit code (default 0).
	expectedExit := 0
	if v, ok := params["expected_exit"]; ok {
		switch n := v.(type) {
		case int:
			expectedExit = n
		case float64:
			expectedExit = int(n)
		}
	}

	// A rule may nominate one exit code meaning "I cannot reach a verdict",
	// normally because the operator has not supplied something only they can.
	// Opt-in: without the param, every exit code keeps its current meaning.
	//
	// This exists so a command check can say what set_compare already could.
	// Before it, the only ways out of a command check were pass, fail and
	// broken, so a rule needing an operator-declared value had to pick one of
	// three wrong answers. A policy threshold Kensa has no basis to choose is
	// the case: shipping a default would decide it for the site, and failing
	// would call an unconfigured host non-compliant.
	notAssessableExit, hasNA := intParam(params, "not_assessable_exit")
	// A completed shell command can still report that a required read failed.
	// Reject ambiguous definitions before asking the host to run anything.
	errorExit, valid := intParam(params, "error_exit")
	raw, hasErrorExit := params["error_exit"]
	if hasErrorExit {
		n, floating := raw.(float64)
		if !valid || errorExit < 1 || errorExit > 255 || (floating && n != float64(errorExit)) ||
			errorExit == expectedExit || (hasNA && errorExit == notAssessableExit) {
			return false, "", fmt.Errorf("check command: error_exit must be an integer from 1 to 255 distinct from expected_exit and not_assessable_exit")
		}
	}

	res, err := transport.Run(ctx, rawCmd)
	if err != nil {
		return false, "", fmt.Errorf("check command: transport error: %w", err)
	}
	// Checked before the pass/fail comparison, because "I cannot tell" is not a
	// verdict this code should then go on to interpret.
	if hasErrorExit && res.ExitCode == errorExit {
		return false, "", fmt.Errorf("check command: required read failed (exit %d)", errorExit)
	}
	if hasNA && res.ExitCode == notAssessableExit {
		detail := strings.TrimSpace(res.Stdout)
		if detail == "" {
			detail = "the check reported it cannot assess this host"
		}
		// No skip reason: one exit code can mean different things in one
		// script (a value the operator has not declared, or a host that
		// cannot be read), and the check cannot tell which.
		return false, "", fmt.Errorf("%w: %s", ErrNotAssessable, detail)
	}
	if res.ExitCode != expectedExit {
		return false, fmt.Sprintf("command: %q exited with code %d (expected %d)", rawCmd, res.ExitCode, expectedExit), nil
	}
	if expectOutput {
		if strings.TrimSpace(expectedOutput) == "" {
			// Empty assertion: the command must have produced no output.
			if strings.TrimSpace(res.Stdout) != "" {
				return false, fmt.Sprintf("command: %q expected no output, got %q", rawCmd, firstLine(res.Stdout)), nil
			}
		} else if !strings.Contains(res.Stdout, expectedOutput) {
			return false, fmt.Sprintf("command: output does not contain %q", expectedOutput), nil
		}
	}
	return true, fmt.Sprintf("command: %q passed", rawCmd), nil
}

// checkPackageState checks package presence or absence via rpm.
// Params: name, state ("present" → installed, "absent" → not installed).
func checkPackageState(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	// Validate that 'name' is present before dispatching.
	if _, err := stringParam(params, "name"); err != nil {
		return false, "", err
	}
	state := optionalStringParam(params, "state", "present")
	if state == "absent" {
		return checkPackageAbsent(ctx, transport, params)
	}
	return checkPackageInstalled(ctx, transport, params)
}

// checkFileContent checks whether a file's content matches an expected
// literal string (not a regex). Params: path, expected_content.
func checkFileContent(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	path, err := stringParam(params, "path")
	if err != nil {
		return false, "", err
	}
	expected, err := stringParam(params, "expected_content")
	if err != nil {
		return false, "", err
	}
	found, err := fileGrep(ctx, transport, "file_content", path, "-qF", expected)
	if err != nil {
		return false, "", err
	}
	if !found {
		return false, fmt.Sprintf("file_content: expected content not found in %s", path), nil
	}
	return true, fmt.Sprintf("file_content: expected content found in %s", path), nil
}

// checkServiceState checks a service's enabled and/or active state.
// Params: name, enabled (bool, optional), active (bool, optional); at least
// one of the two. All specified conditions must pass (AND semantics).
//
// Both conditions are read before either decides, so a read that failed
// gives ERROR even when the other condition fails (check-outcome-contract
// C-01). A "must not be enabled" or "must not be active" condition passes
// only on an answer: a state word systemctl documents, or, for enabled, proof
// that the unit has no unit file. Before, any systemctl that did not answer
// (not installed, no running systemd) passed both. The "must be" directions
// keep their behavior: a missing answer fails them.
func checkServiceState(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	name, err := stringParam(params, "name")
	if err != nil {
		return false, "", err
	}

	var details, fails []string

	if wantEnabled, ok := params["enabled"]; ok {
		want, _ := wantEnabled.(bool)
		decides := serviceCountsAsEnabled
		if !want {
			decides = serviceExplicitlyEnabled
		}
		out, err := enabledState(ctx, transport, "service_state", name, decides)
		if err != nil {
			return false, "", err
		}
		// want=enabled is satisfied by static/generated units (on-by-design, no
		// [Install]); indirect/alias are NOT (the queried unit isn't itself
		// enabled). want=disabled fails only on units enabled via an [Install]
		// section. See serviceCountsAsEnabled / serviceExplicitlyEnabled.
		switch {
		case want && !serviceCountsAsEnabled(out):
			fails = append(fails, fmt.Sprintf("service_state: %s is not enabled (status: %q)", name, out))
		case !want && serviceExplicitlyEnabled(out):
			fails = append(fails, fmt.Sprintf("service_state: %s is enabled but should not be (status: %q)", name, out))
		case want:
			details = append(details, name+" enabled")
		default:
			details = append(details, name+" not enabled")
		}
	}

	if wantActive, ok := params["active"]; ok {
		want, _ := wantActive.(bool)
		res, err := transport.Run(ctx, isActiveCommand(name))
		if err != nil {
			return false, "", fmt.Errorf("check service_state: transport error: %w", err)
		}
		out, err := isActiveAnswer("service_state", name, res)
		if err != nil {
			return false, "", err
		}
		isActive := res.ExitCode == 0
		switch {
		case want && !isActive:
			fails = append(fails, fmt.Sprintf("service_state: %s is not active (status: %q)", name, out))
		case !want && isActive:
			fails = append(fails, fmt.Sprintf("service_state: %s is active but should not be", name))
		case want:
			details = append(details, "active")
		default:
			details = append(details, "not active")
		}
	}

	if len(fails) > 0 {
		return false, strings.Join(fails, "; "), nil
	}
	return true, fmt.Sprintf("service_state: %s %s", name, strings.Join(details, ", ")), nil
}

// unitFilesReadable returns nil when the scan identity can read every unit
// directory, so systemctl's answer covers all of them. When needAbsent, it
// also requires that no directory holds the unit's file: systemd before 254
// answers is-enabled for a unit with no file with nothing on stdout and
// exit 1, the same as for a read that failed, and later versions print
// "not-found" also for a file they could not reach, so the absence is
// proved from the directories.
func unitFilesReadable(ctx context.Context, transport api.Transport, name string, needAbsent bool) error {
	answers, err := readUnitFiles(ctx, transport, name)
	if err != nil {
		return err
	}
	for _, a := range answers {
		switch {
		case a == pathDenied:
			return fmt.Errorf("the scan identity cannot read every unit directory, so systemctl's answer may leave out what it could not see")
		case a == pathPresent && needAbsent:
			return fmt.Errorf("systemctl gave no state for a unit whose file exists")
		}
	}
	return nil
}

// checkAuditRuleExists verifies that an audit rule is present in the
// effective kernel ruleset loaded by auditd, read with auditctl -l.
//
// A line passes when some loaded rule covers it (auditRuleCovers): the same
// action and list, the same filters once names and aliases are resolved on
// the target, the same path or dir field and perm, and for an always rule a
// syscall mask that contains the requirement's. A loaded rule over more
// syscalls records every event the requirement asks for, so it passes; it
// is not a duplicate of the requirement, which is a separate question the
// audit_rule_set guard asks (AuditRuleIdentity). The key label does not
// decide compliance: a host that audits writes to /etc/passwd under another
// key is compliant, and a rule that needs its own key says so with
// key_required.
//
// When a loaded line may cover a requirement line but the listing cannot
// show it, the check reports ErrAmbiguousEvidence (an ErrNotAssessable)
// rather than pass or fail: a scan reports it as skipped, and remediate
// leaves the host unchanged. The main case is an arch-less watch: auditctl
// -l prints a path= rule and a dir= rule on the same file or directory both
// as -w, and they record different events.
//
// Open limit: rule order is not modeled. A never rule loaded ahead of a
// covering always rule suppresses that rule's records, and the check does
// not detect it.
//
// Params: rule (full audit rule string, one or more lines); key_required
// (optional bool, default false: when true, every line must also be loaded
// under its own -k key).
func checkAuditRuleExists(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	rule, err := stringParam(params, "rule")
	if err != nil {
		return false, "", err
	}
	keyRequired := false
	if v, ok := params["key_required"]; ok {
		b, isBool := v.(bool)
		if !isBool {
			return false, "", fmt.Errorf("check audit_rule_exists: key_required must be a boolean, got %T", v)
		}
		keyRequired = b
	}

	res, err := transport.Run(ctx, "auditctl -l")
	if err != nil {
		return false, "", fmt.Errorf("check audit_rule_exists: transport error: %w", err)
	}
	// A non-zero exit means the loaded ruleset could not be READ, which is not
	// the same as the rule being absent. What it is depends on whether
	// auditctl is installed, which a probe decides, not the error text
	// (check-outcome-contract C-02):
	//
	//   - auditctl is installed: the read failed or was denied. ERROR.
	//   - auditctl is not installed: no audit rule is loaded, because
	//     auditctl is what loads them. Contract C-03 lists audit_rule_exists
	//     as the one method where an absent reporting program is FAIL.
	//
	// The case that forced the distinction: on RHEL 10 `auditctl` moved out of
	// the `audit` package into `audit-rules`, which a stock install does not
	// pull in. This used to be a skip (not assessable), which hid an audit
	// configuration with no rules loaded.
	if !res.OK() {
		probe, err := transport.Run(ctx, auditctlPresentCommand)
		if err != nil {
			return false, "", fmt.Errorf("check audit_rule_exists: transport error: %w", err)
		}
		if probe.ExitCode == 0 {
			return false, "", fmt.Errorf("check audit_rule_exists: cannot read the loaded audit ruleset: auditctl -l exited %d: %s",
				res.ExitCode, brief(res.Stdout, res.Stderr))
		}
		return false, "audit_rule_exists: auditctl is not installed, so no audit rule is loaded; " +
			"on RHEL 10 auditctl ships in the 'audit-rules' package, which a stock install omits", nil
	}
	loaded := strings.Split(res.Stdout, "\n")

	// A rule may carry several lines — e.g. a syscall control's b32 + b64
	// variants, or EPERM + EACCES pairs. Every line must be present.
	reqs := auditRequirementLines(rule)
	target, err := readAuditCoverageTarget(ctx, transport, append(append([]string{}, reqs...), loaded...))
	if err != nil {
		return false, "", fmt.Errorf("check audit_rule_exists: read the host facts audit rules depend on: %w", err)
	}

	var otherKey, unsure []string
	for _, line := range reqs {
		v, got, why := auditLineCoverage(line, loaded, target, keyRequired)
		switch v {
		case auditLineOwnKey:
		case auditLineOtherKey:
			otherKey = append(otherKey, got)
		case auditLineAmbiguous:
			unsure = append(unsure, fmt.Sprintf("%s (%s)", normaliseAuditRule(line), why))
		default:
			if keyRequired {
				return false, fmt.Sprintf("audit_rule_exists: rule line not loaded under its own key (key_required): %s", normaliseAuditRule(line)), nil
			}
			return false, fmt.Sprintf("audit_rule_exists: rule line not loaded: %s%s", normaliseAuditRule(line),
				auditPermClassDetail(line, loaded)), nil
		}
	}
	if len(unsure) > 0 {
		what := "this line is"
		if len(unsure) > 1 {
			what = fmt.Sprintf("these %d lines are", len(unsure))
		}
		return false, "", fmt.Errorf("%w. The loaded rules cannot show that %s covered: %s.%s",
			ErrAmbiguousEvidence, what, strings.Join(unsure, "; "), auditWatchKindNote(unsure))
	}
	if len(otherKey) > 0 {
		return true, fmt.Sprintf("audit_rule_exists: all rule actions present in loaded ruleset; %d line(s) audited under another key: %s",
			len(otherKey), strings.Join(otherKey, "; ")), nil
	}
	return true, "audit_rule_exists: all rule lines present in loaded ruleset", nil
}

// auditWatchKindNote explains the watch case in plain terms. The skipped
// verdict it produces has a different cause from the other not-assessable
// cases, where the operator has something to supply: here the listing
// itself cannot show the answer.
func auditWatchKindNote(unsure []string) string {
	for _, u := range unsure {
		if strings.Contains(u, auditWatchKindUnknown) {
			return " auditctl -l prints a path= watch and a dir= rule on the same file or directory the same way, " +
				"as -w. The two record different events. A dir= rule on a directory covers everything below it. " +
				"A dir= rule on a file stops recording once the file is replaced by rename. This listing cannot " +
				"tell them apart, so coverage is not proven."
		}
	}
	return ""
}

type auditLineVerdict int

const (
	auditLineMissing auditLineVerdict = iota
	auditLineOwnKey
	auditLineOtherKey
	auditLineAmbiguous
)

// auditLineCoverage finds the best loaded line for one requirement line:
// covered under its own key, then covered under another key (unless
// keyRequired), then a line that may cover it, then none.
func auditLineCoverage(line string, loaded []string, t *AuditTarget, keyRequired bool) (auditLineVerdict, string, string) {
	req := parseAuditK(line, auditSource)
	if !req.ok {
		return auditLineMissing, "", "not an audit rule"
	}
	other, why := "", ""
	ambiguous := false
	for _, l := range loaded {
		got := parseAuditK(l, auditLoaded)
		if !got.ok {
			continue
		}
		c, w := auditRuleCovers(req, got, t)
		ownKey := auditKeysCover(req.keys, got.keys)
		switch {
		case c == AuditCovered && ownKey:
			return auditLineOwnKey, strings.TrimSpace(l), ""
		case c == AuditCovered && !keyRequired && other == "":
			other = strings.TrimSpace(l)
		case c == AuditCoverAmbiguous && (ownKey || !keyRequired) && !ambiguous:
			ambiguous, why = true, w
		}
	}
	switch {
	case other != "":
		return auditLineOtherKey, other, ""
	case ambiguous:
		return auditLineAmbiguous, "", why
	}
	return auditLineMissing, "", ""
}

// auditKeysCover reports whether got carries every key want names. A rule
// with no key is covered under any key.
func auditKeysCover(want, got []string) bool {
	have := map[string]bool{}
	for _, k := range got {
		have[k] = true
	}
	for _, k := range want {
		if !have[k] {
			return false
		}
	}
	return true
}

// auditPermClassDetail explains a perm-class rule's miss: for the loaded line
// with the same arch and filters whose syscalls come closest to a captured
// list, the syscalls it lacks. Empty when the rule is not a perm-class rule or
// no loaded line has the same arch and filters.
func auditPermClassDetail(rule string, loaded []string) string {
	want := parseAuditRule(rule)
	if want.permRest == "" || !want.noSyscalls {
		return ""
	}
	var best []string
	bestLine := ""
	for _, l := range loaded {
		got := parseAuditRule(l)
		if got.permRest != want.permRest || got.syscalls["all"] {
			continue
		}
		miss := auditPermClassMissing(want.arch, want.perm, got.syscalls)
		if bestLine == "" || len(miss) < len(best) {
			best, bestLine = miss, strings.TrimSpace(l)
		}
	}
	switch {
	case bestLine == "":
		return ""
	case len(best) == 0:
		return fmt.Sprintf(" (no captured syscall list for arch %s perm %s; closest loaded line: %s)",
			want.arch, want.perm, bestLine)
	default:
		return fmt.Sprintf(" (closest loaded line lacks syscalls %s: %s)", strings.Join(best, ","), bestLine)
	}
}

// auditPermClassMissing returns nil when syscalls contains one whole captured
// list for arch and perm, and otherwise the syscalls missing from the closest
// list. A pair with no captured list returns a non-nil empty result: there is
// nothing to compare against, so it never matches.
func auditPermClassMissing(arch, perm string, syscalls map[string]bool) []string {
	lists := auditPermClass[arch][perm]
	if len(lists) == 0 {
		return []string{}
	}
	var best []string
	for _, list := range lists {
		var miss []string
		for _, sc := range list {
			if !syscalls[sc] {
				miss = append(miss, sc)
			}
		}
		if len(miss) == 0 {
			return nil
		}
		if best == nil || len(miss) < len(best) {
			best = miss
		}
	}
	return best
}

// auditRuleForm is one audit rule line reduced to the kernel rule it loads.
// rule is the canonical form without the key, or "" when the line is not a
// watch (-w) or a syscall rule (-a/-A); keys holds the -k and -F key= labels.
type auditRuleForm struct {
	rule string
	keys map[string]bool
	// For a syscall rule with an arch=, a path= or dir= filter and a perm
	// filter: permRest is the canonical form without its syscalls, arch and
	// perm name the auditPermClass entry, and syscalls is the syscall set.
	// noSyscalls says the line named no -S at all, so auditctl loads it with
	// the auditPermClass list. Empty otherwise.
	permRest   string
	arch, perm string
	syscalls   map[string]bool
	noSyscalls bool
}

// parseAuditRule reduces an audit rule line to its canonical form: "-k k"
// and "-F key=k" are the key; auid!=unset, auid!=-1 and auid!=4294967295 are
// one value; a -C comparison's sides are ordered; "exit,always" and
// "always,exit" are one action and list, and -A is read as -a; syscall lists
// and permission letters are sets; an exit rule with no -S is "-S all"; and
// a path= or dir= rule with no arch, no syscalls and only a perm filter is
// the watch it loads as.
func parseAuditRule(line string) auditRuleForm {
	form := auditRuleForm{keys: map[string]bool{}}
	fields := splitAuditFlags(strings.Fields(line))
	var (
		isWatch, isSyscall     bool
		watchPath, watchPerm   string
		action, list           string
		syscalls               = map[string]bool{}
		filters                = map[string]bool{}
		pathTok, permTok, arch string
		dirTok                 string
		namedSyscalls          bool
	)
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		next := ""
		if i+1 < len(fields) {
			next = fields[i+1]
		}
		switch f {
		case "-w":
			isWatch, watchPath = true, canonAuditPath(next)
			i++
		case "-p":
			watchPerm = canonAuditPerm(next)
			i++
		case "-a", "-A":
			isSyscall = true
			for _, part := range strings.Split(next, ",") {
				switch part {
				case "always", "never":
					action = part
				default:
					list = part
				}
			}
			i++
		case "-S":
			namedSyscalls = true
			for _, sc := range strings.Split(next, ",") {
				if sc != "" {
					syscalls[sc] = true
				}
			}
			i++
		case "-F":
			i++
			if strings.HasPrefix(next, "key=") {
				form.keys[strings.TrimPrefix(next, "key=")] = true
				continue
			}
			name, tok := canonAuditFilter(next)
			switch name {
			case "path":
				pathTok = tok
			case "dir":
				dirTok = tok
			case "perm":
				permTok = tok
			case "arch":
				arch = tok
			}
			filters[tok] = true
		case "-C":
			filters["-C "+canonAuditCompare(next)] = true
			i++
		case "-k":
			form.keys[next] = true
			i++
		}
	}

	if isSyscall && list == "exit" && (len(syscalls) == 0 || syscalls["all"]) {
		syscalls = map[string]bool{"all": true}
		// A path= or dir= rule over every syscall with only a perm filter is
		// the kernel rule -w loads on a file or a directory, and auditctl -l
		// prints it as -w. The kernel answers "Rule exists" for -w and the
		// path= rule on one file, and for -w and the dir= rule on one
		// directory, so each pair is one kernel rule (C-03).
		target := pathTok
		if target == "" {
			target = dirTok
		}
		if action == "always" && arch == "" && target != "" && (pathTok == "" || dirTok == "") &&
			permTok != "" && len(filters) == 2 {
			isSyscall, isWatch = false, true
			watchPath = target[strings.IndexByte(target, '=')+1:]
			watchPerm = permTok[strings.IndexByte(permTok, '=')+1:]
			filters = map[string]bool{}
		}
	}

	switch {
	case isWatch && watchPath != "":
		if watchPerm == "" {
			watchPerm = "rwxa"
		}
		form.rule = "-w " + watchPath + " -p " + watchPerm
		if len(filters) > 0 {
			form.rule += " " + strings.Join(sortedKeys(filters), " ")
		}
	case isSyscall:
		rest := "-a " + action + "," + list
		if len(filters) > 0 {
			rest += " " + strings.Join(sortedKeys(filters), " ")
		}
		form.rule = "-a " + action + "," + list + " -S " + strings.Join(sortedKeys(syscalls), ",")
		if len(filters) > 0 {
			form.rule += " " + strings.Join(sortedKeys(filters), " ")
		}
		// Only an equality arch filter names the arch whose syscalls the
		// list holds; arch!=b64 covers the other arch.
		if list == "exit" && strings.HasPrefix(arch, "-F arch=") && (pathTok != "" || dirTok != "") &&
			permTok != "" {
			form.permRest = rest
			form.arch = strings.TrimPrefix(arch, "-F arch=")
			form.perm = permTok[strings.IndexByte(permTok, '=')+1:]
			form.syscalls = syscalls
			form.noSyscalls = !namedSyscalls
		}
	}
	return form
}

// canonAuditFilter returns a -F field's name and its canonical "-F" token.
// An unset id (unset, -1 or 4294967295, which libaudit parses to one value)
// is written -1, and perm letters in rwxa order.
func canonAuditFilter(tok string) (string, string) {
	idx := strings.IndexAny(tok, "!=<>&")
	if idx <= 0 {
		return tok, "-F " + tok
	}
	name, rest := tok[:idx], tok[idx:]
	op := ""
	for _, o := range []string{"!=", ">=", "<=", "&=", "=", ">", "<", "&"} {
		if strings.HasPrefix(rest, o) {
			op = o
			break
		}
	}
	value := strings.TrimPrefix(rest, op)
	switch {
	case value == "unset" || value == "4294967295":
		value = "-1"
	case name == "perm":
		value = canonAuditPerm(value)
	case name == "path" || name == "dir":
		value = canonAuditPath(value)
	}
	return name, "-F " + name + op + value
}

// canonAuditPath drops trailing slashes from a watched path, so
// /etc/sudoers.d/ and /etc/sudoers.d compare equal. auditctl -l may print a
// watch without the slash it was written with. The root path stays "/".
func canonAuditPath(p string) string {
	if t := strings.TrimRight(p, "/"); t != "" {
		return t
	}
	return p
}

// splitAuditFlags separates a flag from an argument written against it,
// such as -Farch=b64, -Sexecve or -pwa, which auditctl's option parser
// accepts, into the two tokens the parser below expects.
func splitAuditFlags(fields []string) []string {
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if len(f) > 2 && f[0] == '-' && strings.IndexByte("wpaASFCk", f[1]) >= 0 {
			out = append(out, f[:2], f[2:])
			continue
		}
		out = append(out, f)
	}
	return out
}

// canonAuditCompare orders the two sides of a -C comparison. libaudit parses
// "euid!=uid" and "uid!=euid" into one comparison; -C accepts only = and !=.
func canonAuditCompare(tok string) string {
	op := "!="
	idx := strings.Index(tok, op)
	if idx < 0 {
		op = "="
		idx = strings.Index(tok, op)
	}
	if idx <= 0 {
		return tok
	}
	left, right := tok[:idx], tok[idx+len(op):]
	if right < left {
		left, right = right, left
	}
	return left + op + right
}

// canonAuditPerm writes audit permission letters in rwxa order, the order
// auditctl -l prints them. A value with any other character is kept as
// written, so it never compares equal to a valid one by accident.
func canonAuditPerm(p string) string {
	if strings.Trim(p, "rwxa") != "" {
		return p
	}
	var b strings.Builder
	for _, c := range "rwxa" {
		if strings.ContainsRune(p, c) {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// sortedKeys returns a set's members in sorted order.
func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// normaliseAuditRule collapses whitespace in a rule string for comparison.
func normaliseAuditRule(s string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}

// checkSshdEffectiveConfig checks a key's value in the effective sshd
// configuration as reported by `sshd -T`. Params: key, expected.
func checkSshdEffectiveConfig(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	key, err := stringParam(params, "key")
	if err != nil {
		return false, "", err
	}
	expected, err := stringParam(params, "expected")
	if err != nil {
		return false, "", err
	}

	// sshd -T prints every setting, one "key value" per line with the key in
	// lower case, and exits non-zero when it cannot (a bad configuration,
	// host keys it cannot read, sshd not installed). Its status is read
	// directly, not through a pipe.
	res, err := transport.Run(ctx, sshdCommand)
	if err != nil {
		return false, "", fmt.Errorf("check sshd_effective_config: transport error: %w", err)
	}
	if res.ExitCode != 0 {
		return false, "", fmt.Errorf("check sshd_effective_config: cannot read the effective sshd configuration: sshd -T exited %d: %s",
			res.ExitCode, brief(res.Stderr))
	}
	want := strings.ToLower(key)
	line, found := "", false
	for _, l := range splitLines(res.Stdout) {
		if k, _, _ := strings.Cut(strings.TrimSpace(l), " "); strings.ToLower(k) == want {
			line, found = strings.TrimSpace(l), true
			break
		}
	}
	if !found {
		return false, "", fmt.Errorf("check sshd_effective_config: sshd -T printed no %q setting, so its value cannot be read", key)
	}
	parts := strings.SplitN(line, " ", 2)
	if len(parts) < 2 {
		return false, "", fmt.Errorf("check sshd_effective_config: could not parse value from %q", line)
	}
	got := strings.TrimSpace(parts[1])
	if !strings.EqualFold(got, expected) {
		return false, fmt.Sprintf("sshd_effective_config: %s = %q, expected %q", key, got, expected), nil
	}
	return true, fmt.Sprintf("sshd_effective_config: %s = %q", key, got), nil
}

// checkMountOption verifies that a mount point has all required mount
// options set. Params: mount_point (string), options ([]interface{} of strings).
func checkMountOption(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	mp, err := stringParam(params, "mount_point")
	if err != nil {
		return false, "", err
	}
	opts, err := stringSliceParam(params, "options")
	if err != nil {
		return false, "", err
	}

	// findmnt(8) exits 1 when no file system matches, and also when it
	// cannot read the mount table. Only exit 1 with findmntNotMounted, which
	// the command prints after it read the root file system, is the answer
	// "not a mount point"; any other non-zero status is a read that failed.
	res, err := transport.Run(ctx, findmntCommand(mp))
	if err != nil {
		return false, "", fmt.Errorf("check mount_option: transport error: %w", err)
	}
	switch {
	case res.ExitCode == 1 && strings.TrimSpace(res.Stdout) == findmntNotMounted:
		return false, fmt.Sprintf("mount_option: %s is not mounted", mp), nil
	case res.ExitCode != 0:
		return false, "", fmt.Errorf("check mount_option: cannot read the mounts: findmnt exited %d: %s", res.ExitCode, brief(res.Stderr))
	}
	lines := splitLines(strings.TrimSpace(res.Stdout))
	if len(lines) == 0 {
		return false, "", fmt.Errorf("check mount_option: findmnt found %s but printed no options", mp)
	}
	// With file systems stacked on one mount point, the last one listed is
	// the one in effect.
	present := make(map[string]bool)
	for _, o := range strings.Split(strings.TrimSpace(lines[len(lines)-1]), ",") {
		// Strip =value suffix for flag-only checks (e.g. "rw" not "rw=1").
		present[strings.SplitN(strings.TrimSpace(o), "=", 2)[0]] = true
	}

	var missing []string
	for _, want := range opts {
		if !present[want] {
			missing = append(missing, want)
		}
	}
	if len(missing) > 0 {
		return false, fmt.Sprintf("mount_option: %s missing options: %s", mp, strings.Join(missing, ", ")), nil
	}
	return true, fmt.Sprintf("mount_option: %s has required options %s", mp, strings.Join(opts, ", ")), nil
}

// checkKernelModuleState checks whether a kernel module is disabled or
// blacklisted. Params: name, state ("disabled" or "blacklisted").
//
// "disabled" means modprobe would refuse to load it (install /bin/true or
// similar in modprobe.d). "blacklisted" means the effective modprobe
// configuration holds a blacklist line for it. Both states imply the module
// is not currently loaded.
//
// Both reads run before either decides, so a read that failed gives ERROR
// even when the module is loaded (check-outcome-contract C-01). The loaded
// read is /proc/modules, matched by exact name; it replaced
// `lsmod | grep -qw`, which read a missing lsmod as "not loaded". The
// blacklist read is `modprobe -c`, the configuration kmod applies, matched by
// exact name on a "blacklist NAME" line; it replaced a grep of
// /etc/modprobe.d that took the module name unquoted into the shell, matched
// commented lines and longer names, and read an unreadable directory as "not
// blacklisted".
func checkKernelModuleState(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	name, err := stringParam(params, "name")
	if err != nil {
		return false, "", err
	}
	state := optionalStringParam(params, "state", "disabled")

	res, err := transport.Run(ctx, procModulesCommand)
	if err != nil {
		return false, "", fmt.Errorf("check kernel_module_state: transport error: %w", err)
	}
	loaded, loadErr := parseProcModules(name, res)

	var ok bool
	var detail string
	var readErr error
	switch state {
	case "blacklisted":
		res, err := transport.Run(ctx, modprobeConfigCommand())
		if err != nil {
			return false, "", fmt.Errorf("check kernel_module_state: transport error: %w", err)
		}
		ok, readErr = parseModprobeBlacklist(name, res)
		detail = fmt.Sprintf("kernel_module_state: %s is blacklisted and not loaded", name)
		if !ok {
			detail = fmt.Sprintf("kernel_module_state: module %s is not blacklisted in the modprobe configuration", name)
		}
	default: // "disabled"
		ok, detail, readErr = modprobeDisabled(ctx, transport, name)
		if readErr != nil {
			return false, "", readErr
		}
	}
	if loadErr != nil {
		return false, "", fmt.Errorf("check kernel_module_state: %w", loadErr)
	}
	if readErr != nil {
		return false, "", fmt.Errorf("check kernel_module_state: %w", readErr)
	}
	if loaded {
		return false, fmt.Sprintf("kernel_module_state: module %s is currently loaded", name), nil
	}
	return ok, detail, nil
}

// modprobeDisabled reads whether modprobe would load name.
func modprobeDisabled(ctx context.Context, transport api.Transport, name string) (bool, string, error) {
	// A module is effectively "not available" when modprobe would not load
	// it. `modprobe -n --show-depends <mod>` prints either:
	//   - `install /bin/true` or `install /bin/false` — an install override
	//     redirects the load to a no-op (both forms are used by CIS/STIG
	//     hardening; this check must accept EITHER), or
	//   - a `modprobe: ... not found` error with a non-zero exit — the module
	//     is absent from the kernel tree and cannot be loaded at all, which
	//     satisfies "not available",
	//   - `insmod /lib/modules/.../<mod>.ko` lines — the module IS loadable.
	// Match in Go (not a shell `grep`) so both no-op forms and the not-found
	// case are recognized and the logic is unit-testable.
	//
	// The shell reports a missing or unrunnable modprobe as "not found" too
	// (dash: `sh: 1: modprobe: not found`, bash: `sh: line 1: modprobe:
	// command not found`), with exit 127 or 126. That says nothing about the
	// module, so it is a check error, never a verdict.
	//
	// The command first checks that every modprobe configuration file is
	// readable (modprobeConfigProbe): modprobe skips one it cannot read, and
	// would then report a module disabled there as loadable.
	// It then checks that the module index for the running kernel is
	// readable or absent (moduleIndexProbe): modprobe reports a module it
	// cannot look up in an unreadable index as "not found", which would
	// otherwise pass as "not available".
	res, err := transport.Run(ctx, modprobeDependsCommand(name))
	if err != nil {
		return false, "", fmt.Errorf("check kernel_module_state: transport error: %w", err)
	}
	out := res.Stdout
	if p, denied := deniedConfig(out); denied && res.ExitCode == 0 {
		return false, "", fmt.Errorf("check kernel_module_state: the scan identity cannot read %s, which modprobe reads to decide whether it would load the module", p)
	}
	if p, missing := missingIndex(out); missing && res.ExitCode == 0 {
		return false, "", fmt.Errorf("check kernel_module_state: %s has no module index (modules.dep), so modprobe's \"not found\" would not prove the module absent", p)
	}
	if res.ExitCode == 126 || res.ExitCode == 127 {
		return false, "", fmt.Errorf("check kernel_module_state: modprobe could not run (exit %d): %s",
			res.ExitCode, strings.TrimSpace(out))
	}
	if strings.Contains(out, "install /bin/true") || strings.Contains(out, "install /bin/false") {
		return true, fmt.Sprintf("kernel_module_state: %s is disabled (install no-op) and not loaded", name), nil
	}
	if res.ExitCode != 0 && modprobeModuleNotFound(out) {
		return true, fmt.Sprintf("kernel_module_state: %s is not available (module not present) and not loaded", name), nil
	}
	return false, fmt.Sprintf("kernel_module_state: module %s is loadable (no install /bin/true|/bin/false override)", name), nil
}

// modprobeModuleNotFound reports whether out holds modprobe's own
// module-not-found message, for example `modprobe: FATAL: Module atm not
// found in directory /lib/modules/<release>`. Only a line that modprobe
// itself printed counts; a shell's `modprobe: not found` starts with the
// shell's name instead.
func modprobeModuleNotFound(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "modprobe: ") && strings.Contains(line, "Module ") && strings.Contains(line, " not found") {
			return true
		}
	}
	return false
}

// checkGrubParameter checks that a kernel command-line parameter is set
// to the expected value. Checks both /proc/cmdline (running kernel) and
// /etc/default/grub (persistent configuration). Params: key, expected.
func checkGrubParameter(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	key, err := stringParam(params, "key")
	if err != nil {
		return false, "", err
	}
	expected, err := stringParam(params, "expected")
	if err != nil {
		return false, "", err
	}

	// Two requirements, both read: the running kernel's command line and
	// the persistent one in /etc/default/grub. As for every check, a read
	// that failed ranks above a FAIL (check-outcome-contract C-01).
	var fails, errs []string

	res, err := transport.Run(ctx, cmdlineCommand)
	if err != nil {
		return false, "", fmt.Errorf("check grub_parameter: transport error: %w", err)
	}
	if res.ExitCode != 0 || strings.TrimSpace(res.Stdout) == "" {
		errs = append(errs, fmt.Sprintf("cannot read /proc/cmdline: the read exited %d", res.ExitCode))
	} else if !cmdlineHas(strings.Fields(res.Stdout), key, expected) {
		fails = append(fails, fmt.Sprintf("grub_parameter: %s not set to %q in /proc/cmdline", key, expected))
	}

	res, err = transport.Run(ctx, grubDefaultCommand)
	if err != nil {
		return false, "", fmt.Errorf("check grub_parameter: transport error: %w", err)
	}
	lines := splitLines(res.Stdout)
	marker := ""
	if len(lines) > 0 {
		marker = lines[len(lines)-1]
	}
	switch {
	case res.ExitCode != 0:
		errs = append(errs, fmt.Sprintf("cannot read %s: the read exited %d", grubDefaultFile, res.ExitCode))
	case marker == "kensa-absent":
		fails = append(fails, fmt.Sprintf("grub_parameter: %s does not exist, so %s is not set persistently", grubDefaultFile, key))
	case marker == "kensa-read":
		var content []string
		ok := true
		for _, l := range lines[:len(lines)-1] {
			c, found := strings.CutPrefix(l, "| ")
			if !found && l != "|" {
				ok = false
				break
			}
			content = append(content, c)
		}
		tokens, perr := grubCmdlineTokens(content)
		switch {
		case !ok:
			errs = append(errs, fmt.Sprintf("cannot read %s: unexpected output", grubDefaultFile))
		case perr != nil:
			errs = append(errs, perr.Error())
		case !cmdlineHas(tokens, key, expected):
			fails = append(fails, fmt.Sprintf("grub_parameter: %s not set to %q in %s GRUB_CMDLINE_LINUX", key, expected, grubDefaultFile))
		}
	default:
		errs = append(errs, fmt.Sprintf("the scan identity cannot read %s", grubDefaultFile))
	}

	if len(errs) > 0 {
		return false, "", fmt.Errorf("check grub_parameter: %s", strings.Join(errs, "; "))
	}
	if len(fails) > 0 {
		return false, strings.Join(fails, "; "), nil
	}
	return true, fmt.Sprintf("grub_parameter: %s=%s (running and persistent)", key, expected), nil
}

// checkSelinuxState checks the current SELinux enforcement state.
// Params: state ("Enforcing", "Permissive", or "Disabled").
func checkSelinuxState(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	want, err := stringParam(params, "state")
	if err != nil {
		return false, "", err
	}
	res, err := transport.Run(ctx, getenforceCommand)
	if err != nil {
		return false, "", fmt.Errorf("check selinux_state: transport error: %w", err)
	}
	got := strings.TrimSpace(res.Stdout)
	if res.ExitCode != 0 || (got != "Enforcing" && got != "Permissive" && got != "Disabled") {
		return false, "", fmt.Errorf("check selinux_state: cannot read the SELinux mode: getenforce exited %d: %s",
			res.ExitCode, brief(res.Stdout, res.Stderr))
	}
	if !strings.EqualFold(got, want) {
		return false, fmt.Sprintf("selinux_state: got %q, expected %q", got, want), nil
	}
	return true, fmt.Sprintf("selinux_state: %s", got), nil
}

// defaultTarget is one systemd target unit name, as get-default prints it.
var defaultTarget = regexp.MustCompile(`^[A-Za-z0-9:_.@\\-]+\.target$`)

// checkSystemdTarget checks the default systemd target. Params:
// expected (exact target name, e.g. "multi-user.target") or
// not_expected (target that must NOT be the default).
func checkSystemdTarget(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	expected, hasExpected := params["expected"]
	notExpected, hasNotExpected := params["not_expected"]
	if !hasExpected && !hasNotExpected {
		return false, "", fmt.Errorf("check systemd_target: must specify 'expected' or 'not_expected' param")
	}
	res, err := transport.Run(ctx, getDefaultCommand)
	if err != nil {
		return false, "", fmt.Errorf("check systemd_target: transport error: %w", err)
	}
	got := strings.TrimSpace(res.Stdout)
	// Either direction is judged only on an answer: get-default exited 0
	// and printed one target name.
	if res.ExitCode != 0 || !defaultTarget.MatchString(got) {
		return false, "", fmt.Errorf("check systemd_target: cannot read the default target: systemctl get-default exited %d and printed %q",
			res.ExitCode, brief(got))
	}
	// get-default reads default.target from the unit directories and
	// skips one it cannot read, falling back to the vendor default.
	if err := unitFilesReadable(ctx, transport, "default.target", false); err != nil {
		return false, "", fmt.Errorf("check systemd_target: cannot read the default target: %w", err)
	}

	if hasExpected {
		want, _ := expected.(string)
		if !strings.EqualFold(got, want) {
			return false, fmt.Sprintf("systemd_target: default is %q, expected %q", got, want), nil
		}
		return true, fmt.Sprintf("systemd_target: default is %q", got), nil
	}
	bad, _ := notExpected.(string)
	if strings.EqualFold(got, bad) {
		return false, fmt.Sprintf("systemd_target: default is %q (must not be %q)", got, bad), nil
	}
	return true, fmt.Sprintf("systemd_target: default is %q (not %q)", got, bad), nil
}

// stringSliceParam extracts a required []string parameter from params.
// The YAML parser delivers this as []interface{} of strings.
func stringSliceParam(params api.Params, key string) ([]string, error) {
	v, ok := params[key]
	if !ok {
		return nil, fmt.Errorf("check: missing required param %q", key)
	}
	switch val := v.(type) {
	case []interface{}:
		out := make([]string, 0, len(val))
		for _, item := range val {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("check: param %q elements must be strings, got %T", key, item)
			}
			out = append(out, s)
		}
		return out, nil
	case []string:
		return val, nil
	default:
		return nil, fmt.Errorf("check: param %q must be a list of strings, got %T", key, v)
	}
}

// shellQuote wraps s in single quotes for safe inclusion in a shell
// command string, escaping any embedded single quotes.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// intParam reads an optional integer param and reports whether it was present.
// YAML numbers decode as int or float64 depending on the decoder, so both are
// accepted rather than assuming one.
func intParam(params api.Params, key string) (int, bool) {
	v, ok := params[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	}
	return 0, false
}
