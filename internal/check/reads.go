package check

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

// The readers in this file decide what a host's answer proves. Each one
// separates three cases: the host answered and the answer is the subject's
// state; the host answered that the subject does not exist; and the read
// failed or was denied. Only the first two give a verdict. A failed or denied
// read is a check error (ERROR), never a PASS, whatever the check would have
// concluded from the missing output (check-outcome-contract C-01).
//
// Denial is detected from exit statuses and access(2) probes (`[ -x DIR ]`,
// `[ -r FILE ]`), never from the text of error output (C-02). Every command
// here sets LC_ALL=C so the answers the parsers match are in one language.

// cLocale is the prefix every reader command starts with.
const cLocale = "LC_ALL=C; export LC_ALL; "

// absentProbe defines kensa_absent, a POSIX sh function that prints one word
// for a path: "present" when it exists, "absent" when the host proves it does
// not, and "denied" when the scan identity cannot search the directory that
// would hold it.
//
// A path that does not exist may be hidden rather than missing: `[ -e P ]` is
// false both when P is missing and when a directory above P cannot be
// searched. So the function walks up to the nearest ancestor that exists. If
// that ancestor is a directory the scan identity can search (`[ -x ]`), the
// next component is missing and so is P. If it exists but is not a directory,
// P cannot exist under it. Otherwise P is hidden and the answer is "denied".
const absentProbe = `kensa_absent() { ` +
	`if [ -e "$1" ]; then echo present; return 0; fi; ` +
	`kensa_d=$1; ` +
	`while :; do ` +
	`kensa_d=$(dirname -- "$kensa_d"); ` +
	`if [ -d "$kensa_d" ]; then if [ -x "$kensa_d" ]; then echo absent; else echo denied; fi; return 0; fi; ` +
	`if [ -e "$kensa_d" ]; then echo absent; return 0; fi; ` +
	`case $kensa_d in /|.) echo denied; return 0;; esac; ` +
	`done; }; `

// fileAbsentCommand returns the command file_absent sends for path.
func fileAbsentCommand(path string) string {
	return cLocale + absentProbe + "kensa_absent " + shellQuote(path)
}

// pathAnswer is kensa_absent's answer for one path.
type pathAnswer int

const (
	pathPresent pathAnswer = iota
	pathAbsent
	pathDenied
)

// parsePathAnswers reads the output of one or more kensa_absent calls. Any
// output that is not exactly one known word per line, or a command that did
// not exit 0, is an error.
func parsePathAnswers(res *api.CommandResult, want int) ([]pathAnswer, error) {
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("the path probe exited %d: %s", res.ExitCode, brief(res.Stdout, res.Stderr))
	}
	lines := splitLines(res.Stdout)
	if len(lines) != want {
		return nil, fmt.Errorf("the path probe printed %d answers for %d paths: %s", len(lines), want, brief(res.Stdout, res.Stderr))
	}
	out := make([]pathAnswer, len(lines))
	for i, l := range lines {
		switch l {
		case "present":
			out[i] = pathPresent
		case "absent":
			out[i] = pathAbsent
		case "denied":
			out[i] = pathDenied
		default:
			return nil, fmt.Errorf("the path probe printed an unexpected line: %s", brief(l))
		}
	}
	return out, nil
}

// splitLines splits stdout into lines, dropping one trailing newline. A
// transport may or may not trim it.
func splitLines(s string) []string {
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// brief joins parts for an error message, bounded so a large answer does
// not flood a report.
func brief(parts ...string) string {
	var kept []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			kept = append(kept, p)
		}
	}
	s := strings.ToValidUTF8(strings.Join(kept, " | "), "?")
	if s == "" {
		return "no output"
	}
	const limit = 300
	if r := []rune(s); len(r) > limit {
		return string(r[:limit]) + "..."
	}
	return s
}

// Package databases.
//
// A package is absent only when a package database answered for it. The rpm
// and dpkg readers each first query the database's own package (rpm or
// dpkg), which every working database of that family lists. That is how a
// database that could not be opened is told apart from a package that is
// not installed: `rpm -q` prints "package NAME is not installed" and exits 1
// in both cases.

// pkgFamily is one package database's answer for a name.
type pkgFamily int

const (
	// famNoTool: the family's query program is not installed.
	famNoTool pkgFamily = iota
	// famEmpty: the program ran and its database does not list the
	// program's own package, so the host's packages are not kept there
	// (rpm installed on a dpkg host, for example).
	famEmpty
	// famInstalled: the database lists the package as installed.
	famInstalled
	// famAbsent: the database answered that the package is not installed.
	famAbsent
)

// Markers the package queries print.
const (
	pkgNoTool  = "kensa-no-tool"
	pkgDBMark  = "kensa-db "
	pkgDBExit  = "kensa-db-exit "
	pkgLine    = "kensa-pkg "
	pkgLineEnd = "kensa-exit "
)

// rpmAbsenceCommand returns the command that asks the rpm database about name.
func rpmAbsenceCommand(name string) string {
	return cLocale +
		"command -v rpm >/dev/null 2>&1 || { echo " + pkgNoTool + "; exit 0; }; " +
		"rpm -q --qf '" + pkgDBMark + "%{NAME}\\n' rpm 2>&1; echo \"" + pkgDBExit + "$?\"; " +
		"rpm -q --qf '" + pkgLine + "%{NAME}\\n' -- " + shellQuote(name) + " 2>&1; echo \"" + pkgLineEnd + "$?\""
}

// dpkgAbsenceCommand returns the command that asks the dpkg database about name.
func dpkgAbsenceCommand(name string) string {
	return cLocale +
		"command -v dpkg-query >/dev/null 2>&1 || { echo " + pkgNoTool + "; exit 0; }; " +
		"dpkg-query -W -f='" + pkgDBMark + "${db:Status-Abbrev}\\n' dpkg 2>&1; echo \"" + pkgDBExit + "$?\"; " +
		"dpkg-query -W -f='" + pkgLine + "${db:Status-Abbrev}|${Package}\\n' -- " + shellQuote(name) + " 2>&1; echo \"" + pkgLineEnd + "$?\""
}

// pkgAnswer is a package query's output split at its markers.
type pkgAnswer struct {
	noTool bool
	db     []string
	dbExit int
	pkg    []string
	exit   int
}

// splitPkgAnswer reads the output of rpmAbsenceCommand or dpkgAbsenceCommand.
// Anything but the expected layout is an error.
func splitPkgAnswer(tool string, res *api.CommandResult) (pkgAnswer, error) {
	var a pkgAnswer
	if res.ExitCode != 0 {
		return a, fmt.Errorf("the %s query exited %d: %s", tool, res.ExitCode, brief(res.Stdout, res.Stderr))
	}
	lines := splitLines(res.Stdout)
	if len(lines) == 1 && lines[0] == pkgNoTool {
		a.noTool = true
		return a, nil
	}
	i := 0
	take := func(mark string) ([]string, int, bool) {
		var body []string
		for ; i < len(lines); i++ {
			if code, ok := strings.CutPrefix(lines[i], mark); ok {
				i++
				n, err := strconv.Atoi(code)
				return body, n, err == nil && code == strconv.Itoa(n)
			}
			body = append(body, lines[i])
		}
		return body, 0, false
	}
	var ok bool
	if a.db, a.dbExit, ok = take(pkgDBExit); !ok {
		return a, fmt.Errorf("the %s query printed no database status: %s", tool, brief(res.Stdout, res.Stderr))
	}
	if a.pkg, a.exit, ok = take(pkgLineEnd); !ok {
		return a, fmt.Errorf("the %s query printed no package status: %s", tool, brief(res.Stdout, res.Stderr))
	}
	if i != len(lines) {
		return a, fmt.Errorf("the %s query printed more than it should: %s", tool, brief(strings.Join(lines[i:], "\n")))
	}
	return a, nil
}

// parseRPMAbsence reads rpmAbsenceCommand's result for name. In order:
//  1. A result without the full layout is an error.
//  2. rpm not installed is famNoTool.
//  3. The database lists rpm (exit 0, one "kensa-db rpm" line): it answers.
//     It answers "package rpm is not installed" with exit 1: famEmpty.
//     Anything else: the database could not be read, an error.
//  4. Exit 0 with one or more "kensa-pkg " lines and nothing else is
//     famInstalled.
//  5. Exit 1 with exactly "package NAME is not installed" is famAbsent.
//  6. Anything else is an error.
func parseRPMAbsence(name string, res *api.CommandResult) (pkgFamily, error) {
	a, err := splitPkgAnswer("rpm", res)
	if err != nil {
		return 0, err
	}
	if a.noTool {
		return famNoTool, nil
	}
	switch {
	case a.dbExit == 0 && len(a.db) == 1 && a.db[0] == pkgDBMark+"rpm":
	case a.dbExit == 1 && len(a.db) == 1 && a.db[0] == "package rpm is not installed":
		return famEmpty, nil
	default:
		return 0, fmt.Errorf("the rpm database did not answer (exit %d): %s", a.dbExit, brief(a.db...))
	}
	if a.exit == 0 && len(a.pkg) > 0 {
		for _, l := range a.pkg {
			if !strings.HasPrefix(l, pkgLine) || l == pkgLine {
				return 0, fmt.Errorf("rpm -q %s printed an unexpected line: %s", name, brief(a.pkg...))
			}
		}
		return famInstalled, nil
	}
	if a.exit == 1 && len(a.pkg) == 1 && a.pkg[0] == "package "+name+" is not installed" {
		return famAbsent, nil
	}
	return 0, fmt.Errorf("rpm -q %s gave no definite answer (exit %d): %s", name, a.exit, brief(a.pkg...))
}

// dpkgSelf is dpkg's own entry: any selection, installed, no error flag.
var dpkgSelf = regexp.MustCompile(`^` + pkgDBMark + `[a-z]i $`)

// parseDpkgAbsence reads dpkgAbsenceCommand's result for name. In order:
//  1. A result without the full layout is an error.
//  2. dpkg-query not installed is famNoTool.
//  3. The database lists dpkg as installed (exit 0, one line): it answers.
//     It answers "dpkg-query: no packages found matching dpkg" with exit 1:
//     famEmpty. Anything else: the database could not be read, an error.
//  4. Exit 1 with exactly "dpkg-query: no packages found matching NAME" is
//     famAbsent.
//  5. Exit 0 with one or more "kensa-pkg SSS|PACKAGE" lines for this
//     package and nothing else: famAbsent when every line's status is
//     not-installed or config-files, famInstalled otherwise. A package that
//     dpkg holds, or left half-installed, unpacked or awaiting triggers, is
//     on the host, so it is not absent.
//  6. Anything else is an error.
func parseDpkgAbsence(name string, res *api.CommandResult) (pkgFamily, error) {
	a, err := splitPkgAnswer("dpkg", res)
	if err != nil {
		return 0, err
	}
	if a.noTool {
		return famNoTool, nil
	}
	switch {
	case a.dbExit == 0 && len(a.db) == 1 && dpkgSelf.MatchString(a.db[0]):
	case a.dbExit == 1 && len(a.db) == 1 && a.db[0] == "dpkg-query: no packages found matching dpkg":
		return famEmpty, nil
	default:
		return 0, fmt.Errorf("the dpkg database did not answer (exit %d): %s", a.dbExit, brief(a.db...))
	}
	if a.exit == 1 && len(a.pkg) == 1 && a.pkg[0] == "dpkg-query: no packages found matching "+name {
		return famAbsent, nil
	}
	if a.exit != 0 || len(a.pkg) == 0 {
		return 0, fmt.Errorf("dpkg-query %s gave no definite answer (exit %d): %s", name, a.exit, brief(a.pkg...))
	}
	base, _, _ := strings.Cut(name, ":")
	installed := false
	for _, l := range a.pkg {
		rest, ok := strings.CutPrefix(l, pkgLine)
		status, pkg, found := strings.Cut(rest, "|")
		if !ok || !found || len(status) != 3 || pkg != base {
			return 0, fmt.Errorf("dpkg-query %s printed an unexpected line: %s", name, brief(a.pkg...))
		}
		if s := status[1]; s != 'n' && s != 'c' {
			installed = true
		}
	}
	if installed {
		return famInstalled, nil
	}
	return famAbsent, nil
}

// Systemd units.

// isEnabledStates are the words `systemctl is-enabled` prints for a unit
// (systemctl(1), "is-enabled"). An answer that is not one of them is not an
// answer.
var isEnabledStates = map[string]bool{
	"enabled": true, "enabled-runtime": true, "linked": true, "linked-runtime": true,
	"alias": true, "masked": true, "masked-runtime": true, "static": true,
	"indirect": true, "disabled": true, "generated": true, "transient": true,
	"bad": true, "not-found": true,
}

// isActiveStates are the unit active states `systemctl is-active` prints
// (systemd.unit(5), ActiveState).
var isActiveStates = map[string]bool{
	"active": true, "reloading": true, "inactive": true, "failed": true,
	"activating": true, "deactivating": true, "maintenance": true, "refreshing": true,
}

// unitSuffixes are the unit types systemctl recognizes in a name. A name
// without one is a service: systemctl appends ".service".
var unitSuffixes = []string{
	".service", ".socket", ".target", ".device", ".mount", ".automount",
	".swap", ".timer", ".path", ".slice", ".scope",
}

// unitFileName is the unit file systemctl looks up for name.
func unitFileName(name string) string {
	for _, s := range unitSuffixes {
		if strings.HasSuffix(name, s) {
			return name
		}
	}
	return name + ".service"
}

// unitFileCommand returns the command that reads, for each directory
// systemd loads units from, whether the scan identity can see all of it and
// whether it holds the unit file for name. systemd-analyze unit-paths lists
// the directories; it reads no unit and needs no running systemd.
//
// systemctl reads unit files and enablement links itself and skips what it
// cannot read, so a scan identity that cannot search a unit directory gets an
// answer from the part it can see: "disabled" for a unit enabled by a link it
// cannot read, or the vendor default target for a default set in /etc
// (captured as non-root on Ubuntu 24.04 with /etc/systemd/system mode 0700).
// So a directory whose tree holds any directory the scan identity cannot read
// and search (GNU find -readable and -executable, access(2)) prints "denied",
// as does one find cannot walk. A host without find prints "kensa-no-find". Otherwise the line is kensa_absent's answer for
// the unit file in that directory.
func unitFileCommand(name string) string {
	return cLocale + absentProbe +
		"command -v find >/dev/null 2>&1 || { echo kensa-no-find; exit 0; }; " +
		"kensa_paths=$(systemd-analyze unit-paths) || { echo kensa-no-paths; exit 0; }; " +
		"for kensa_p in $kensa_paths; do " +
		"if [ -d \"$kensa_p\" ]; then " +
		"kensa_bad=$(find \"$kensa_p\" -type d \\( ! -readable -o ! -executable \\) -print -quit 2>/dev/null) && [ -z \"$kensa_bad\" ] || { echo denied; continue; }; " +
		"fi; " +
		"kensa_absent \"$kensa_p\"/" + shellQuote(unitFileName(name)) + "; done"
}

// readUnitFiles runs unitFileCommand and returns one answer per unit
// directory. No directory list, or any output that is not one known word per
// line, is an error.
func readUnitFiles(ctx context.Context, transport api.Transport, name string) ([]pathAnswer, error) {
	res, err := transport.Run(ctx, unitFileCommand(name))
	if err != nil {
		return nil, fmt.Errorf("transport error: %w", err)
	}
	lines := splitLines(res.Stdout)
	if res.ExitCode == 0 && len(lines) == 1 && lines[0] == "kensa-no-find" {
		return nil, fmt.Errorf("find is not installed, so the unit directories could not be checked for what the scan identity cannot read")
	}
	if res.ExitCode != 0 || len(lines) == 0 || (len(lines) == 1 && lines[0] == "kensa-no-paths") {
		return nil, fmt.Errorf("the unit directories could not be listed: %s", brief(res.Stdout, res.Stderr))
	}
	return parsePathAnswers(res, len(lines))
}

// Kernel modules.

// procModulesCommand reads the modules the running kernel has loaded.
const procModulesCommand = cLocale + "cat /proc/modules"

// modprobeConfigDirs are the directories kmod reads modprobe configuration
// from (modprobe.d(5)). A directory that does not exist on a host is
// skipped by kmod and by the probe.
var modprobeConfigDirs = []string{
	"/etc/modprobe.d", "/run/modprobe.d", "/usr/local/lib/modprobe.d",
	"/lib/modprobe.d", "/usr/lib/modprobe.d",
}

// modprobeConfigProbe checks that the scan identity can read every modprobe
// configuration file before modprobe reads them.
//
// modprobe exits 0 when it skips a configuration file it cannot read or a
// directory it cannot search, so its exit status does not show a denied read
// (captured on EL8, EL9, EL10, Ubuntu 22.04 and 24.04 with kmod 25 to 31). The
// probe therefore checks every configuration directory and file with access(2)
// tests: a directory that exists must be searchable and readable, and every
// *.conf file in it readable, or it prints "kensa-denied PATH" and the command
// stops with exit 0. A directory that does not exist must be proved absent as
// kensa_absent proves a path absent.
func modprobeConfigProbe() string {
	var dirs []string
	for _, d := range modprobeConfigDirs {
		dirs = append(dirs, shellQuote(d))
	}
	return cLocale + absentProbe +
		"for kensa_d in " + strings.Join(dirs, " ") + "; do " +
		"if [ -d \"$kensa_d\" ]; then " +
		"{ [ -r \"$kensa_d\" ] && [ -x \"$kensa_d\" ]; } || { echo \"kensa-denied $kensa_d\"; exit 0; }; " +
		"for kensa_f in \"$kensa_d\"/*.conf; do [ -e \"$kensa_f\" ] || continue; [ -r \"$kensa_f\" ] || { echo \"kensa-denied $kensa_f\"; exit 0; }; done; " +
		"else case $(kensa_absent \"$kensa_d\") in absent) ;; *) echo \"kensa-denied $kensa_d\"; exit 0;; esac; fi; " +
		"done; "
}

// modprobeConfigCommand reads the effective modprobe configuration with
// `modprobe -c`, after modprobeConfigProbe, and keeps its blacklist lines.
// The module name is not part of the command.
func modprobeConfigCommand() string {
	return modprobeConfigProbe() +
		"kensa_out=$(modprobe -c); kensa_rc=$?; " +
		"printf '%s\\n' \"$kensa_out\" | grep '^blacklist[[:space:]]'; " +
		"echo \"kensa-exit $kensa_rc\""
}

// modprobeDependsCommand asks modprobe what loading name would do, after
// modprobeConfigProbe. name has passed moduleName.
func modprobeDependsCommand(name string) string {
	return modprobeConfigProbe() + "modprobe -n --show-depends " + shellQuote(name) + " 2>&1"
}

// deniedConfig returns the path modprobeConfigProbe found unreadable, if the
// output is its refusal.
func deniedConfig(out string) (string, bool) {
	lines := splitLines(out)
	if len(lines) != 1 {
		return "", false
	}
	return strings.CutPrefix(lines[0], "kensa-denied ")
}

// moduleName is a kernel module name as modprobe takes it. Anything else
// in a rule is a definition error, so no other text reaches a command.
var moduleName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// normaliseModule makes '-' and '_' equal, as kmod does.
func normaliseModule(name string) string {
	return strings.ReplaceAll(name, "-", "_")
}

// parseProcModules reports whether name is loaded, from /proc/modules.
// Each line starts with the module name. A read that failed is an error.
func parseProcModules(name string, res *api.CommandResult) (bool, error) {
	if res.ExitCode != 0 {
		return false, fmt.Errorf("could not read /proc/modules (exit %d): %s", res.ExitCode, brief(res.Stdout, res.Stderr))
	}
	want := normaliseModule(name)
	for _, l := range splitLines(res.Stdout) {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		if normaliseModule(f[0]) == want {
			return true, nil
		}
	}
	return false, nil
}

// parseModprobeBlacklist reports whether the effective modprobe
// configuration blacklists name: a line of exactly two fields, "blacklist"
// and the name. A commented line is not configuration, and modprobe -c does
// not print one.
func parseModprobeBlacklist(name string, res *api.CommandResult) (bool, error) {
	if res.ExitCode != 0 {
		return false, fmt.Errorf("the modprobe configuration read exited %d: %s", res.ExitCode, brief(res.Stdout, res.Stderr))
	}
	if p, ok := deniedConfig(res.Stdout); ok {
		return false, fmt.Errorf("the scan identity cannot read the modprobe configuration at %s", p)
	}
	lines := splitLines(res.Stdout)
	if len(lines) == 0 {
		return false, fmt.Errorf("the modprobe configuration read printed nothing")
	}
	code, ok := strings.CutPrefix(lines[len(lines)-1], "kensa-exit ")
	if !ok {
		return false, fmt.Errorf("the modprobe configuration read printed no status: %s", brief(res.Stdout))
	}
	switch code {
	case "0":
	case "126", "127":
		return false, fmt.Errorf("modprobe could not run (exit %s)", code)
	default:
		return false, fmt.Errorf("modprobe -c exited %s", code)
	}
	want := normaliseModule(name)
	for _, l := range lines[:len(lines)-1] {
		f := strings.Fields(l)
		if len(f) != 2 || f[0] != "blacklist" {
			return false, fmt.Errorf("modprobe -c printed an unexpected blacklist line: %s", brief(l))
		}
		if normaliseModule(f[1]) == want {
			return true, nil
		}
	}
	return false, nil
}

// Audit.

// auditctlPresentCommand exits 0 when auditctl is installed. auditctl lives
// in /sbin or /usr/sbin, which a non-root PATH may leave out.
const auditctlPresentCommand = "command -v auditctl >/dev/null 2>&1 || [ -e /sbin/auditctl ] || [ -e /usr/sbin/auditctl ]"
