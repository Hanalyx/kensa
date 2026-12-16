// Package pkgstate reads one package's install state from the rpm or dpkg
// database for a handler's Capture. It records a state only when the
// database answered for that exact name. Every other outcome, including a
// missing tool, a database the query could not open, a package dpkg holds
// or left partly installed, and any output it does not recognize, is an
// error wrapping api.ErrCaptureIncomplete, so the engine stops before any
// apply step runs.
//
// The query runs in one shell command. The command merges the tool's
// stderr into stdout and prints the tool's exit status after it, so the
// answer is read from stdout alone and diagnostics the transport itself
// writes to stderr (an ssh client warning, for example) can neither cause
// nor hide a refusal.
//
// rpm needs a second check. With its database directory missing, `rpm -q`
// prints "package NAME is not installed", writes nothing to stderr and
// exits 1, as for a package that is really absent. The command therefore
// first queries the rpm package itself, which every rpm database lists;
// dpkg is queried the same way for an empty status database.
package pkgstate

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

// State is the install state Capture records.
type State struct {
	// Installed is true only for a package the database lists as installed.
	Installed bool
	// Version is the installed version. For rpm with several installed
	// versions (kernel, for example), one NAME-VERSION-RELEASE.ARCH per line.
	Version string
}

// Markers the query prints around each answer.
const (
	dbMark     = "kensa-db "
	dbExitMark = "kensa-db-exit "
	pkgMark    = "kensa-pkg "
	exitMark   = "kensa-exit "
)

var (
	// rpmName is a plain package name, optionally with version, release
	// or arch, as `rpm -q` matches it. It excludes the patterns, paths,
	// options and provides expressions that dnf resolves but `rpm -q`
	// reads as a literal name it does not find.
	rpmName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	// debName is a Debian package name, optionally with :arch.
	debName = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]*(:[a-z0-9-]+)?$`)
	// debSelf is dpkg's own entry: installed, any selection, no error flag.
	debSelf = regexp.MustCompile(`^` + dbMark + `[a-z]i $`)
)

// incomplete wraps api.ErrCaptureIncomplete with the reason.
func incomplete(format string, args ...any) error {
	return fmt.Errorf(format+": %w", append(args, api.ErrCaptureIncomplete)...)
}

// RPMQuery returns the command that reads name from the rpm database, or
// an error for a name `rpm -q` would not resolve the way dnf does.
func RPMQuery(name string) (string, error) {
	if !rpmName.MatchString(name) {
		return "", incomplete("package name %q is a pattern, path, option or expression that rpm -q does not resolve as dnf does", name)
	}
	return "LC_ALL=C; export LC_ALL; " +
		"rpm -q --qf '" + dbMark + "%{NAME}\\n' rpm 2>&1; echo \"" + dbExitMark + "$?\"; " +
		"rpm -q --qf '" + pkgMark + "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\\n' -- '" + name + "' 2>&1; echo \"" + exitMark + "$?\"", nil
}

// DpkgQuery returns the command that reads name from the dpkg database, or
// an error for a name that is not a Debian package name.
func DpkgQuery(name string) (string, error) {
	if !debName.MatchString(name) {
		return "", incomplete("package name %q is not a Debian package name; patterns, paths and options are not resolved", name)
	}
	return "LC_ALL=C; export LC_ALL; " +
		"dpkg-query -W -f='" + dbMark + "${db:Status-Abbrev}\\n' dpkg 2>&1; echo \"" + dbExitMark + "$?\"; " +
		"dpkg-query -W -f='" + pkgMark + "${db:Status-Abbrev}|${Package}|${Version}\\n' -- '" + name + "' 2>&1; echo \"" + exitMark + "$?\"", nil
}

// answer is the query's output split at its markers.
type answer struct {
	db     []string
	dbExit int
	pkg    []string
	exit   int
}

// split reads the output of RPMQuery or DpkgQuery. Anything but the
// expected layout, from a shell that ran the whole command, is an error.
func split(tool string, res *api.CommandResult) (answer, error) {
	var a answer
	if res == nil {
		return a, incomplete("%s query returned no result", tool)
	}
	if res.ExitCode != 0 {
		return a, incomplete("%s query did not run (exit %d): %s", tool, res.ExitCode, brief([]string{res.Stdout, res.Stderr}))
	}
	lines := strings.Split(res.Stdout, "\n")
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
	if a.db, a.dbExit, ok = take(dbExitMark); !ok {
		return a, incomplete("%s query output has no database status: %s", tool, brief(lines))
	}
	if a.pkg, a.exit, ok = take(exitMark); !ok {
		return a, incomplete("%s query output has no package status: %s", tool, brief(lines))
	}
	if i != len(lines) {
		return a, incomplete("%s query output continues after its end: %s", tool, brief(lines[i:]))
	}
	return a, nil
}

// ParseRPM reads RPMQuery's result for name. In order:
//  1. A result without the full layout is incomplete.
//  2. The database must list the rpm package, exit 0, and print nothing
//     else; otherwise the database did not answer.
//  3. Exit 0 with one or more package lines, and no other line, is
//     installed.
//  4. Exit 1 with exactly "package NAME is not installed" is not installed.
//  5. Anything else is incomplete.
func ParseRPM(name string, res *api.CommandResult) (State, error) {
	a, err := split("rpm", res)
	if err != nil {
		return State{}, err
	}
	if a.dbExit != 0 || len(a.db) != 1 || a.db[0] != dbMark+"rpm" {
		return State{}, incomplete("the rpm database did not answer (exit %d): %s", a.dbExit, brief(a.db))
	}
	if a.exit == 0 && len(a.pkg) > 0 {
		versions := make([]string, 0, len(a.pkg))
		for _, l := range a.pkg {
			v, ok := strings.CutPrefix(l, pkgMark)
			if !ok || v == "" {
				return State{}, incomplete("rpm -q %s printed an unexpected line: %s", name, brief(a.pkg))
			}
			versions = append(versions, v)
		}
		return State{Installed: true, Version: strings.Join(versions, "\n")}, nil
	}
	if a.exit == 1 && len(a.pkg) == 1 && a.pkg[0] == "package "+name+" is not installed" {
		return State{}, nil
	}
	return State{}, incomplete("rpm -q %s gave no definite answer (exit %d): %s", name, a.exit, brief(a.pkg))
}

// ParseDpkg reads DpkgQuery's result for name. In order:
//  1. A result without the full layout is incomplete.
//  2. The database must list dpkg as installed, exit 0, and print nothing
//     else; otherwise the database did not answer.
//  3. Exit 1 with exactly "dpkg-query: no packages found matching NAME" is
//     not installed.
//  4. Exit 0 with exactly one line for this package, read by its
//     ${db:Status-Abbrev} (selection, status, error flag):
//     a. an error flag (reinstall required) is incomplete;
//     b. selection hold is incomplete;
//     c. selection install with status installed is installed;
//     d. status not-installed or config-files is not installed;
//     e. any other status (unpacked, half-configured, half-installed,
//     triggers awaited or pending, or installed with removal selected)
//     is incomplete.
//  5. Anything else, several lines (one per architecture) included, is
//     incomplete.
func ParseDpkg(name string, res *api.CommandResult) (State, error) {
	a, err := split("dpkg", res)
	if err != nil {
		return State{}, err
	}
	if a.dbExit != 0 || len(a.db) != 1 || !debSelf.MatchString(a.db[0]) {
		return State{}, incomplete("the dpkg database did not answer (exit %d): %s", a.dbExit, brief(a.db))
	}
	if a.exit == 1 && len(a.pkg) == 1 && a.pkg[0] == "dpkg-query: no packages found matching "+name {
		return State{}, nil
	}
	if a.exit != 0 || len(a.pkg) != 1 {
		return State{}, incomplete("dpkg-query %s gave no definite answer (exit %d): %s", name, a.exit, brief(a.pkg))
	}
	rest, ok := strings.CutPrefix(a.pkg[0], pkgMark)
	fields := strings.SplitN(rest, "|", 3)
	pkg, _, _ := strings.Cut(name, ":")
	if !ok || len(fields) != 3 || len(fields[0]) != 3 || fields[1] != pkg {
		return State{}, incomplete("dpkg-query %s printed an unexpected line: %s", name, brief(a.pkg))
	}
	want, status, flag := fields[0][0], fields[0][1], fields[0][2]
	switch {
	case flag != ' ':
		return State{}, incomplete("dpkg marks %s as needing reinstallation (%q)", name, fields[0])
	case want == 'h':
		return State{}, incomplete("dpkg holds %s (%q); Kensa does not change a held package", name, fields[0])
	case want == 'i' && status == 'i':
		return State{Installed: true, Version: fields[2]}, nil
	case status == 'n' || status == 'c':
		return State{}, nil
	}
	return State{}, incomplete("dpkg lists %s as partly installed or pending a change (%q)", name, fields[0])
}

// brief joins lines for an error message, bounded so a large answer does
// not flood the journal, and valid UTF-8 so the journal can keep it.
func brief(lines []string) string {
	s := strings.ToValidUTF8(strings.TrimSpace(strings.Join(lines, " | ")), "?")
	if s == "" {
		return "no output"
	}
	const limit = 300
	if r := []rune(s); len(r) > limit {
		return string(r[:limit]) + "..."
	}
	return s
}
