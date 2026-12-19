package pkgstate

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

// Markers the removal check prints after each of its two answers.
const (
	depsExit  = "kensa-deps-exit "
	availMark = "kensa-avail "
	availExit = "kensa-avail-exit "
)

// version is a version string as rpm and dpkg print them; it never holds
// a quote, a space or a shell metacharacter.
var version = regexp.MustCompile(`^[A-Za-z0-9._+:~^-]+$`)

// RPMRemovalCheck returns the command that asks the host, before name is
// removed, the two questions a reinstalling rollback depends on: does any
// installed package depend on name, and can nevra (NAME-VERSION-RELEASE.ARCH,
// as Capture records it) be installed again from the configured
// repositories. rpm -e --test answers the first from the rpm database,
// including requirements on any capability or file name provides. dnf
// repoquery --available answers the second from the repository metadata,
// fetching it when the cache has expired.
func RPMRemovalCheck(name, nevra string) (string, error) {
	if !rpmName.MatchString(name) {
		return "", fmt.Errorf("package name %q is not a plain package name", name)
	}
	if !version.MatchString(nevra) {
		return "", fmt.Errorf("captured version %q is not a package version", nevra)
	}
	return "LC_ALL=C; export LC_ALL; " +
		"rpm -e --test '" + name + "' 2>&1; echo \"" + depsExit + "$?\"; " +
		"dnf -q repoquery --available --qf '" + availMark + "%{name}-%{version}-%{release}.%{arch}' '" + nevra + "' 2>&1; echo \"" + availExit + "$?\"", nil
}

// DpkgRemovalCheck is RPMRemovalCheck for apt: apt-get -s remove simulates
// the removal apt would make, so every package it would remove or install
// besides name shows; apt-cache madison lists the versions the configured
// repositories offer.
func DpkgRemovalCheck(name, ver string) (string, error) {
	if !debName.MatchString(name) {
		return "", fmt.Errorf("package name %q is not a Debian package name", name)
	}
	if !version.MatchString(ver) {
		return "", fmt.Errorf("captured version %q is not a package version", ver)
	}
	return "LC_ALL=C; export LC_ALL; " +
		"apt-get -s remove '" + name + "' 2>&1; echo \"" + depsExit + "$?\"; " +
		"apt-cache madison '" + name + "' 2>&1; echo \"" + availExit + "$?\"", nil
}

// removalAnswer is the removal check's output split at its markers.
type removalAnswer struct {
	deps, avail         []string
	depsCode, availCode int
}

func splitRemoval(res *api.CommandResult) (removalAnswer, string) {
	var a removalAnswer
	if res == nil {
		return a, "the removal check returned no result"
	}
	if res.ExitCode != 0 {
		return a, fmt.Sprintf("the removal check did not run (exit %d): %s", res.ExitCode, brief([]string{res.Stdout, res.Stderr}))
	}
	lines := strings.Split(strings.TrimRight(res.Stdout, "\n"), "\n")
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
	if a.deps, a.depsCode, ok = take(depsExit); !ok {
		return a, "the dependency check gave no answer: " + brief(lines)
	}
	if a.avail, a.availCode, ok = take(availExit); !ok {
		return a, "the repository check gave no answer: " + brief(lines)
	}
	if i != len(lines) {
		return a, "the removal check printed more than it should: " + brief(lines[i:])
	}
	return a, ""
}

// ParseRPMRemovalCheck reads RPMRemovalCheck's result and returns why a
// rollback could not restore the package, or "" when it can. In order:
//  1. A result without both answers is a reason.
//  2. rpm -e --test must exit 0 and print nothing; anything else (a
//     package that needs it, several installed versions, an error) is a
//     reason.
//  3. The repository query must exit 0; otherwise its metadata could not
//     be read, which is a reason.
//  4. One of its lines must be exactly the captured version; otherwise
//     that version is not available, which is a reason.
func ParseRPMRemovalCheck(nevra string, res *api.CommandResult) string {
	a, reason := splitRemoval(res)
	if reason != "" {
		return reason
	}
	if a.depsCode != 0 || strings.TrimSpace(strings.Join(a.deps, "")) != "" {
		return fmt.Sprintf("removing it would break or remove installed packages (rpm -e --test exit %d): %s", a.depsCode, brief(a.deps))
	}
	if a.availCode != 0 {
		return fmt.Sprintf("the repository metadata could not be read to find %s (dnf repoquery exit %d): %s", nevra, a.availCode, brief(a.avail))
	}
	for _, l := range a.avail {
		if strings.TrimSpace(l) == availMark+nevra {
			return ""
		}
	}
	return fmt.Sprintf("the installed version %s is not available from the configured repositories", nevra)
}

// ParseDpkgRemovalCheck is ParseRPMRemovalCheck for DpkgRemovalCheck. In
// order:
//  1. A result without both answers is a reason.
//  2. apt-get -s remove must exit 0, and its simulated actions (the Inst,
//     Conf, Remv and Purg lines) must be exactly one removal of name;
//     anything else is a reason.
//  3. apt-cache madison must exit 0; otherwise its metadata could not be
//     read, which is a reason.
//  4. One of its lines must offer name at exactly the captured version;
//     otherwise that version is not available, which is a reason.
func ParseDpkgRemovalCheck(name, ver string, res *api.CommandResult) string {
	a, reason := splitRemoval(res)
	if reason != "" {
		return reason
	}
	base, _, _ := strings.Cut(name, ":")
	if a.depsCode != 0 {
		return fmt.Sprintf("apt could not plan the removal (apt-get -s remove exit %d): %s", a.depsCode, brief(a.deps))
	}
	var actions, others []string
	for _, l := range a.deps {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "Inst", "Conf", "Remv", "Purg":
		default:
			continue
		}
		actions = append(actions, l)
		pkg, _, _ := strings.Cut(f[1], ":")
		if f[0] != "Remv" || pkg != base {
			others = append(others, l)
		}
	}
	if len(actions) != 1 || len(others) != 0 {
		return "removing it would change other installed packages: " + brief(actions)
	}
	if a.availCode != 0 {
		return fmt.Sprintf("the repository metadata could not be read to find %s %s (apt-cache madison exit %d): %s", name, ver, a.availCode, brief(a.avail))
	}
	for _, l := range a.avail {
		f := strings.Split(l, "|")
		if len(f) >= 3 && strings.TrimSpace(f[0]) == base && strings.TrimSpace(f[1]) == ver {
			return ""
		}
	}
	return fmt.Sprintf("the installed version %s of %s is not available from the configured repositories", ver, name)
}
