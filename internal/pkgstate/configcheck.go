package pkgstate

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

const cfgExit = "kensa-cfg-exit "

// RPMConfigCheck returns the command that asks rpm whether any
// configuration file of the installed packages nevras
// (NAME-VERSION-RELEASE.ARCH) differs from the package: rpm -V of the
// configuration files only, ignoring modification times, dependencies and
// scripts. dnf remove keeps such a file as .rpmsave and the reinstall
// writes the packaged one, so a rollback would not restore it.
func RPMConfigCheck(nevras []string) (string, error) {
	if len(nevras) == 0 {
		return "", fmt.Errorf("no installed version to check")
	}
	q := make([]string, len(nevras))
	for i, n := range nevras {
		if !version.MatchString(n) || strings.HasPrefix(n, "-") {
			return "", fmt.Errorf("%q is not a package identity", n)
		}
		q[i] = "'" + n + "'"
	}
	return "LC_ALL=C; export LC_ALL; rpm -V --nomtime --nodeps --noscripts --configfiles -- " + strings.Join(q, " ") + "; echo \"" + cfgExit + "$?\"", nil
}

// rpmVerifyLine is one rpm -V line for a configuration file: nine result
// characters (or "missing"), the c attribute, and the path.
var rpmVerifyLine = regexp.MustCompile(`^(missing|[.SM5DLUGTP?]{9}) +c (/.*)$`)

// ParseRPMConfigCheck returns "" when rpm -V answered that no configuration
// file differs: exit 0 and no output. Every other answer gives a reason:
// the files that differ, or an answer Kensa cannot read, so the removal is
// refused rather than lose a local change.
func ParseRPMConfigCheck(res *api.CommandResult) string {
	lines, code, ok := markedLines(cfgExit, res)
	if !ok {
		return "rpm could not check the configuration files: " + brief(append(lines, res.Stderr))
	}
	var changed []string
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		m := rpmVerifyLine.FindStringSubmatch(l)
		if m == nil {
			return fmt.Sprintf("rpm could not check the configuration files (exit %d): %s", code, brief(append(lines, res.Stderr)))
		}
		if strings.Trim(m[1], ".") == "" {
			continue
		}
		changed = append(changed, m[2])
	}
	switch {
	case len(changed) > 0:
		return "configuration files differ from the package (" + strings.Join(changed, ", ") + "); removing it keeps them as .rpmsave and installing it again writes the packaged ones"
	case code != 0:
		return fmt.Sprintf("rpm could not check the configuration files (exit %d): %s", code, brief([]string{res.Stderr}))
	}
	return ""
}
