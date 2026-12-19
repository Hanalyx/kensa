package pkgstate

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

const verifyExit = "kensa-verify-exit "

// RPMChangeCheck returns the command that asks rpm whether any file of the
// installed packages nevras (NAME-VERSION-RELEASE.ARCH) differs from the
// package: rpm -V, ignoring modification times, dependencies and scripts.
// Removing the package deletes a changed file, or keeps a changed
// configuration file as .rpmsave, and installing it again writes the
// packaged one, so a rollback would not restore it.
func RPMChangeCheck(nevras []string) (string, error) {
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
	return "LC_ALL=C; export LC_ALL; rpm -V --nomtime --nodeps --noscripts -- " + strings.Join(q, " ") + "; echo \"" + verifyExit + "$?\"", nil
}

// rpmVerifyLine is one rpm -V line: nine result characters (or
// "missing"), the file's attribute (c configuration, d documentation, g
// ghost, l license, r readme) or none, and the path. Measured with rpm
// 4.14.3, 4.16.1.3 and 4.19.1.1: "S.5......  c /etc/vsftpd/vsftpd.conf",
// ".M.......    /usr/sbin/vsftpd", "missing   d /usr/share/man/...".
var rpmVerifyLine = regexp.MustCompile(`^(missing|[.SM5DLUGTP?]{9}) +(?:[cdglr] +)?(/.*)$`)

// ParseRPMChangeCheck returns "" when rpm -V answered that no file
// differs: exit 0 and no output. Every other answer gives a reason: the
// files that differ, or an answer Kensa cannot read, so the removal is
// refused rather than lose a local change.
func ParseRPMChangeCheck(res *api.CommandResult) string {
	lines, code, ok := markedLines(verifyExit, res)
	if !ok {
		return "rpm could not check the package's files: " + brief(append(lines, res.Stderr))
	}
	var changed []string
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		m := rpmVerifyLine.FindStringSubmatch(l)
		if m == nil {
			return fmt.Sprintf("rpm could not check the package's files (exit %d): %s", code, brief(append(lines, res.Stderr)))
		}
		if strings.Trim(m[1], ".") == "" {
			continue
		}
		changed = append(changed, m[2])
	}
	switch {
	case len(changed) > 0:
		return "files differ from the package (" + strings.Join(changed, ", ") + "); removing it deletes them, or keeps a configuration file as .rpmsave, and installing it again writes the packaged ones"
	case code != 0:
		return fmt.Sprintf("rpm could not check the package's files (exit %d): %s", code, brief([]string{res.Stderr}))
	}
	return ""
}
