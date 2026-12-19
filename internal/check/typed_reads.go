package check

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

// Readers for the typed check methods that judge a value: each one tells an
// answer apart from a read that failed or was denied, from an exit status or
// an access probe (check-outcome-contract C-02), and runs under LC_ALL=C.

// sbinPath adds the system binary directories, where sshd, getenforce and
// aa-status live, to a PATH that may not hold them (a non-root login on EL).
const sbinPath = "PATH=$PATH:/usr/sbin:/sbin; export PATH; "

// Kernel parameters.

// sysctlProcPath returns the /proc/sys file for a sysctl key, translated the
// way sysctl(8) translates it (procps-ng slashdot): when the first separator
// in the key is a dot, every dot becomes a slash and every slash a dot, so
// net.ipv4.conf.eth0/1.rp_filter names the interface "eth0.1"; when the
// first separator is a slash, the key is a path already. A key with an
// empty, "." or ".." component, or a control character, is invalid.
func sysctlProcPath(key string) (string, error) {
	if key == "" || strings.ContainsAny(key, "\x00\n\r\t") {
		return "", fmt.Errorf("check sysctl_value: invalid key %q", key)
	}
	p := key
	if i := strings.IndexAny(key, "./"); i >= 0 && key[i] == '.' {
		var b strings.Builder
		for _, r := range key {
			switch r {
			case '.':
				b.WriteByte('/')
			case '/':
				b.WriteByte('.')
			default:
				b.WriteRune(r)
			}
		}
		p = b.String()
	}
	for _, c := range strings.Split(p, "/") {
		if c == "" || c == "." || c == ".." {
			return "", fmt.Errorf("check sysctl_value: invalid key %q: it names no single /proc/sys entry", key)
		}
	}
	return "/proc/sys/" + p, nil
}

// sysctlCommand reads one /proc/sys file, as sysctl -n does.
func sysctlCommand(path string) string {
	return cLocale + "cat -- " + shellQuote(path)
}

// Package databases, presence.

// dpkgInstalledStatus reports whether a dpkg status abbreviation (three
// characters: selection, status, error flag) is a package dpkg has fully
// installed: status "i" and no error flag.
func dpkgInstalledStatus(status string) bool {
	return len(status) == 3 && status[1] == 'i' && status[2] == ' '
}

// parseDpkgPresence reads dpkgAbsenceCommand's result for a presence check:
// famInstalled only for a package dpkg has fully installed; a package it
// left half-installed, unpacked or removed is famAbsent. The database must
// answer as parseDpkgAbsence requires.
func parseDpkgPresence(name string, res *api.CommandResult) (pkgFamily, error) {
	fam, err := parseDpkgAbsence(name, res)
	if err != nil || fam != famInstalled {
		return fam, err
	}
	a, _ := splitPkgAnswer("dpkg", res)
	for _, l := range a.pkg {
		status, _, _ := strings.Cut(strings.TrimPrefix(l, pkgLine), "|")
		if dpkgInstalledStatus(status) {
			return famInstalled, nil
		}
	}
	return famAbsent, nil
}

// packagePresence runs the rpm query, when withRPM, and the dpkg query, and
// decides whether name is installed. A database that lists it installed is
// proof. Otherwise a query that failed, or a host where no database
// answered, is an error; and the package is not installed only when at
// least one database answered and none lists it.
func packagePresence(ctx context.Context, transport api.Transport, method, name string, withRPM bool) (bool, string, error) {
	type reader struct {
		tool  string
		cmd   string
		parse func(string, *api.CommandResult) (pkgFamily, error)
	}
	var readers []reader
	if withRPM {
		readers = append(readers, reader{"rpm", rpmAbsenceCommand(name), parseRPMAbsence})
	}
	readers = append(readers, reader{"dpkg", dpkgAbsenceCommand(name), parseDpkgPresence})
	var errs, answered []string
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
			return true, fmt.Sprintf("%s: %s is installed (%s)", method, name, r.tool), nil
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
	return false, fmt.Sprintf("%s: %s is not installed (%s)", method, name, strings.Join(answered, ", ")), nil
}

// Files.

// fileStatCommand proves whether path exists, then prints its mode, owner
// and group. stat exits 1 both for a missing path and for one the scan
// identity cannot reach, so the existence answer comes from kensa_absent.
func fileStatCommand(path string) string {
	q := shellQuote(path)
	return cLocale + absentProbe +
		"kensa_a=$(kensa_absent " + q + "); echo \"$kensa_a\"; " +
		"[ \"$kensa_a\" = present ] || exit 0; " +
		"stat -c 'kensa-stat %a %U %G' -- " + q
}

// fileGrepCommand proves whether path exists, then runs grep with flags
// (-qE or -qF) for pattern and prints its exit status.
func fileGrepCommand(path, flags, pattern string) string {
	q := shellQuote(path)
	return cLocale + absentProbe +
		"kensa_a=$(kensa_absent " + q + "); echo \"$kensa_a\"; " +
		"[ \"$kensa_a\" = present ] || exit 0; " +
		"grep " + flags + " -e " + shellQuote(pattern) + " -- " + q + "; echo \"kensa-grep $?\""
}

// fileAnswer reads the first line of fileStatCommand or fileGrepCommand.
func fileAnswer(res *api.CommandResult) (pathAnswer, []string, error) {
	if res.ExitCode != 0 {
		return 0, nil, fmt.Errorf("the file probe exited %d: %s", res.ExitCode, brief(res.Stdout, res.Stderr))
	}
	lines := splitLines(res.Stdout)
	if len(lines) == 0 {
		return 0, nil, fmt.Errorf("the file probe printed nothing")
	}
	answers, err := parsePathAnswers(&api.CommandResult{Stdout: lines[0]}, 1)
	if err != nil {
		return 0, nil, err
	}
	return answers[0], lines[1:], nil
}

// statLine is stat's output in fileStatCommand.
var statLine = regexp.MustCompile(`^kensa-stat ([0-7]{1,4}) (\S+) (\S+)$`)

// Systemd.

func isEnabledCommand(name string) string {
	return cLocale + "systemctl is-enabled " + shellQuote(name)
}
func isActiveCommand(name string) string { return cLocale + "systemctl is-active " + shellQuote(name) }

const getDefaultCommand = cLocale + "systemctl get-default"

// isActiveAnswer returns the state `systemctl is-active` printed, or an
// error when it printed none: systemctl prints an active state for every
// unit it can ask systemd about, so no state means the read failed.
func isActiveAnswer(method, name string, res *api.CommandResult) (string, error) {
	out := strings.TrimSpace(res.Stdout)
	if !isActiveStates[out] {
		return "", fmt.Errorf("check %s: cannot read whether %s is active: systemctl is-active exited %d with no unit state: %s",
			method, name, res.ExitCode, brief(res.Stdout, res.Stderr))
	}
	return out, nil
}

// Programs that report a setting.

const sshdCommand = cLocale + sbinPath + "sshd -T"

const getenforceCommand = cLocale + sbinPath + "getenforce"

// aaStatusCommand runs aa-status for its exit status only, which
// aa-status(8) defines: 0 enabled with policy loaded, 1 not enabled, 2
// enabled with no policy, 3 control files unavailable, 4 insufficient
// privileges.
const aaStatusCommand = cLocale + sbinPath + "aa-status >/dev/null"

// findmntNotMounted is the line findmntCommand prints when findmnt found
// no file system at the mount point and could read the mount table.
const findmntNotMounted = "kensa-not-mounted"

// findmntCommand prints the mount options at mountPoint. findmnt(8) exits 1
// both when nothing is mounted there and when it cannot read the mount
// table. On exit 1 the command asks findmnt for the root file system,
// which is always mounted: when that succeeds, the table was read and
// findmntNotMounted is printed.
func findmntCommand(mountPoint string) string {
	return cLocale + "findmnt -n -o OPTIONS -- " + shellQuote(mountPoint) + "; kensa_rc=$?; " +
		"if [ \"$kensa_rc\" = 1 ] && findmnt -n -o TARGET -- / >/dev/null 2>&1; then echo " + findmntNotMounted + "; fi; " +
		"exit \"$kensa_rc\""
}

// Boot parameters.

const cmdlineCommand = cLocale + "cat /proc/cmdline"

// grubDefaultFile is the persistent kernel command line grub-mkconfig reads.
const grubDefaultFile = "/etc/default/grub"

// grubDefaultCommand prints /etc/default/grub with each line prefixed "| ",
// then one marker: kensa-read when the whole file was read, kensa-absent
// when kensa_absent proved it missing, kensa-denied otherwise.
const grubDefaultCommand = cLocale + absentProbe +
	"case $(kensa_absent " + grubDefaultFile + ") in " +
	"absent) echo kensa-absent;; " +
	"present) if [ -r " + grubDefaultFile + " ] && { kensa_l=; while IFS= read -r kensa_l || [ -n \"$kensa_l\" ]; do printf '| %s\\n' \"$kensa_l\"; done < " + grubDefaultFile + "; }; " +
	"then echo kensa-read; else echo kensa-denied; fi;; " +
	"*) echo kensa-denied;; esac"

// grubAssign matches a plain assignment to GRUB_CMDLINE_LINUX or
// GRUB_CMDLINE_LINUX_DEFAULT, with an optional export.
var grubAssign = regexp.MustCompile(`^\s*(?:export\s+)?(GRUB_CMDLINE_LINUX(?:_DEFAULT)?)=(.*)$`)

// grubExport matches a line that only exports the two variables.
var grubExport = regexp.MustCompile(`^\s*export(?:\s+GRUB_CMDLINE_LINUX(?:_DEFAULT)?)+\s*$`)

// shellName matches a shell name, to find the two variables as whole names.
var shellName = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)

// isGrubCmdlineVar reports whether name is one of the two variables.
func isGrubCmdlineVar(name string) bool {
	return name == "GRUB_CMDLINE_LINUX" || name == "GRUB_CMDLINE_LINUX_DEFAULT"
}

// grubCmdlineTokens returns the words of GRUB_CMDLINE_LINUX and
// GRUB_CMDLINE_LINUX_DEFAULT as the shell that sources /etc/default/grub
// would leave them: the last assignment wins, and a reference to either
// variable is expanded. Only a plain assignment of one quoted or bare word
// is evaluated. Any other line that names either variable (+=, a
// condition, several commands on a line) and any value with another
// expansion, an escape, a glued word or an unclosed quote is an error. So
// is any file with a line that is not a plain assignment or export
// (grubAllowlist), where a line that looks like an assignment may not run
// as one. It reads only the constructs listed here; it is not a shell, and
// a file outside them is an error rather than a guess.
func grubCmdlineTokens(lines []string) ([]string, error) {
	if err := grubAllowlist(lines); err != nil {
		return nil, fmt.Errorf("%s: %w", grubDefaultFile, err)
	}
	vars := map[string]string{}
	for _, l := range lines {
		if t := strings.TrimSpace(l); t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		m := grubAssign.FindStringSubmatch(l)
		if m == nil {
			if grubExport.MatchString(l) {
				continue
			}
			for _, name := range shellName.FindAllString(l, -1) {
				if isGrubCmdlineVar(name) {
					return nil, fmt.Errorf("%s: cannot evaluate the line %q", grubDefaultFile, l)
				}
			}
			continue
		}
		v, err := grubShellWord(m[2], vars)
		if err != nil {
			return nil, fmt.Errorf("%s: cannot evaluate %s: %w", grubDefaultFile, m[1], err)
		}
		vars[m[1]] = v
	}
	return strings.Fields(vars["GRUB_CMDLINE_LINUX"] + " " + vars["GRUB_CMDLINE_LINUX_DEFAULT"]), nil
}

// grubAnyAssign matches an assignment to any shell name, with an optional
// export; the group is the text after "=".
var grubAnyAssign = regexp.MustCompile(`^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*=(.*)$`)

// grubExportNames matches a line that only exports names.
var grubExportNames = regexp.MustCompile(`^\s*export(?:\s+[A-Za-z_][A-Za-z0-9_]*)+\s*$`)

// grubAllowlist accepts a file only when every line, once its comment is
// removed, is empty, a bare "export NAME...", or "[export] NAME=<one word>"
// with every quote closed on the line. Any other line (a condition, a
// loop, a subshell, a function, a here-document, a continued or chained
// command, eval) can change what the file leaves in the variables, so the
// file is refused rather than guessed.
func grubAllowlist(lines []string) error {
	for i, l := range lines {
		code, closed := grubCode(l)
		switch {
		case !closed:
			return fmt.Errorf("line %d leaves a quote open", i+1)
		case strings.TrimSpace(code) == "", grubExportNames.MatchString(code):
			continue
		}
		m := grubAnyAssign.FindStringSubmatch(code)
		if m == nil || !grubOneWord(m[1]) {
			return fmt.Errorf("line %d is not a plain assignment or export", i+1)
		}
	}
	return nil
}

// grubCode returns the part of line before an unquoted comment, and
// whether every quote (single, double or backquote) is closed by its end.
// A backslash outside single quotes escapes the next character.
func grubCode(line string) (string, bool) {
	quote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			if i == len(line)-1 {
				return line, false
			}
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			return line[:i], true
		}
	}
	return line, quote == 0
}

// grubOneWord reports whether v is one shell word, quotes closed, with
// nothing but whitespace after it and no unquoted operator in it.
func grubOneWord(v string) bool {
	quote := byte(0)
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == ' ' || c == '\t':
			return quote == 0 && strings.TrimSpace(v[i:]) == ""
		case strings.IndexByte(";&|<>()", c) >= 0:
			return false
		}
	}
	return quote == 0
}

// grubExpand expands $NAME and ${NAME} for the two variables in s. Any
// other use of $, a backquote or a backslash is an error.
func grubExpand(s string, vars map[string]string) (string, error) {
	if strings.ContainsAny(s, "`\\") {
		return "", fmt.Errorf("the value uses shell expansion Kensa does not evaluate")
	}
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '$')
		if i < 0 {
			b.WriteString(s)
			return b.String(), nil
		}
		b.WriteString(s[:i])
		s = s[i+1:]
		name := ""
		if strings.HasPrefix(s, "{") {
			end := strings.IndexByte(s, '}')
			if end < 0 {
				return "", fmt.Errorf("the value uses shell expansion Kensa does not evaluate")
			}
			name, s = s[1:end], s[end+1:]
		} else if loc := shellName.FindStringIndex(s); loc != nil && loc[0] == 0 {
			name, s = s[:loc[1]], s[loc[1]:]
		}
		if !isGrubCmdlineVar(name) {
			return "", fmt.Errorf("the value uses shell expansion Kensa does not evaluate")
		}
		b.WriteString(vars[name])
	}
}

// grubShellWord evaluates the text after "=": one "double", 'single' or
// bare word, then nothing or whitespace and an optional comment.
func grubShellWord(w string, vars map[string]string) (string, error) {
	var out, rest string
	switch {
	case w == "" || w[0] == ' ' || w[0] == '\t':
		out, rest = "", w
	case w[0] == '"':
		end := strings.IndexByte(w[1:], '"')
		if end < 0 {
			return "", fmt.Errorf("unclosed double quote")
		}
		v, err := grubExpand(w[1:1+end], vars)
		if err != nil {
			return "", err
		}
		out, rest = v, w[2+end:]
	case w[0] == '\'':
		end := strings.IndexByte(w[1:], '\'')
		if end < 0 {
			return "", fmt.Errorf("unclosed single quote")
		}
		out, rest = w[1:1+end], w[2+end:]
	default:
		end := strings.IndexAny(w, " \t")
		if end < 0 {
			end = len(w)
		}
		word := w[:end]
		if strings.ContainsAny(word, "\"'~;&|<>()") {
			return "", fmt.Errorf("the value uses shell syntax Kensa does not evaluate")
		}
		v, err := grubExpand(word, vars)
		if err != nil {
			return "", err
		}
		out, rest = v, w[end:]
	}
	if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
		return "", fmt.Errorf("unexpected text joined to the value: %q", rest)
	}
	if r := strings.TrimSpace(rest); r != "" && !strings.HasPrefix(r, "#") {
		return "", fmt.Errorf("unexpected text after the value: %q", r)
	}
	return out, nil
}

// cmdlineHas reports whether the last occurrence of key in tokens is
// key=expected. The kernel applies parameters in order, so a later
// occurrence overrides an earlier one. A bare key sets no value, so it is
// skipped: the kernel ignores a bare "audit", and a bare init_on_alloc,
// init_on_free or page_poison fails to parse and leaves the setting as it
// was. A bare key alone never satisfies an expected value.
func cmdlineHas(tokens []string, key, expected string) bool {
	found, value := false, ""
	for _, t := range tokens {
		k, v, hasValue := strings.Cut(t, "=")
		if k != key || !hasValue {
			continue
		}
		found, value = true, v
	}
	return found && value == expected
}

// SysctlReadPrefix starts every command sysctl_value sends.
const SysctlReadPrefix = cLocale + "cat -- '/proc/sys/"

// SysctlReadCommand returns the command sysctl_value sends for key, or ""
// for a key it rejects.
func SysctlReadCommand(key string) string {
	path, err := sysctlProcPath(key)
	if err != nil {
		return ""
	}
	return sysctlCommand(path)
}
