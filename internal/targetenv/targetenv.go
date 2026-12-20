// Package targetenv builds the command lines that run a script on a target
// host in a clean environment.
//
// A script must not inherit the state of the shell or process that starts
// it. A login shell's startup file can turn off globbing, make an unmatched
// glob abort its command, or define a function named after a tool. Bash
// started as sh still imports an exported SHELLOPTS, an exported BASHOPTS
// and exported functions, so running the script under sh -c is not enough.
// Every form here starts the script from env -i with only a fixed PATH, so
// a new POSIX sh begins with its defaults and the C locale.
package targetenv

import "strings"

// Path is the only variable a target script receives. System directories
// come first, so a directory a user controls can't shadow a system tool.
const Path = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin:/snap/bin"

// path is the PATH the builders use. It is Path except inside a test that
// calls UseTestPath. testEnv is empty except inside a test that calls
// UseTestEnv.
var (
	path    = Path
	testEnv []string
)

// Umask is the file-creation mask every target script starts with. env -i
// does not reset the umask, so a login shell's `umask 077` would otherwise
// make a directory a remediation creates 0700 instead of 0755.
const Umask = 0o022

// umaskPrefix sets Umask at the start of every script the builders wrap.
const umaskPrefix = "umask 022; "

// envPrefix empties the environment and sets path. env(1) is at
// /usr/bin/env on every supported release.
func envPrefix() []string {
	return append([]string{"/usr/bin/env", "-i", "PATH=" + path}, testEnv...)
}

// TB is the part of testing.TB that UseTestPath needs.
type TB interface {
	Helper()
	Cleanup(func())
}

// UseTestPath makes the builders pass p as PATH until tb's test ends, so a
// test can put stub tools first. Only test files may call it; a test in
// this package fails if any other file does.
func UseTestPath(tb TB, p string) {
	tb.Helper()
	saved := path
	path = p
	tb.Cleanup(func() { path = saved })
}

// UseTestEnv adds the NAME=value pairs in kv to the clean environment until
// tb's test ends, so a test's stand-in tools can read their state. Only
// test code may call it.
func UseTestEnv(tb TB, kv ...string) {
	tb.Helper()
	saved := testEnv
	testEnv = append(append([]string(nil), testEnv...), kv...)
	tb.Cleanup(func() { testEnv = saved })
}

// Quote single-quotes s for a POSIX shell. Each single quote in s is
// written as quote, backslash, quote, quote.
func Quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Argv returns the argv that runs script locally in a clean environment:
// /usr/bin/env -i PATH=... /bin/sh -c 'umask 022; script'.
func Argv(script string) []string {
	return append(envPrefix(), "/bin/sh", "-c", umaskPrefix+script)
}

// SudoArgv returns the argv that runs script as root through sudo -n in a
// clean environment. The environment is emptied before sudo runs, and again
// after it, because sudo sets PATH from sudoers' secure_path, which differs
// between releases and may put /usr/local first.
func SudoArgv(script string) []string {
	argv := append(envPrefix(), "sudo", "-n")
	return append(append(argv, envPrefix()...), "/bin/sh", "-c", umaskPrefix+script)
}

// Remote returns the one argument a target's login shell receives to run
// script. The login shell only parses it and execs env, so its own options
// and functions don't reach the script:
//
//   - sudo off:               exec E /bin/sh -c 'umask 022; <script>'
//   - sudo on, no password:   exec E sudo -n E /bin/sh -c 'umask 022; <script>'
//   - sudo on, with password: exec E sudo -S -p <empty> E /bin/sh -c 'umask 022; <script>'
//
// where E is /usr/bin/env -i PATH=<Path>. The second E runs after sudo,
// which sets PATH from sudoers' secure_path.
//
// The password itself never appears here; the caller feeds it on stdin.
func Remote(script string, sudo, password bool) string {
	words := envPrefix()
	for i := 3; i < len(words); i++ {
		words[i] = Quote(words[i])
	}
	env := strings.Join(words, " ") + " "
	q := Quote(umaskPrefix + script)
	switch {
	case !sudo:
		return "exec " + env + "/bin/sh -c " + q
	case password:
		return "exec " + env + "sudo -S -p '' " + env + "/bin/sh -c " + q
	default:
		return "exec " + env + "sudo -n " + env + "/bin/sh -c " + q
	}
}

// ArgumentLength is the length of the longest form Remote gives for script.
// Linux caps one argument at MAX_ARG_STRLEN (128 KiB), so every
// command-length budget is measured with this.
func ArgumentLength(script string) int {
	return len(Remote(script, true, true))
}

// Unwrap returns the script inside a command Remote built, and whether s
// was such a command. A test that stands in for the ssh client reads the
// script through it.
func Unwrap(s string) (string, bool) {
	rest, ok := strings.CutPrefix(s, "exec /usr/bin/env -i ")
	if !ok {
		return "", false
	}
	// Skip the NAME=value words: PATH, then any a test added, each quoted.
	for {
		word, after, found := strings.Cut(rest, " ")
		if !found || !strings.Contains(word, "=") && !strings.HasPrefix(word, "'") {
			break
		}
		if strings.HasPrefix(word, "'") {
			end := quotedEnd(rest)
			if end < 0 {
				return "", false
			}
			after = strings.TrimPrefix(rest[end:], " ")
		}
		rest = after
	}
	for _, sudo := range []string{"sudo -n ", "sudo -S -p '' "} {
		if after, ok := strings.CutPrefix(rest, sudo); ok {
			return Unwrap("exec " + after)
		}
	}
	for _, head := range []string{"/bin/sh -c "} {
		if q, ok := strings.CutPrefix(rest, head); ok {
			if quotedEnd(q) != len(q) {
				return "", false
			}
			return strings.CutPrefix(strings.ReplaceAll(q[1:len(q)-1], `'\''`, "'"), umaskPrefix)
		}
	}
	return "", false
}

// quotedEnd returns the index just past the word Quote wrote at the start
// of s, or -1.
func quotedEnd(s string) int {
	if !strings.HasPrefix(s, "'") {
		return -1
	}
	i := 1
	for {
		j := strings.IndexByte(s[i:], '\'')
		if j < 0 {
			return -1
		}
		i += j + 1
		if strings.HasPrefix(s[i:], `\''`) {
			i += 3
			continue
		}
		return i
	}
}
