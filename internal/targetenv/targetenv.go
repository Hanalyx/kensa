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
// /usr/bin/env -i PATH=... /bin/sh -c script.
func Argv(script string) []string {
	return append(envPrefix(), "/bin/sh", "-c", script)
}

// SudoArgv returns the argv that runs script as root through sudo -n in a
// clean environment. The environment is emptied before sudo runs, so sudo
// passes on a clean one whatever sudoers says about env_reset.
func SudoArgv(script string) []string {
	return append(envPrefix(), "sudo", "-n", "sh", "-c", script)
}

// Remote returns the one argument a target's login shell receives to run
// script. The login shell only parses it and execs env, so its own options
// and functions don't reach the script:
//
//   - sudo off:               exec /usr/bin/env -i PATH=... /bin/sh -c '<script>'
//   - sudo on, no password:   exec /usr/bin/env -i PATH=... sudo -n sh -c '<script>'
//   - sudo on, with password: exec /usr/bin/env -i PATH=... sudo -S -p <empty> sh -c '<script>'
//
// The password itself never appears here; the caller feeds it on stdin.
func Remote(script string, sudo, password bool) string {
	words := envPrefix()
	for i := 3; i < len(words); i++ {
		words[i] = Quote(words[i])
	}
	head := "exec " + strings.Join(words, " ") + " "
	switch {
	case !sudo:
		return head + "/bin/sh -c " + Quote(script)
	case password:
		return head + "sudo -S -p '' sh -c " + Quote(script)
	default:
		return head + "sudo -n sh -c " + Quote(script)
	}
}

// ArgumentLength is the length of the longest form Remote gives for script.
// Linux caps one argument at MAX_ARG_STRLEN (128 KiB), so every
// command-length budget is measured with this.
func ArgumentLength(script string) int {
	return len(Remote(script, true, true))
}
