package ssh

import (
	"context"
	"errors"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/transport/sshtest"
)

// Test fixtures only, not credentials. pragma: allowlist secret
const (
	leakSSHPassword  = "Kw4-mjRz" // pragma: allowlist secret
	leakSudoPassword = "Zx9-qvTy" // pragma: allowlist secret
)

// leakStandIn puts on PATH an sshpass, an ssh and an scp that print
// "debug1: sshpass=$SSHPASS ssh=<sshPW> sudo=<sudoPW>" to stderr on every
// call; SSHPASS is set only on Connect's master call. The ssh models a
// master with sshtest.MasterShell; the file mode beside it picks what its
// -fN call does (ok, taken, fail or deaf), the file runexit holds the exit
// code of every other call, and the file runsay one more stderr line for
// those calls.
func leakStandIn(t *testing.T, sshPW, sudoPW string) (set func(name, value string)) {
	t.Helper()
	bin := t.TempDir()
	set = func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(bin, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	set("mode", "ok")
	set("runexit", "0")
	set("runsay", "")
	say := `echo "debug1: sshpass=$SSHPASS ssh=` + sshPW + ` sudo=` + sudoPW + `" >&2
`
	ssh := `#!/bin/sh
` + say + sshtest.MasterShell + `
sock=; for a do case "$a" in ControlPath=*) sock=${a#ControlPath=};; esac; done
if [ "$1" = -fN ]; then
  case $(cat ` + filepath.Join(bin, "mode") + `) in
    taken) echo "ControlSocket $sock already exists, disabling multiplexing" >&2; exit 255;;
    fail) exit 255;;
    deaf) exit 0;;
  esac
fi
kensa_master "$@"
cat ` + filepath.Join(bin, "runsay") + ` >&2
exit $(cat ` + filepath.Join(bin, "runexit") + `)
`
	files := map[string]string{
		"ssh":     ssh,
		"sshpass": "#!/bin/sh\n[ \"$1\" = -e ] && shift\nexec \"$@\"\n",
		"scp":     "#!/bin/sh\n" + say + "exit 1\n",
	}
	for name, script := range files {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	return set
}

// hidesSecrets fails unless err carries the stand-in's line with neither of
// cfg's passwords in clear: no four characters in a row of either one, and
// "ssh=***" (and "sudo=***" when cfg has a sudo password) in their place.
// On Connect's master call, SSHPASS is the SSH password too.
func hidesSecrets(t *testing.T, what string, err error, cfg Config) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: no error", what)
	}
	msg := err.Error()
	for _, pw := range []string{cfg.Password, cfg.SudoPassword} {
		for i := 0; i+4 <= len(pw); i++ {
			if strings.Contains(msg, pw[i:i+4]) {
				t.Errorf("%s: the error shows %q of a password: %s", what, pw[i:i+4], msg)
				break
			}
		}
	}
	want := "ssh=***"
	if cfg.SudoPassword != "" {
		want += " sudo=***"
	}
	if !strings.Contains(msg, want) {
		t.Errorf("%s: the error does not carry %q: %s", what, want, msg)
	}
}

// Every error the transport builds from ssh, sshpass or scp output shows
// neither the SSH password nor the sudo password, on every Connect refusal,
// each sudo probe error, Run's lost connection and its error without an exit
// status, Put and Get, while the rest of the output is kept, also when the
// SSH password is part of the sudo password.
//
// @spec ssh-connection
// @ac AC-15
func TestEveryErrorWithSSHOutputHidesThePasswords(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-15")
	config := func(t *testing.T, sshPW, sudoPW string) Config {
		return Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: shortSocketDir(t), ConnectTimeout: 5 * time.Second,
			Password: sshPW, Sudo: true, SudoPassword: sudoPW}
	}
	for _, c := range []struct{ name, mode, sshPW, sudoPW, want string }{
		{"connect taken", "taken", leakSSHPassword, leakSudoPassword, "was taken by another connection"},
		{"connect fail", "fail", leakSSHPassword, leakSudoPassword, "connect failed"},
		{"connect deaf", "deaf", leakSSHPassword, leakSudoPassword, "no master answers"},
		// Replacing the SSH password first would leave "***-Tail9" of the
		// sudo password in clear.
		{"connect taken, the ssh password inside the sudo password", "taken", "Pq7w", "Pq7w-Tail9", "was taken by another connection"}, // pragma: allowlist secret
	} {
		t.Run(c.name, func(t *testing.T) {
			set := leakStandIn(t, c.sshPW, c.sudoPW)
			set("mode", c.mode)
			cfg := config(t, c.sshPW, c.sudoPW)
			tr, err := Connect(context.Background(), cfg)
			if tr != nil || err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Connect: %v, %v; want a refusal that says %q", tr, err, c.want)
			}
			hidesSecrets(t, "Connect", err, cfg)
			noSocketDirs(t, cfg.SocketDir)
		})
	}
	for _, c := range []struct{ name, sudoPW, say, want string }{
		{"sudo probe failed", leakSudoPassword, "", "sudo probe"},
		{"sudo password rejected", leakSudoPassword, "Sorry, try again.", "sudo password rejected"},
		{"sudo requires a password", "", "sudo: a password is required", "requires a password"},
	} {
		t.Run(c.name, func(t *testing.T) {
			set := leakStandIn(t, leakSSHPassword, leakSudoPassword)
			set("runexit", "1")
			set("runsay", c.say)
			cfg := config(t, leakSSHPassword, c.sudoPW)
			tr, err := Connect(context.Background(), cfg)
			if tr != nil || err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Connect: %v, %v; want the sudo probe's refusal that says %q", tr, err, c.want)
			}
			hidesSecrets(t, c.name, err, cfg)
		})
	}
	t.Run("run put and get", func(t *testing.T) {
		set := leakStandIn(t, leakSSHPassword, leakSudoPassword)
		cfg := config(t, leakSSHPassword, leakSudoPassword)
		tr, err := Connect(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tr.Close() })
		set("runexit", "255")
		res, err := tr.Run(context.Background(), "true")
		if res != nil || !errors.Is(err, ErrConnectionLost) {
			t.Fatalf("Run on an ssh exit of 255: %v, %v", res, err)
		}
		hidesSecrets(t, "Run", err, cfg)
		set("runexit", "0")
		local := filepath.Join(t.TempDir(), "f")
		if err := os.WriteFile(local, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		hidesSecrets(t, "Put", tr.Put(context.Background(), local, "/tmp/f", 0o600), cfg)
		hidesSecrets(t, "Get", tr.Get(context.Background(), "/tmp/f", local), cfg)
		// An ssh client that ends without an exit status after writing to its
		// stderr.
		saved := runClient
		runClient = func(cmd *exec.Cmd) error {
			_, _ = cmd.Stderr.Write([]byte("debug1: ssh=" + leakSSHPassword + " sudo=" + leakSudoPassword + "\n"))
			return errors.New("no exit status")
		}
		t.Cleanup(func() { runClient = saved })
		res, err = tr.Run(context.Background(), "true")
		if res != nil || err == nil || !strings.Contains(err.Error(), "no exit status") {
			t.Fatalf("Run with no exit status: %v, %v", res, err)
		}
		hidesSecrets(t, "Run with no exit status", err, cfg)
	})
}

// scrubSecrets hides every occurrence of each password, including where one
// password contains the other, the two are equal, or they overlap, so no
// part of either is left in clear. A run of overlapping or back-to-back
// occurrences becomes one ***, and so does the start of a password that
// the text ends partway through.
//
// @spec ssh-connection
// @ac AC-15
func TestScrubSecretsHidesOverlappingPasswords(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-15")
	for _, c := range []struct{ name, sshPW, sudoPW, in, want string }{
		{"ssh password inside the sudo password", "Pq7w", "Pq7w-Tail9", "a=Pq7w-Tail9 b=Pq7w", "a=*** b=***"},
		{"sudo password inside the ssh password", "Pq7w-Tail9", "Pq7w", "a=Pq7w-Tail9 b=Pq7w", "a=*** b=***"},
		{"equal passwords", "Pq7w", "Pq7w", "a=Pq7w b=Pq7w", "a=*** b=***"},
		{"ssh password overlaps the start of the sudo password", "abcd", "cdef", "x abcdef y abcd z cdef", "x *** y *** z ***"},
		{"sudo password overlaps the start of the ssh password", "cdef", "abcd", "x abcdef y abcd z cdef", "x *** y *** z ***"},
		{"one password twice, overlapping itself", "aba", "", "x ababa y", "x *** y"},
		{"one password twice, back to back", "Pq7w", "", "x Pq7wPq7w y", "x *** y"},
		{"the two passwords back to back", "abcd", "efgh", "x abcdefgh y", "x *** y"},
		{"a password cut off at the end", "Pq7w", "", "x Pq7", "x ***"},
		{"a cut-off password right after a whole one", "Pq7w", "", "x Pq7wPq", "x ***"},
		{"the longest cut-off start of a password that repeats itself", "abab-x", "", "x abab", "x ***"},
		{"the cut-off start of the sudo password", "Pq7w", "Tail9", "x Tai", "x ***"},
		{"output that ends with a byte no password starts with", "Pq7w", "Tail9", "x Pq7w y", "x *** y"},
		{"no password", "", "", "x abcd y", "x abcd y"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := scrubSecrets(Config{Password: c.sshPW, SudoPassword: c.sudoPW}, c.in)
			if got != c.want {
				t.Errorf("scrubSecrets(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}
