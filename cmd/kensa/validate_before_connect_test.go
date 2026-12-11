package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Hanalyx/kensa/internal/store"
)

// noConnectRig is a host that must never be reached. ssh on PATH records
// every invocation and fails, so a command that runs anything on the host
// leaves a line in log; port is a loopback listener that counts every
// connection made to it, so a dial that does not go through ssh is counted
// too. The store and the rule directory exist before the command runs.
type noConnectRig struct {
	dir, log, db, rules, port string
	accepts                   *atomic.Int64
}

func newNoConnectRig(t *testing.T) *noConnectRig {
	t.Helper()
	dir := t.TempDir()
	if strings.ContainsAny(dir, "'\"$`\\") {
		t.Skip("temporary path needs quoting: " + dir)
	}
	r := &noConnectRig{dir: dir, log: filepath.Join(dir, "ssh.log"), db: filepath.Join(dir, "store.db"), rules: filepath.Join(dir, "rules"), accepts: new(atomic.Int64)}
	installShim(t, dir, "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '"+r.log+"'\nexit 255\n")
	if err := os.WriteFile(filepath.Join(dir, "scp"), []byte("#!/bin/sh\nprintf 'scp %s\\n' \"$*\" >> '"+r.log+"'\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.accepts.Add(1)
			_ = c.Close()
		}
	}()
	_, r.port, _ = net.SplitHostPort(ln.Addr().String())
	s, err := store.OpenSQLite(context.Background(), r.db)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(r.rules, 0o700); err != nil {
		t.Fatal(err)
	}
	writeMinimalRule(t, r.rules, "a.yml", "rule-a")
	return r
}

// reset forgets what an earlier subtest did on this rig, so that each case
// is judged only by its own run.
func (r *noConnectRig) reset(t *testing.T) {
	t.Helper()
	if err := os.Remove(r.log); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	r.accepts.Store(0)
}

// nothingRan fails when the host was reached in any way or the store changed.
func (r *noConnectRig) nothingRan(t *testing.T, storeBefore string) {
	t.Helper()
	b, err := os.ReadFile(r.log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(b) != 0 {
		t.Errorf("ssh ran before the refusal:\n%s", b)
	}
	if n := r.accepts.Load(); n != 0 {
		t.Errorf("%d connection(s) reached the host's port before the refusal", n)
	}
	if after := storeRows(t, r.db); after != storeBefore {
		t.Errorf("the store changed before the refusal:\nbefore:\n%s\nafter:\n%s", storeBefore, after)
	}
}

// badOutputs are the output arguments a command cannot write, with a name for
// each; unsupported is a known format with no writer for the command's
// result. The paths are filled in per rig. A destination inside a directory this
// account cannot write is skipped as root, which can write anywhere.
func badOutputs(t *testing.T, r *noConnectRig, unsupported string) map[string][]string {
	t.Helper()
	asDir := filepath.Join(r.dir, "a-directory")
	if err := os.MkdirAll(asDir, 0o700); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(r.dir, "locked")
	if err := os.MkdirAll(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	cases := map[string][]string{
		"an unknown format":                        {"-o=table"},
		"a format with no writer for the result":   {"-o=" + unsupported},
		"a format that needs a path, given none":   {"-o=pdf"},
		"a destination whose directory is missing": {"-o=json:" + filepath.Join(r.dir, "missing", "out.json")},
		"a destination that is a directory":        {"-o=json:" + asDir},
		"a destination under /dev":                 {"-o=json:/dev/kensa-validate-before-connect"},
		"a bad second output after a good one":     {"-o=json:" + filepath.Join(r.dir, "good.json"), "-o=table"},
	}
	if os.Geteuid() != 0 {
		cases["a destination in a directory this account cannot write"] = []string{"-o=json:" + filepath.Join(locked, "out.json")}
	}
	return cases
}

// pseudoFSRule is the refusal for a destination under /dev, /proc or /sys.
const pseudoFSRule = "writing under /dev, /proc, or /sys is unsupported"

// shmName is a new name in /dev/shm, a directory every account may write.
const shmName = "/dev/shm/kensa-validate-before-connect-new"

// TestRemediateRefusesAnOutputItCannotWriteBeforeConnecting: every -o and
// --format value remediate cannot honor is refused with exit 2 before the host
// is reached, in direct SSH and in agent mode, with the store unchanged and
// no output file created.
//
// @spec cli-validate-before-connect
// @ac AC-01
func TestRemediateRefusesAnOutputItCannotWriteBeforeConnecting(t *testing.T) {
	t.Log("// @spec cli-validate-before-connect\n// @ac AC-01")
	for _, agent := range []bool{false, true} {
		r := newNoConnectRig(t)
		cases := badOutputs(t, r, "jsonl")
		cases["an unknown --format"] = []string{"--format=bogus"}
		cases["a scan-only --format"] = []string{"--format=jsonl"}
		cases["--oscal into a missing directory"] = []string{"--oscal=" + filepath.Join(r.dir, "missing", "ar.json")}
		cases["--oscal under /dev"] = []string{"--oscal=/dev/kensa-validate-before-connect"}
		// Each of these is writable by any account, so only the rule for
		// /dev, /proc and /sys refuses it.
		pseudo := map[string]bool{
			"-o to /dev/null":              true,
			"-o to /dev/stdout":            true,
			"-o to a new name in /dev/shm": true,
			"--oscal to /dev/null":         true,
			"a destination under /dev":     true,
			"--oscal under /dev":           true,
		}
		cases["-o to /dev/null"] = []string{"-o=json:/dev/null"}
		cases["-o to /dev/stdout"] = []string{"-o=json:/dev/stdout"}
		cases["-o to a new name in /dev/shm"] = []string{"-o=json:" + shmName}
		cases["--oscal to /dev/null"] = []string{"--oscal=/dev/null"}
		for name, extra := range cases {
			mode := "direct SSH"
			if agent {
				mode = "agent mode"
			}
			t.Run(mode+"/"+name, func(t *testing.T) {
				if agent {
					t.Setenv("KENSA_NO_AGENT", "")
				} else {
					t.Setenv("KENSA_NO_AGENT", "1")
				}
				r.reset(t)
				before := storeRows(t, r.db)
				argv := append([]string{"--db", r.db, "remediate", "--host=127.0.0.1", "--port=" + r.port, "--user=fixture", "--rules-dir=" + r.rules}, extra...)
				code, out, errOut := runCLICapture(t, argv...)
				if code != 2 {
					t.Fatalf("exit %d, want 2:\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
				}
				r.nothingRan(t, before)
				if _, err := os.Stat(filepath.Join(r.dir, "good.json")); !os.IsNotExist(err) {
					t.Errorf("a refused run created an output file (stat err %v)", err)
				}
				if _, err := os.Stat(shmName); !os.IsNotExist(err) {
					t.Errorf("a refused run created %s (stat err %v)", shmName, err)
				}
				if pseudo[name] && !strings.Contains(errOut, pseudoFSRule) {
					t.Errorf("refused, but not by the rule for /dev, /proc and /sys:\n%s", errOut)
				}
			})
		}
	}
}

// TestRemediateRefusesAStdoutWithNoReaderBeforeConnecting: when the result
// goes to stdout and the reader of stdout is already gone, remediate refuses
// with exit 2 before the host is reached, in direct SSH and in agent mode.
// When the result goes to a file, or --quiet discards it, the same stdout is
// no reason to refuse, and the run goes on to the host.
//
// @spec cli-validate-before-connect
// @ac AC-07
func TestRemediateRefusesAStdoutWithNoReaderBeforeConnecting(t *testing.T) {
	t.Log("// @spec cli-validate-before-connect\n// @ac AC-07")
	for _, agent := range []bool{false, true} {
		mode, noAgent := "direct SSH", "1"
		if agent {
			mode, noAgent = "agent mode", ""
		}
		for name, extra := range map[string][]string{
			"the streamed table":  nil,
			"--format=json":       {"--format=json"},
			"-o json":             {"-o=json"},
			"-o json:-":           {"-o=json:-"},
			"a file, then stdout": {"-o=json:" + filepath.Join(t.TempDir(), "r.json"), "-o=text"},
		} {
			t.Run(mode+"/refused: "+name, func(t *testing.T) {
				r := newNoConnectRig(t)
				t.Setenv("KENSA_NO_AGENT", noAgent)
				before := storeRows(t, r.db)
				argv := append([]string{"--db", r.db, "remediate", "--host=127.0.0.1", "--port=" + r.port, "--user=fixture", "--rules-dir=" + r.rules}, extra...)
				code, errOut := runKensaClosed(t, false, stdoutLoss{}, argv...)
				if code != 2 {
					t.Fatalf("exit %d, want 2:\n%s", code, errOut)
				}
				if !strings.Contains(errOut, "stdout") {
					t.Errorf("the refusal does not name stdout:\n%s", errOut)
				}
				r.nothingRan(t, before)
			})
		}
		for name, extra := range map[string][]string{
			"the result to a file": {"-o=json:RESULT"},
			"--quiet":              {"--quiet"},
		} {
			t.Run(mode+"/not refused: "+name, func(t *testing.T) {
				r := newNoConnectRig(t)
				t.Setenv("KENSA_NO_AGENT", noAgent)
				for i, a := range extra {
					extra[i] = strings.ReplaceAll(a, "RESULT", filepath.Join(r.dir, "r.json"))
				}
				argv := append([]string{"--db", r.db, "remediate", "--host=127.0.0.1", "--port=" + r.port, "--user=fixture", "--rules-dir=" + r.rules}, extra...)
				code, errOut := runKensaClosed(t, false, stdoutLoss{}, argv...)
				if code == 2 {
					t.Fatalf("refused with exit 2, though stdout does not carry the result:\n%s", errOut)
				}
				if b, _ := os.ReadFile(r.log); len(b) == 0 {
					t.Errorf("the run did not go on to the host (exit %d):\n%s", code, errOut)
				}
			})
		}
	}
}

// TestRollbackAndRecoverRefuseABadFlagBeforeConnecting guards the order the
// two other commands that change a host already keep: a bad flag is refused
// with exit 2 before the host is reached.
//
// @spec cli-validate-before-connect
// @ac AC-02
func TestRollbackAndRecoverRefuseABadFlagBeforeConnecting(t *testing.T) {
	t.Log("// @spec cli-validate-before-connect\n// @ac AC-02")
	r := newNoConnectRig(t)
	id := "00000000-0000-4000-8000-000000000001"
	host := []string{"--host=127.0.0.1", "--port=" + r.port, "--user=fixture"}
	for name, argv := range map[string][]string{
		"rollback --start with an unknown --format": append([]string{"--db", r.db, "rollback", "--start=" + id, "--format=table"}, host...),
		"rollback --txn with an unknown --format":   append([]string{"--db", r.db, "rollback", "--txn=" + id, "--format=table"}, host...),
		"rollback --start with a malformed id":      append([]string{"--db", r.db, "rollback", "--start=not-an-id"}, host...),
		"rollback --txn with a malformed id":        append([]string{"--db", r.db, "rollback", "--txn=not-an-id"}, host...),
		"recover --txn with a malformed id":         append([]string{"--db", r.db, "recover", "--txn=not-an-id", "--acknowledge-quiescence"}, host...),
		"recover --txn alone":                       append([]string{"--db", r.db, "recover", "--txn=" + id}, host...),
	} {
		t.Run(name, func(t *testing.T) {
			r.reset(t)
			before := storeRows(t, r.db)
			code, out, errOut := runCLICapture(t, argv...)
			if code != 2 {
				t.Fatalf("exit %d, want 2:\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
			}
			r.nothingRan(t, before)
		})
	}
}
