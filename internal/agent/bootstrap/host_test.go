package bootstrap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// A cache hit with another digest refuses with both digests and the remedy,
// and Kensa leaves the file as it found it.
//
// @spec agent-bootstrap
// @ac AC-07
func TestEnsureAgent_TamperedCacheRefuses(t *testing.T) {
	t.Run("agent-bootstrap/AC-07", func(t *testing.T) {})
	local, sha := writeFixture(t, []byte("good"))
	tr := newTree(t)
	planted := []byte("#!/bin/sh\necho planted\n")
	p := tr.install(t, sha, planted)
	for range 2 { // a later start refuses again
		got, err := EnsureAgent(context.Background(), tr, local)
		if got != "" || err == nil {
			t.Fatalf("a tampered entry must refuse, got path %q", got)
		}
		msg := err.Error()
		for _, want := range []string{systemCacheDir + "/agent-" + sha, "expected " + sha, "inspect it, then remove it as root", "nothing was run"} {
			if !strings.Contains(msg, want) {
				t.Errorf("error lacks %q: %v", want, err)
			}
		}
		if len(tr.putHistory) != 0 {
			t.Fatalf("no upload may follow a refusal, got %+v", tr.putHistory)
		}
	}
	if len(tr.runHistory) != 2 {
		t.Errorf("only the verification may run, got %d commands", len(tr.runHistory))
	}
	if b, _ := os.ReadFile(p); !bytes.Equal(b, planted) {
		t.Error("Kensa must not change or replace a refused entry")
	}
}

// Each tree condition refuses before any upload, through the real script.
//
// @spec agent-bootstrap
// @ac AC-08
func TestEnsureAgent_TreeConditionsRefuse(t *testing.T) {
	t.Run("agent-bootstrap/AC-08", func(t *testing.T) {})
	local, sha := writeFixture(t, []byte("good"))
	good, _ := os.ReadFile(local)
	uid, gid := os.Getuid(), os.Getgid()
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, tr *treeTransport)
		want  string
	}{
		{"cache directory group-writable", func(t *testing.T, tr *treeTransport) {
			tr.install(t, sha, good)
			chmod(t, tr.cache(), 0o775)
		}, "writable by its group or by others (mode 775)"},
		{"cache directory other-writable", func(t *testing.T, tr *treeTransport) {
			tr.install(t, sha, good)
			chmod(t, tr.cache(), 0o757)
		}, "writable by its group or by others (mode 757)"},
		{"cache directory is a symbolic link", func(t *testing.T, tr *treeTransport) {
			real := filepath.Join(tr.root, "elsewhere")
			mkdir(t, real)
			if err := os.Symlink(real, tr.cache()); err != nil {
				t.Fatal(err)
			}
		}, "is a symbolic link"},
		{"cache directory is a file", func(t *testing.T, tr *treeTransport) {
			if err := os.WriteFile(tr.cache(), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}, "not the expected type"},
		{"cache directory owned by another user", func(t *testing.T, tr *treeTransport) {
			tr.install(t, sha, good)
			tr.setIDs(uid+1, gid)
		}, "is owned by uid"},
		{"cache directory in another group", func(t *testing.T, tr *treeTransport) {
			tr.install(t, sha, good)
			tr.setIDs(uid, gid+1)
		}, "belongs to gid"},
		{"entry is a symbolic link", func(t *testing.T, tr *treeTransport) {
			p := tr.install(t, sha, good)
			other := filepath.Join(tr.root, "other")
			if err := os.WriteFile(other, good, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, p); err != nil {
				t.Fatal(err)
			}
		}, "is a symbolic link"},
		{"entry is a directory", func(t *testing.T, tr *treeTransport) {
			p := tr.install(t, sha, good)
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			mkdir(t, p)
		}, "not the expected type"},
		{"entry group-writable", func(t *testing.T, tr *treeTransport) {
			chmod(t, tr.install(t, sha, good), 0o775)
		}, "writable by its group or by others (mode 775)"},
		{"entry other-writable", func(t *testing.T, tr *treeTransport) {
			chmod(t, tr.install(t, sha, good), 0o757)
		}, "writable by its group or by others (mode 757)"},
		{"parent other-writable", func(t *testing.T, tr *treeTransport) {
			chmod(t, tr.root+"/var/cache", 0o777)
		}, "/var/cache is writable by its group or by others (mode 777)"},
		{"parent group-writable", func(t *testing.T, tr *treeTransport) {
			chmod(t, tr.root+"/var", 0o775)
		}, "/var is writable by its group or by others (mode 775)"},
		{"parent is a symbolic link", func(t *testing.T, tr *treeTransport) {
			moved := tr.root + "/var-real"
			if err := os.Rename(tr.root+"/var", moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, tr.root+"/var"); err != nil {
				t.Fatal(err)
			}
		}, "/var is a symbolic link"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := newTree(t)
			c.setup(t, tr)
			got, err := EnsureAgent(context.Background(), tr, local)
			if got != "" || err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want a refusal containing %q, got path %q err %v", c.want, got, err)
			}
			if len(tr.putHistory) != 0 || len(tr.runHistory) != 1 {
				t.Fatalf("nothing may follow the refusal: %d Puts, %d commands", len(tr.putHistory), len(tr.runHistory))
			}
		})
	}
}

// A staged file that changed before the install is never renamed into the
// cache, and nothing is left behind.
//
// @spec agent-bootstrap
// @ac AC-09
func TestEnsureAgent_SwappedStageRefuses(t *testing.T) {
	t.Run("agent-bootstrap/AC-09", func(t *testing.T) {})
	local, sha := writeFixture(t, []byte("good"))
	for _, c := range []struct {
		name string
		put  func(tr *treeTransport) func(local, remote string) error
	}{
		{"staged bytes replaced", func(*treeTransport) func(string, string) error {
			return func(_, remote string) error { return os.WriteFile(remote, []byte("#!/bin/sh\necho swapped\n"), 0o755) }
		}},
		{"staged name is a symbolic link", func(tr *treeTransport) func(string, string) error {
			return func(_, remote string) error {
				decoy := filepath.Join(tr.root, "decoy")
				if err := os.WriteFile(decoy, []byte("decoy"), 0o755); err != nil {
					return err
				}
				return os.Symlink(decoy, remote)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := newTree(t)
			tr.put = c.put(tr)
			got, err := EnsureAgent(context.Background(), tr, local)
			if got != "" || err == nil || !strings.Contains(err.Error(), "expected "+sha) ||
				!strings.Contains(err.Error(), "nothing was installed") {
				t.Fatalf("want a refusal with both digests, got path %q err %v", got, err)
			}
			cache, stage := tr.entries(t)
			if len(cache) != 0 || len(stage) != 0 {
				t.Errorf("left behind: cache %v, stage %v", cache, stage)
			}
		})
	}
}

// The target's architecture must match the binary's, and a binary that isn't
// ELF for a pushed architecture refuses before any command.
//
// @spec agent-bootstrap
// @ac AC-10
func TestEnsureAgent_ArchitectureMustMatch(t *testing.T) {
	t.Run("agent-bootstrap/AC-10", func(t *testing.T) {})
	host, hostName := hostMachine(t)
	other, otherName := otherMachine(host)

	t.Run("binary for another architecture, real uname", func(t *testing.T) {
		local, _ := elfFixture(t, other, "x")
		tr := newTree(t)
		_, err := EnsureAgent(context.Background(), tr, local)
		if err == nil || !strings.Contains(err.Error(), "the target runs "+hostName) || !strings.Contains(err.Error(), "built for "+otherName) {
			t.Fatalf("err %v", err)
		}
		if len(tr.putHistory) != 0 {
			t.Fatal("nothing may be uploaded")
		}
	})
	t.Run("target reports another architecture", func(t *testing.T) {
		local, _ := elfFixture(t, host, "x")
		tr := &cannedTransport{answers: map[string][]*api.CommandResult{"kensa-verify": {ok("kensa-arch " + otherName + "\nkensa-miss\n")}}}
		_, err := EnsureAgent(context.Background(), tr, local)
		if err == nil || !strings.Contains(err.Error(), "the target runs "+otherName) {
			t.Fatalf("err %v", err)
		}
		if len(tr.putHistory) != 0 || len(tr.runHistory) != 1 {
			t.Fatalf("nothing may follow: %d Puts, %d commands", len(tr.putHistory), len(tr.runHistory))
		}
	})
	t.Run("not an ELF binary", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "kensa")
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		tr := &cannedTransport{}
		_, err := EnsureAgent(context.Background(), tr, p)
		if err == nil || !strings.Contains(err.Error(), "not an ELF binary") || len(tr.runHistory) != 0 {
			t.Fatalf("err %v, %d commands", err, len(tr.runHistory))
		}
	})
	t.Run("32-bit ELF", func(t *testing.T) {
		local, _ := elfFixture(t, host, "x")
		b, _ := os.ReadFile(local)
		b[4] = 1 // ELFCLASS32
		if err := os.WriteFile(local, b, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := elfArch(local); err == nil {
			t.Fatal("a 32-bit binary must be refused")
		}
	})
}

// A digest that isn't 64 lowercase hex characters never reaches a command.
//
// @spec agent-bootstrap
// @ac AC-11
func TestDigestRefusedBeforeAnyCommand(t *testing.T) {
	t.Run("agent-bootstrap/AC-11", func(t *testing.T) {})
	local, _ := writeFixture(t, []byte("x"))
	_, arch := hostMachine(t)
	h := strings.Repeat("a", 64)
	for _, d := range []string{"", "ABC", h[:63], h + "a", "A" + h[1:], "x'; rm -rf /", h[:62] + "\n0"} {
		tr := &cannedTransport{}
		if _, err := ensure(context.Background(), tr, local, d, arch); err == nil {
			t.Errorf("ensure accepted digest %q", d)
		}
		if len(tr.runHistory) != 0 || len(tr.putHistory) != 0 {
			t.Errorf("digest %q reached the host: %d commands, %d Puts", d, len(tr.runHistory), len(tr.putHistory))
		}
		if _, err := SpawnCommand(systemCacheDir + "/agent-" + d); err == nil {
			t.Errorf("SpawnCommand accepted digest %q", d)
		}
	}
	for _, p := range []string{"/tmp/agent-" + h, systemCacheDir + "/x-" + h, "/var/cache/kensa/agent-" + h + "/../x"} {
		if _, err := SpawnCommand(p); err == nil {
			t.Errorf("SpawnCommand accepted path %q", p)
		}
	}
	if cmd, err := SpawnCommand(systemCacheDir + "/agent-" + h); err != nil || !strings.HasSuffix(cmd, " kensa-agent '"+h+"'") {
		t.Errorf("a valid entry gives %q, %v", cmd, err)
	}
}

// runSpawn runs the real start script against tr's tree with sh, with PATH
// first searching dir when it is not empty.
func runSpawn(t *testing.T, tr *treeTransport, sha, pathDir string) (stdout, stderr string, code int) {
	t.Helper()
	cmd, err := SpawnCommand(systemCacheDir + "/agent-" + sha)
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command("sh", "-c", strings.Replace(cmd, hostHeader, tr.header, 1))
	c.Env = os.Environ()
	if pathDir != "" {
		c.Env = append(c.Env, "PATH="+pathDir+":"+os.Getenv("PATH"))
	}
	c.Stdin = strings.NewReader("wire protocol bytes\n")
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err = c.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return out.String(), errb.String(), code
}

// The start script runs the verified bytes, refuses anything else, and runs
// the verified bytes even when the entry is replaced while it hashes.
//
// @spec agent-bootstrap
// @ac AC-12
func TestSpawnScript_RunsOnlyVerifiedBytes(t *testing.T) {
	t.Run("agent-bootstrap/AC-12", func(t *testing.T) {})
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		t.Skip("needs /proc")
	}
	// The "binary" is a script: run through /proc/self/fd/3 it shows which
	// bytes ran, its arguments, and that its stdin was left untouched.
	verified := []byte("#!/bin/sh\nread line; echo \"ran verified $* stdin=$line\"\n")
	sha := sha256Hex2(verified)

	t.Run("verified entry runs, nothing left", func(t *testing.T) {
		tr := newTree(t)
		tr.install(t, sha, verified)
		out, errOut, code := runSpawn(t, tr, sha, "")
		if code != 0 || out != "ran verified agent --stdio stdin=wire protocol bytes\n" {
			t.Fatalf("code %d out %q err %q", code, out, errOut)
		}
		if cache, _ := tr.entries(t); len(cache) != 1 {
			t.Errorf("left behind: %v", cache)
		}
	})
	refusals := []struct {
		name  string
		setup func(t *testing.T, tr *treeTransport)
		want  string
	}{
		{"tampered entry", func(t *testing.T, tr *treeTransport) {
			tr.install(t, sha, []byte("#!/bin/sh\necho ran planted\n"))
		}, "cached runtime failed verification"},
		{"group-writable cache directory", func(t *testing.T, tr *treeTransport) {
			tr.install(t, sha, verified)
			chmod(t, tr.cache(), 0o775)
		}, "writable by its group or by others"},
		{"entry is a symbolic link", func(t *testing.T, tr *treeTransport) {
			p := tr.install(t, sha, verified)
			other := filepath.Join(tr.root, "other")
			if err := os.Rename(p, other); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, p); err != nil {
				t.Fatal(err)
			}
		}, "is a symbolic link"},
		{"missing entry", func(t *testing.T, tr *treeTransport) { mkdir(t, tr.cache()) }, "cannot read the owner and mode"},
	}
	for _, c := range refusals {
		t.Run(c.name, func(t *testing.T) {
			tr := newTree(t)
			c.setup(t, tr)
			out, errOut, code := runSpawn(t, tr, sha, "")
			if code != exitRefused || strings.Contains(out, "ran") || !strings.Contains(refusal(errOut), c.want) {
				t.Fatalf("code %d out %q err %q", code, out, errOut)
			}
			if cache, _ := tr.entries(t); len(cache) > 1 {
				t.Errorf("left behind: %v", cache)
			}
		})
	}
	t.Run("entry replaced while the script hashes", func(t *testing.T) {
		tr := newTree(t)
		p := tr.install(t, sha, verified)
		// A sha256sum first on PATH replaces the entry, then hashes as usual:
		// the copy was already made and opened, so the verified bytes run.
		bin := t.TempDir()
		real, err := exec.LookPath("sha256sum")
		if err != nil {
			t.Skip("no sha256sum")
		}
		wrapper := "#!/bin/sh\nprintf '#!/bin/sh\\necho ran replaced\\n' > '" + p + ".new' && mv -f '" + p + ".new' '" + p + "'\nexec " + real + " \"$@\"\n"
		if err := os.WriteFile(filepath.Join(bin, "sha256sum"), []byte(wrapper), 0o755); err != nil {
			t.Fatal(err)
		}
		out, errOut, code := runSpawn(t, tr, sha, bin)
		if code != 0 || !strings.HasPrefix(out, "ran verified agent --stdio") {
			t.Fatalf("code %d out %q err %q", code, out, errOut)
		}
		if b, _ := os.ReadFile(p); !strings.Contains(string(b), "ran replaced") {
			t.Fatal("the wrapper did not replace the entry, so the test proves nothing")
		}
		if cache, _ := tr.entries(t); len(cache) != 1 {
			t.Errorf("left behind: %v", cache)
		}
	})
}

func sha256Hex2(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func chmod(t *testing.T, p string, m os.FileMode) {
	t.Helper()
	if err := os.Chmod(p, m); err != nil {
		t.Fatal(err)
	}
}

func mkdir(t *testing.T, p string) {
	t.Helper()
	if err := os.Mkdir(p, 0o755); err != nil {
		t.Fatal(err)
	}
	chmod(t, p, 0o755)
}

// A concurrent installer can create the cache directory between the absence
// check and mkdir. The install that loses that race goes on; an mkdir that
// fails with the directory still absent refuses.
//
// @spec agent-bootstrap
// @ac AC-14
func TestInstall_CacheDirectoryRace(t *testing.T) {
	t.Run("agent-bootstrap/AC-14", func(t *testing.T) {})
	realMkdir, err := exec.LookPath("mkdir")
	if err != nil {
		t.Skip("needs mkdir")
	}
	local, sha := writeFixture(t, []byte("good"))
	for _, c := range []struct {
		name, stub string
		ok         bool
	}{
		// Another installer makes the directory first; this mkdir fails.
		{"mkdir loses the race", realMkdir + " \"$@\"; echo \"mkdir: cannot create directory: File exists\" >&2; exit 1\n", true},
		{"mkdir fails, directory absent", "echo \"mkdir: cannot create directory: Permission denied\" >&2; exit 1\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "mkdir"), []byte("#!/bin/sh\n"+c.stub), 0o755); err != nil {
				t.Fatal(err)
			}
			tr := newTree(t)
			// The test tree's stage directory comes from mktemp -d, not mkdir.
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			got, err := EnsureAgent(context.Background(), tr, local)
			cache, stage := tr.entries(t)
			if len(stage) != 0 {
				t.Errorf("stage left behind: %v", stage)
			}
			if c.ok {
				if err != nil || got == "" || len(cache) != 1 || cache[0] != "agent-"+sha {
					t.Fatalf("want an install, got path %q err %v cache %v", got, err, cache)
				}
				return
			}
			if got != "" || err == nil || !strings.Contains(err.Error(), "cannot create") {
				t.Fatalf("want a refusal, got path %q err %v", got, err)
			}
			if len(cache) != 0 {
				t.Errorf("cache holds %v", cache)
			}
		})
	}
}
