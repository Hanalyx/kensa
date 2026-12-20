package bootstrap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// ─── fixtures ────────────────────────────────────────────

// elfFixture writes a minimal 64-bit little-endian ELF header for machine,
// followed by payload, and returns its path and SHA-256. debug/elf reads it
// like any binary built for that machine.
func elfFixture(t *testing.T, machine uint16, payload string) (path, sha string) {
	t.Helper()
	var b bytes.Buffer
	b.Write([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	b.Write(make([]byte, 8))
	le := binary.LittleEndian
	for _, v := range []any{uint16(2), machine, uint32(1), uint64(0), uint64(0), uint64(0), uint32(0),
		uint16(64), uint16(56), uint16(0), uint16(64), uint16(0), uint16(0)} {
		_ = binary.Write(&b, le, v)
	}
	b.WriteString(payload)
	path = filepath.Join(t.TempDir(), "kensa")
	if err := os.WriteFile(path, b.Bytes(), 0o755); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b.Bytes())
	return path, hex.EncodeToString(h[:])
}

const (
	emX86_64  = 62
	emAArch64 = 183
)

// hostMachine is the ELF machine of the test host, so a fixture for it
// passes the real `uname -m` comparison.
func hostMachine(t *testing.T) (uint16, string) {
	switch runtime.GOARCH {
	case "amd64":
		return emX86_64, "x86_64"
	case "arm64":
		return emAArch64, "aarch64"
	}
	t.Skipf("no fixture for GOARCH %s", runtime.GOARCH)
	return 0, ""
}

func otherMachine(m uint16) (uint16, string) {
	if m == emX86_64 {
		return emAArch64, "aarch64"
	}
	return emX86_64, "x86_64"
}

func writeFixture(t *testing.T, content []byte) (path, sha string) {
	t.Helper()
	m, _ := hostMachine(t)
	return elfFixture(t, m, string(content))
}

// ─── a transport that runs the real scripts against a temporary tree ───

// treeTransport runs every command with sh on this machine, after swapping
// hostHeader for one that points at a temporary tree owned by the test user:
// <root>/var, <root>/var/cache, <root>/var/cache/kensa and <root>/var/tmp.
// The scripts are the production constants; only the header differs.
type treeTransport struct {
	t      *testing.T
	root   string
	header string

	mu         sync.Mutex
	runHistory []string
	putHistory []putCall
	// put replaces the default copy when set, to swap or link the stage.
	put func(local, remote string) error
	// putErr makes Put fail.
	putErr error
}

type putCall struct {
	localPath, remotePath string
	mode                  fs.FileMode
}

func newTree(t *testing.T) *treeTransport {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"var", "var/cache", "var/tmp"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tr := &treeTransport{t: t, root: root}
	tr.setIDs(os.Getuid(), os.Getgid())
	old := stageForm
	stageForm = regexp.MustCompile(`^` + regexp.QuoteMeta(root+"/var/tmp/kensa-stage.") + `[A-Za-z0-9]{6,}$`)
	t.Cleanup(func() { stageForm = old })
	return tr
}

// setIDs sets the uid and gid the scripts treat as root. A value other than
// the test user's makes the tree look owned by someone else.
func (tr *treeTransport) setIDs(uid, gid int) {
	tr.header = fmt.Sprintf("LC_ALL=C; export LC_ALL\nkensa_root_uid=%d\nkensa_root_gid=%d\nkensa_cache=%s\nkensa_parents=\"%s %s\"\nkensa_stage_parent=%s\n",
		uid, gid, tr.cache(), tr.root+"/var", tr.root+"/var/cache", tr.root+"/var/tmp")
}

func (tr *treeTransport) cache() string { return tr.root + "/var/cache/kensa" }

// local maps a production path to its place in the tree.
func (tr *treeTransport) local(p string) string {
	return strings.Replace(p, systemCacheDir, tr.cache(), 1)
}

func (tr *treeTransport) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	tr.mu.Lock()
	tr.runHistory = append(tr.runHistory, cmd)
	tr.mu.Unlock()
	if strings.Count(cmd, hostHeader) > 1 {
		tr.t.Fatalf("a command holds the header twice: %s", cmd)
	}
	c := exec.CommandContext(ctx, "sh", "-c", strings.Replace(cmd, hostHeader, tr.header, 1))
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "SUDO_UID=") {
			c.Env = append(c.Env, e)
		}
	}
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		return nil, err
	}
	return &api.CommandResult{ExitCode: code, Stdout: out.String(), Stderr: errb.String()}, nil
}

func (tr *treeTransport) Put(_ context.Context, localPath, remotePath string, mode fs.FileMode) error {
	tr.mu.Lock()
	tr.putHistory = append(tr.putHistory, putCall{localPath, remotePath, mode})
	tr.mu.Unlock()
	if tr.putErr != nil {
		return tr.putErr
	}
	if tr.put != nil {
		return tr.put(localPath, remotePath)
	}
	b, err := os.ReadFile(localPath)
	if err != nil {
		return err
	}
	return os.WriteFile(remotePath, b, mode)
}

func (tr *treeTransport) Get(context.Context, string, string) error { return nil }
func (tr *treeTransport) ControlChannelSensitive() bool             { return false }
func (tr *treeTransport) Close() error                              { return nil }

// install puts content at the cache entry for sha, as a hit would find it.
func (tr *treeTransport) install(t *testing.T, sha string, content []byte) string {
	t.Helper()
	if err := os.MkdirAll(tr.cache(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tr.cache(), 0o755); err != nil {
		t.Fatal(err)
	}
	p := tr.cache() + "/agent-" + sha
	if err := os.WriteFile(p, content, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// entries lists the cache directory and the stage parent.
func (tr *treeTransport) entries(t *testing.T) (cache, stage []string) {
	t.Helper()
	for _, d := range []struct {
		dir string
		out *[]string
	}{{tr.cache(), &cache}, {tr.root + "/var/tmp", &stage}} {
		es, err := os.ReadDir(d.dir)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		for _, e := range es {
			*d.out = append(*d.out, e.Name())
		}
	}
	return cache, stage
}

// ─── canned transport for answers a local tree can't give ───

// cannedTransport answers each script by its name argument
// (kensa-verify, kensa-stage, kensa-install) from a queue.
type cannedTransport struct {
	mu         sync.Mutex
	answers    map[string][]*api.CommandResult
	runHistory []string
	putHistory []putCall
	putErr     error
}

func (f *cannedTransport) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runHistory = append(f.runHistory, cmd)
	for name, q := range f.answers {
		if strings.Contains(cmd, "' "+name) && len(q) > 0 {
			f.answers[name] = q[1:]
			return q[0], nil
		}
	}
	return &api.CommandResult{ExitCode: 0}, nil
}

func (f *cannedTransport) Put(_ context.Context, l, r string, m fs.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.putHistory = append(f.putHistory, putCall{l, r, m})
	return f.putErr
}
func (f *cannedTransport) Get(context.Context, string, string) error { return nil }
func (f *cannedTransport) ControlChannelSensitive() bool             { return false }
func (f *cannedTransport) Close() error                              { return nil }

func ok(stdout string) *api.CommandResult { return &api.CommandResult{Stdout: stdout} }

// ─── the original criteria ───────────────────────────────

// TestSHA256Hex verifies the helper produces the standard
// lower-hex 64-char SHA-256 of a file.
//
// @spec agent-bootstrap
// @ac AC-03
func TestSHA256Hex(t *testing.T) {
	t.Run("agent-bootstrap/AC-03", func(t *testing.T) {})
	t.Log("// @spec agent-bootstrap")
	t.Log("// @ac AC-03")
	path, want := writeFixture(t, []byte("hello kensa"))
	got, err := sha256Hex(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != want || !digestForm.MatchString(got) {
		t.Errorf("sha256Hex = %q, want %q", got, want)
	}
}

// A verified hit returns the path and uploads nothing.
//
// @spec agent-bootstrap
// @ac AC-01
func TestEnsureAgent_CacheHit(t *testing.T) {
	t.Run("agent-bootstrap/AC-01", func(t *testing.T) {})
	local, sha := writeFixture(t, []byte("v1"))
	b, _ := os.ReadFile(local)
	tr := newTree(t)
	tr.install(t, sha, b)
	got, err := EnsureAgent(context.Background(), tr, local)
	if err != nil {
		t.Fatal(err)
	}
	if got != systemCacheDir+"/agent-"+sha || len(tr.putHistory) != 0 || len(tr.runHistory) != 1 {
		t.Fatalf("path %q, %d Puts, commands %d", got, len(tr.putHistory), len(tr.runHistory))
	}
}

// A miss stages privately, installs through a hashed temporary name and
// verifies again.
//
// @spec agent-bootstrap
// @ac AC-02
func TestEnsureAgent_CacheMiss_StageThenInstall(t *testing.T) {
	t.Run("agent-bootstrap/AC-02", func(t *testing.T) {})
	local, sha := writeFixture(t, []byte("v2"))
	tr := newTree(t)
	got, err := EnsureAgent(context.Background(), tr, local)
	if err != nil {
		t.Fatal(err)
	}
	if got != systemCacheDir+"/agent-"+sha {
		t.Fatalf("path %q", got)
	}
	if len(tr.putHistory) != 1 || !stageForm.MatchString(filepath.Dir(tr.putHistory[0].remotePath)) {
		t.Fatalf("expected one upload into a stage directory, got %+v", tr.putHistory)
	}
	want, _ := os.ReadFile(local)
	gotBytes, err := os.ReadFile(tr.local(got))
	if err != nil || !bytes.Equal(gotBytes, want) {
		t.Fatalf("cache entry differs from the local binary: %v", err)
	}
	if fi, _ := os.Stat(tr.cache()); fi.Mode().Perm() != 0o700 {
		t.Errorf("a cache directory made by the install must be 0700, got %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(tr.local(got)); fi.Mode().Perm() != 0o755 {
		t.Errorf("cache entry mode %v, want 0755", fi.Mode().Perm())
	}
	cache, stage := tr.entries(t)
	if len(cache) != 1 || len(stage) != 0 {
		t.Errorf("left behind: cache %v, stage %v", cache, stage)
	}
	// verify, stage, install, verify.
	if len(tr.runHistory) != 4 {
		t.Errorf("expected 4 commands, got %d", len(tr.runHistory))
	}
}

// A failed upload is wrapped with both paths and the cause, and the stage
// directory is removed.
//
// @spec agent-bootstrap
// @ac AC-04
func TestEnsureAgent_PutFailure(t *testing.T) {
	t.Run("agent-bootstrap/AC-04", func(t *testing.T) {})
	local, _ := writeFixture(t, []byte("v3"))
	tr := newTree(t)
	tr.putErr = errors.New("scp: connection reset")
	_, err := EnsureAgent(context.Background(), tr, local)
	if err == nil || !strings.Contains(err.Error(), local) || !strings.Contains(err.Error(), "/kensa-stage.") ||
		!strings.Contains(err.Error(), "connection reset") {
		t.Fatalf("error %v", err)
	}
	if _, stage := tr.entries(t); len(stage) != 0 {
		t.Errorf("stage directory left: %v", stage)
	}
}

// A refused install is an error with no path.
//
// @spec agent-bootstrap
// @ac AC-04
func TestEnsureAgent_InstallFailure(t *testing.T) {
	t.Run("agent-bootstrap/AC-04", func(t *testing.T) {})
	local, sha := writeFixture(t, []byte("v4"))
	_, arch := hostMachine(t)
	tr := &cannedTransport{answers: map[string][]*api.CommandResult{
		"kensa-verify":  {ok("kensa-arch " + arch + "\nkensa-miss\n")},
		"kensa-stage":   {ok("kensa-stage /var/tmp/kensa-stage.Ab12Cd\n")},
		"kensa-install": {{ExitCode: 97, Stderr: "kensa-refuse: cannot create /var/cache/kensa\n"}},
	}}
	got, err := EnsureAgent(context.Background(), tr, local)
	if got != "" || err == nil || !strings.Contains(err.Error(), "cannot create /var/cache/kensa") ||
		!strings.Contains(err.Error(), "agent-"+sha) {
		t.Fatalf("path %q err %v", got, err)
	}
}

// @spec agent-bootstrap
// @ac AC-05
func TestEnsureAgent_AbsolutePath(t *testing.T) {
	t.Run("agent-bootstrap/AC-05", func(t *testing.T) {})
	local, _ := writeFixture(t, []byte("v5"))
	got, err := EnsureAgent(context.Background(), newTree(t), local)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, "/") || !strings.HasPrefix(got, systemCacheDir+"/") {
		t.Errorf("path %q is not absolute under %s", got, systemCacheDir)
	}
}

// A verification after the install that fails gives no path.
//
// @spec agent-bootstrap
// @ac AC-06
func TestEnsureAgent_VerifyAfterInstallFails(t *testing.T) {
	t.Run("agent-bootstrap/AC-06", func(t *testing.T) {})
	local, sha := writeFixture(t, []byte("v6"))
	_, arch := hostMachine(t)
	tr := &cannedTransport{answers: map[string][]*api.CommandResult{
		"kensa-verify": {ok("kensa-arch " + arch + "\nkensa-miss\n"),
			{ExitCode: 97, Stdout: "kensa-arch " + arch + "\n", Stderr: "kensa-refuse: /var/cache/kensa is writable by its group or by others (mode 777)\n"}},
		"kensa-stage":   {ok("kensa-stage /var/tmp/kensa-stage.Ab12Cd\n")},
		"kensa-install": {ok("kensa-installed\n")},
	}}
	got, err := EnsureAgent(context.Background(), tr, local)
	target := systemCacheDir + "/agent-" + sha
	if got != "" || err == nil || !strings.Contains(err.Error(), target) || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("path %q err %v", got, err)
	}
	if len(tr.putHistory) != 1 || len(tr.runHistory) != 4 {
		t.Fatalf("expected one upload and verify, stage, install, verify; got %d Puts, %d commands", len(tr.putHistory), len(tr.runHistory))
	}
}

// loginStage separates the SSH login command from commands elevated by sudo.
type loginStage struct {
	*treeTransport
	login []string
}

func (tr *loginStage) RunAsLogin(ctx context.Context, cmd string) (*api.CommandResult, error) {
	tr.login = append(tr.login, cmd)
	return tr.Run(ctx, cmd)
}

// @spec agent-bootstrap
// @ac AC-15
func TestStageAsLogin(t *testing.T) {
	t.Run("agent-bootstrap/AC-15", func(t *testing.T) {
		local, sha := writeFixture(t, []byte("login stage"))
		for _, fail := range []bool{false, true} {
			t.Run(fmt.Sprintf("uploadFailure=%t", fail), func(t *testing.T) {
				tr := &loginStage{treeTransport: newTree(t)}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				uploadErr := errors.New("interrupted upload")
				tr.put = func(src, dst string) error {
					if len(tr.login) != 1 || !strings.Contains(tr.login[0], "mktemp -d") || strings.Contains(tr.login[0], "SUDO_UID") {
						t.Fatal("stage must be created directly as the scp login")
					}
					fi, err := os.Stat(filepath.Dir(dst))
					if err != nil || fi.Mode().Perm() != 0700 {
						t.Fatalf("stage %v, %v", fi, err)
					}
					data, err := os.ReadFile(src)
					if err != nil {
						return err
					}
					if err := os.WriteFile(dst, data, 0600); err != nil {
						return err
					}
					if fail {
						cancel()
						return uploadErr
					}
					return nil
				}
				got, err := EnsureAgent(ctx, tr, local)
				cache, stage := tr.entries(t)
				if len(stage) != 0 {
					t.Fatalf("left stage %v", stage)
				}
				if fail {
					if got != "" || !errors.Is(err, uploadErr) || len(cache) != 0 || len(tr.login) != 2 || !strings.HasPrefix(tr.login[1], "rm -rf -- ") {
						t.Fatalf("upload failure: %q %v, cache %v, login calls %d", got, err, cache, len(tr.login))
					}
				} else if err != nil || got != systemCacheDir+"/agent-"+sha || len(tr.login) != 1 {
					t.Fatalf("install: %q %v, login calls %d", got, err, len(tr.login))
				}
			})
		}
	})
}

// @spec agent-bootstrap
// @ac AC-15
func TestCanceledAfterUploadRemovesStage(t *testing.T) {
	tr := &loginStage{treeTransport: newTree(t)}
	local, _ := writeFixture(t, []byte("canceled after upload"))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	tr.put = func(src, dst string) error {
		content, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst, content, 0600); err != nil {
			return err
		}
		cancel()
		return nil
	}
	got, err := EnsureAgent(ctx, tr, local)
	cache, stage := tr.entries(t)
	if got != "" || !errors.Is(err, context.Canceled) || len(cache) != 0 || len(stage) != 0 || len(tr.login) != 2 || !strings.HasPrefix(tr.login[1], "rm -rf -- ") {
		t.Fatalf("canceled install: path %q, error %v, cache %v, stage %v, login calls %d", got, err, cache, stage, len(tr.login))
	}
}

type failedCleanup struct {
	*cannedTransport
	cleanupErr error
}

func (tr *failedCleanup) RunAsLogin(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if strings.HasPrefix(cmd, "rm -rf -- ") {
		if _, bounded := ctx.Deadline(); !bounded {
			return nil, errors.New("unbounded cleanup")
		}
		if tr.cleanupErr != nil {
			return nil, tr.cleanupErr
		}
		return &api.CommandResult{ExitCode: 1}, nil
	}
	return tr.Run(ctx, cmd)
}

// @spec agent-bootstrap
// @ac AC-15
func TestInstallFailureReportsCleanup(t *testing.T) {
	local, _ := writeFixture(t, []byte("failed cleanup"))
	_, arch := hostMachine(t)
	for _, tc := range []struct {
		code       int
		reason     string
		cleanupErr error
	}{
		{1, "sudo unavailable", nil},
		{exitRefused, refusePrefix + "cannot install", errors.New("cleanup interrupted")},
	} {
		tr := &failedCleanup{cannedTransport: &cannedTransport{answers: map[string][]*api.CommandResult{
			"kensa-verify":  {ok("kensa-arch " + arch + "\nkensa-miss\n")},
			"kensa-stage":   {ok("kensa-stage /var/tmp/kensa-stage.Ab12Cd\n")},
			"kensa-install": {{ExitCode: tc.code, Stderr: tc.reason}},
		}}, cleanupErr: tc.cleanupErr}
		got, err := EnsureAgent(t.Context(), tr, local)
		if got != "" || err == nil || !strings.Contains(err.Error(), strings.TrimPrefix(tc.reason, refusePrefix)) || !strings.Contains(err.Error(), "cannot confirm cleanup of /var/tmp/kensa-stage.Ab12Cd") || (tc.cleanupErr != nil && !errors.Is(err, tc.cleanupErr)) {
			t.Fatalf("install failed: path %q, error %v", got, err)
		}
	}
}
