package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
	"github.com/Hanalyx/kensa/internal/agent/dispatcher"
)

// pushTarget answers the bootstrap's verify (a miss) and stage scripts, and
// stops the push at install. At Put it hashes the file it is given from a
// separate process, as scp reads it.
type pushTarget struct {
	mu        sync.Mutex
	arch      string
	runs      []string
	putPath   string
	putDigest string
	putErr    error
}

func (p *pushTarget) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.runs = append(p.runs, cmd)
	switch {
	case strings.Contains(cmd, " kensa-verify "):
		return &api.CommandResult{Stdout: "kensa-arch " + p.arch + "\nkensa-miss\n"}, nil
	case strings.Contains(cmd, " kensa-stage"):
		return &api.CommandResult{Stdout: "kensa-stage /var/tmp/kensa-stage.Abc123\n"}, nil
	}
	return &api.CommandResult{ExitCode: 1, Stderr: "stopped by the test"}, nil
}

func (p *pushTarget) Put(_ context.Context, localPath, _ string, _ fs.FileMode) error {
	out, err := exec.Command("sha256sum", localPath).Output()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.putPath, p.putErr = localPath, err
	if f := strings.Fields(string(out)); len(f) > 0 {
		p.putDigest = f[0]
	}
	return nil
}

func (p *pushTarget) Get(context.Context, string, string) error { return nil }
func (p *pushTarget) Close() error                              { return nil }
func (p *pushTarget) ControlChannelSensitive() bool             { return false }

func agentArch(t *testing.T) string {
	t.Helper()
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	}
	t.Skipf("no agent architecture for %s", runtime.GOARCH)
	return ""
}

func digestOf(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Started as a bare "kensa" from a directory holding a decoy ./kensa, the
// kensa command hashes and uploads the running binary, through the one file
// it opened at /proc/self/exe: the digest in the first host command and the
// bytes a separate process reads for the upload are both the running
// binary's.
//
// @spec agent-cli-env-var
// @ac AC-08
func TestOpenAgent_PushesRunningBinaryNotArgv0(t *testing.T) {
	t.Run("agent-cli-env-var/AC-08", func(t *testing.T) {})
	if runtime.GOOS != "linux" {
		t.Skip("the running binary is read through /proc on Linux only")
	}
	arch := agentArch(t)
	running := digestOf(t, "/proc/self/exe")
	dir := t.TempDir()
	decoy := filepath.Join(dir, "kensa")
	if err := os.WriteFile(decoy, []byte("#!/bin/sh\necho decoy\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	oldArgs := os.Args
	os.Args = append([]string{"kensa"}, os.Args[1:]...)
	t.Cleanup(func() { os.Args = oldArgs })

	tr := &pushTarget{arch: arch}
	_, _, err := openAgent(context.Background(), tr, "host", dispatcher.Options{})
	if err == nil {
		t.Fatal("the test target stops the push at install; want an error")
	}
	if len(tr.runs) == 0 || !strings.HasSuffix(tr.runs[0], "'"+running+"'") {
		t.Fatalf("the first host command must carry the running binary's digest %s; got %d commands", running, len(tr.runs))
	}
	if tr.putErr != nil {
		t.Fatalf("a separate process could not read the upload path %s: %v", tr.putPath, tr.putErr)
	}
	if !regexp.MustCompile(`^/proc/[0-9]+/fd/[0-9]+$`).MatchString(tr.putPath) {
		t.Errorf("the upload must read the open file, /proc/<pid>/fd/<n>; got %q", tr.putPath)
	}
	if tr.putDigest != running {
		t.Errorf("the uploaded bytes have digest %s; the running binary's is %s", tr.putDigest, running)
	}
	for _, c := range tr.runs {
		if strings.Contains(c, digestOf(t, decoy)) {
			t.Error("the decoy ./kensa named by os.Args[0] was hashed")
		}
	}
}

// When /proc/self/exe cannot be opened, the kensa command refuses before any
// host command or upload.
//
// @spec agent-cli-env-var
// @ac AC-11
func TestOpenAgent_RunningBinaryUnopenableSendsNothing(t *testing.T) {
	t.Run("agent-cli-env-var/AC-11", func(t *testing.T) {})
	denied := func(string) (*os.File, error) { return nil, fs.ErrPermission }
	_, err := openRunningBinary("linux", denied)
	if err == nil || !strings.Contains(err.Error(), "cannot open the running kensa binary at /proc/self/exe, so nothing was sent") {
		t.Fatalf("want a refusal naming /proc/self/exe, got %v", err)
	}

	old := runningBinary
	runningBinary = func() (string, error) { return openRunningBinary("linux", denied) }
	t.Cleanup(func() { runningBinary = old })
	tr := &pushTarget{arch: "x86_64"}
	_, cleanup, err := openAgent(context.Background(), tr, "host", dispatcher.Options{})
	if cleanup != nil {
		cleanup()
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("want the open error, got %v", err)
	}
	if len(tr.runs) != 0 || tr.putPath != "" {
		t.Errorf("nothing may be sent; got %d commands and upload %q", len(tr.runs), tr.putPath)
	}
}
