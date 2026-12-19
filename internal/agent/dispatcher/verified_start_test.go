package dispatcher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fileSHA(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Started as a bare "kensa" from a directory holding a decoy ./kensa, the
// binary OpenAgent hashes and would push is the running one.
//
// @spec agent-cli-env-var
// @ac AC-08
func TestOpenAgent_PushesRunningBinaryNotArgv0(t *testing.T) {
	t.Run("agent-cli-env-var/AC-08", func(t *testing.T) {})
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	decoy := filepath.Join(dir, "kensa")
	if err := os.WriteFile(decoy, []byte("#!/bin/sh\necho decoy\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	oldArgs := os.Args
	os.Args = append([]string{"kensa"}, os.Args[1:]...)
	t.Cleanup(func() { os.Args = oldArgs })

	tr := &fakeTransport{}
	// The fake has no control socket, so OpenAgent stops after EnsureAgent;
	// only the digest it asked the host about matters here.
	_, _, _ = OpenAgent(context.Background(), tr, "host", Options{})
	if len(tr.runCalls) == 0 {
		t.Fatal("OpenAgent sent no host command")
	}
	first := tr.runCalls[0]
	if want := fileSHA(t, exe); !strings.HasSuffix(first, "'"+want+"'") {
		t.Errorf("the first host command must carry the running binary's digest %s; got %q", want, first[max(0, len(first)-80):])
	}
	if strings.Contains(first, fileSHA(t, decoy)) {
		t.Error("OpenAgent hashed the decoy ./kensa named by os.Args[0]")
	}
}

// A start the target refuses (exit 97) is reported as a failed verification,
// not a bare handshake failure.
//
// @spec agent-cli-env-var
// @ac AC-09
func TestOpenAgent_RefusedStartIsNamed(t *testing.T) {
	t.Run("agent-cli-env-var/AC-09", func(t *testing.T) {})
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	// Like ssh, the stub closes its output before it exits, so the handshake
	// fails while the process is still running; OpenAgent must still see 97.
	refusing := func(ctx context.Context, _, _, _ string) *exec.Cmd {
		return exec.CommandContext(ctx, "sh", "-c", `printf 'kensa-refuse: cached runtime failed verification\n' >&2; exec 1>&-; sleep 0.3; exit 97`)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, cleanup, err := OpenAgent(ctx, &fakeTransport{}, "host", Options{
		LocalBinary: exe, SSHCommandFunc: refusing, Stderr: &stderr,
	})
	if cleanup != nil {
		cleanup()
	}
	if err == nil || !strings.Contains(err.Error(), "the target refused to start the agent") ||
		!strings.Contains(err.Error(), "failed verification at start") {
		t.Fatalf("want a named refusal, got %v", err)
	}
	if !strings.Contains(stderr.String(), "kensa-refuse: cached runtime failed verification") {
		t.Errorf("the target's reason must reach stderr; got %q", stderr.String())
	}
}
