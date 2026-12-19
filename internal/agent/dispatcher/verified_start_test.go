package dispatcher

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// OpenAgent never picks a binary: an empty LocalBinary is refused before
// any host command or upload.
//
// @spec agent-cli-env-var
// @ac AC-10
func TestOpenAgent_EmptyLocalBinaryRefused(t *testing.T) {
	t.Run("agent-cli-env-var/AC-10", func(t *testing.T) {})
	tr := &fakeTransport{}
	_, cleanup, err := OpenAgent(context.Background(), tr, "host", Options{})
	if cleanup != nil {
		cleanup()
	}
	if err == nil || !strings.Contains(err.Error(), "no kensa binary was given to push to the target, so nothing was sent") {
		t.Fatalf("want a refusal, got %v", err)
	}
	if len(tr.runCalls) != 0 || tr.putCalls != 0 {
		t.Errorf("nothing may be sent; got %d commands and %d uploads", len(tr.runCalls), tr.putCalls)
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
