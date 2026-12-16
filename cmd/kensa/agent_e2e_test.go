// Subprocess tests exercise the CLI with real stdin and stdout pipes.
package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/Hanalyx/kensa/internal/agent"
	"github.com/Hanalyx/kensa/internal/agent/wirev1"
)

// Verify a typed heartbeat reply before closing stdin and checking exit status.
//
// @spec agent-stdio-subcommand
// @ac AC-07
func TestKensaAgent_StdioEndToEnd(t *testing.T) {
	t.Log("// @spec agent-stdio-subcommand")
	t.Log("// @ac AC-07")
	repoRoot := findRepoRootE2E(t)
	binPath := filepath.Join(repoRoot, "bin", "kensa")
	if !fileExists(binPath) {
		t.Skipf("bin/kensa not built (run `make build`); skipping E2E heartbeat test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, "agent", "--stdio")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()

	// A second schema value distinguishes mirroring from a fixed response version.
	checkAgentHeartbeat(t, stdin, stdout, 1)
	checkAgentHeartbeat(t, stdin, stdout, 2)

	// Close stdin → agent should see EOF and exit 0.
	if err := stdin.Close(); err != nil {
		t.Fatalf("close stdin: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("agent exited non-zero: %v; stderr=%q", err, stderr.String())
	}
}

func checkAgentHeartbeat(t *testing.T, stdin io.Writer, stdout io.Reader, schema uint32) {
	t.Helper()
	req := &wirev1.Request{
		SchemaVersion: schema,
		CorrelationId: 0xdeadbeef,
		Payload: &wirev1.Request_Heartbeat{
			Heartbeat: &wirev1.HeartbeatRequest{Token: 0x123456789abcdef0},
		},
	}
	reqBytes, err := proto.Marshal(req)
	if err != nil {
		t.Fatalf("marshal Request: %v", err)
	}
	if err := agent.Write(stdin, agent.FramePayload, reqBytes, nil); err != nil {
		t.Fatalf("Write frame to subprocess stdin: %v", err)
	}

	_, respBytes, err := agent.Read(stdout, nil)
	if err != nil {
		t.Fatalf("Read frame from subprocess stdout: %v", err)
	}
	var resp wirev1.Response
	if err := proto.Unmarshal(respBytes, &resp); err != nil {
		t.Fatalf("unmarshal Response: %v", err)
	}
	if resp.GetCorrelationId() != req.GetCorrelationId() {
		t.Errorf("correlation_id mismatch: got %d, want %d", resp.GetCorrelationId(), req.GetCorrelationId())
	}
	if resp.GetError() != nil {
		t.Errorf("unexpected response error: %v", resp.GetError())
	}
	if _, ok := resp.GetPayload().(*wirev1.Response_HeartbeatAck); !ok {
		t.Errorf("expected HeartbeatAck variant; got %T", resp.GetPayload())
	}
	if got, want := resp.GetHeartbeatAck().GetToken(), req.GetHeartbeat().GetToken(); got != want {
		t.Errorf("heartbeat token: got %#x, want %#x", got, want)
	}
	if got, want := resp.GetSchemaVersion(), req.GetSchemaVersion(); got != want {
		t.Errorf("schema_version: got %d, want %d", got, want)
	}
}

// Exercise the same binary fixture as make cli-smoke.
//
// @spec agent-stdio-subcommand
// @ac AC-08
func TestKensaAgent_StdioSmoke(t *testing.T) {
	t.Log("// @spec agent-stdio-subcommand")
	t.Log("// @ac AC-08")
	root := findRepoRootE2E(t)
	if !fileExists(filepath.Join(root, "bin", "kensa")) {
		t.Skip("bin/kensa not built")
	}
	cmd := exec.Command("bash", "scripts/cli-smoke-agent.sh")
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("heartbeat smoke: %v: %s", err, out)
	}
}

// TestKensaAgent_StdioRejectsTruncatedFrame locks the failure-mode
// path: if the controller crashes mid-frame, the agent surfaces
// a stderr diagnostic and exits 1.
func TestKensaAgent_StdioRejectsTruncatedFrame(t *testing.T) {
	repoRoot := findRepoRootE2E(t)
	binPath := filepath.Join(repoRoot, "bin", "kensa")
	if !fileExists(binPath) {
		t.Skipf("bin/kensa not built (run `make build`); skipping E2E truncation test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, "agent", "--stdio")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Write a length prefix promising 100 bytes, then close
	// stdin WITHOUT sending those bytes. Agent sees a
	// mid-frame EOF (io.ErrUnexpectedEOF) and exits 1.
	if _, err := stdin.Write([]byte{0x00, 0x00, 0x00, 0x64}); err != nil {
		t.Fatalf("write truncated length prefix: %v", err)
	}
	if err := stdin.Close(); err != nil {
		t.Fatalf("close stdin: %v", err)
	}

	err = cmd.Wait()
	if err == nil {
		t.Error("expected non-zero exit on truncated frame; got nil error")
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("expected *exec.ExitError; got %T: %v", err, err)
	}
	if exitErr.ExitCode() != 1 {
		t.Errorf("truncated frame: exit code = %d, want 1", exitErr.ExitCode())
	}
	if stderr.Len() == 0 {
		t.Error("stderr should carry a diagnostic; got empty")
	}
}

// Unknown mechanisms return errors for Apply, Capture and Rollback.
// A subsequent heartbeat still receives a typed acknowledgment.
//
// @spec agent-wire-handler-schema
// @ac AC-06
func TestKensaAgent_TypedRequestsEcho(t *testing.T) {
	t.Log("// @spec agent-wire-handler-schema")
	t.Log("// @ac AC-06")
	repoRoot := findRepoRootE2E(t)
	binPath := filepath.Join(repoRoot, "bin", "kensa")
	if !fileExists(binPath) {
		t.Skipf("bin/kensa not built (run `make build`); skipping typed-E2E test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, "agent", "--stdio")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Post-L-014 the agent dispatches via server.Handle (real
	// handlers). Apply/Capture/Rollback against an UNKNOWN
	// mechanism produce envelope-Error responses with no
	// typed payload — verifies the typed-Request roundtrip
	// + the dispatcher's unknown-mechanism path. The full
	// happy-path Apply with real file_permissions is locked
	// by TestKensaAgent_L014_FilePermissionsApply below.
	requests := []*wirev1.Request{
		{SchemaVersion: 1, CorrelationId: 100, Payload: &wirev1.Request_Apply{Apply: &wirev1.ApplyRequest{Mechanism: "no_such_mechanism"}}},
		{SchemaVersion: 1, CorrelationId: 101, Payload: &wirev1.Request_Capture{Capture: &wirev1.CaptureRequest{Mechanism: "no_such_mechanism"}}},
		{SchemaVersion: 1, CorrelationId: 102, Payload: &wirev1.Request_Rollback{Rollback: &wirev1.RollbackRequest{PreState: &wirev1.WirePreState{Mechanism: "no_such_mechanism"}}}},
		{SchemaVersion: 1, CorrelationId: 103, Payload: &wirev1.Request_Heartbeat{Heartbeat: &wirev1.HeartbeatRequest{Token: 0xcafe}}},
	}
	for _, req := range requests {
		reqBytes, err := proto.Marshal(req)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if err := agent.Write(stdin, agent.FramePayload, reqBytes, nil); err != nil {
			t.Fatalf("write frame: %v", err)
		}
	}

	// Apply / Capture / Rollback against unknown_mechanism
	// produce envelope Errors (no typed payload). Heartbeat
	// still passes through to HandleEcho → HeartbeatAck.
	for i, req := range requests {
		_, respBytes, err := agent.Read(stdout, nil)
		if err != nil {
			t.Fatalf("read response %d: %v; stderr=%q", i, err, stderr.String())
		}
		var resp wirev1.Response
		if err := proto.Unmarshal(respBytes, &resp); err != nil {
			t.Fatalf("unmarshal response %d: %v", i, err)
		}
		if resp.GetCorrelationId() != req.GetCorrelationId() {
			t.Errorf("response %d correlation_id: got %d, want %d", i, resp.GetCorrelationId(), req.GetCorrelationId())
		}
		// Indexes 0..2 = unknown mechanism → envelope Error.
		// Index 3 = Heartbeat → HeartbeatAck.
		if i < 3 {
			if resp.GetError() == nil {
				t.Errorf("response %d: expected envelope Error for unknown mechanism; got payload=%T", i, resp.GetPayload())
			} else if resp.GetError().GetCode() != "unknown_mechanism" {
				t.Errorf("response %d Error.Code: got %q, want %q", i, resp.GetError().GetCode(), "unknown_mechanism")
			}
		} else {
			if resp.GetError() != nil {
				t.Errorf("unexpected response error: %v", resp.GetError())
			}
			if _, ok := resp.GetPayload().(*wirev1.Response_HeartbeatAck); !ok {
				t.Errorf("response %d: expected HeartbeatAck; got %T", i, resp.GetPayload())
			}
		}
	}

	// Heartbeat token must round-trip exactly (AC-07).
	// Re-read the last Response from above is a bit awkward;
	// just send another Heartbeat with a distinct token and
	// verify the ack.
	hbReq := &wirev1.Request{
		SchemaVersion: 1, CorrelationId: 999,
		Payload: &wirev1.Request_Heartbeat{Heartbeat: &wirev1.HeartbeatRequest{Token: 0xbaadf00d}},
	}
	hbBytes, _ := proto.Marshal(hbReq)
	_ = agent.Write(stdin, agent.FramePayload, hbBytes, nil)
	_, respBytes, err := agent.Read(stdout, nil)
	if err != nil {
		t.Fatalf("read hb response: %v", err)
	}
	var hbResp wirev1.Response
	_ = proto.Unmarshal(respBytes, &hbResp)
	ack, ok := hbResp.GetPayload().(*wirev1.Response_HeartbeatAck)
	if !ok {
		t.Fatalf("expected HeartbeatAck; got %T", hbResp.GetPayload())
	}
	if ack.HeartbeatAck.GetToken() != 0xbaadf00d {
		t.Errorf("heartbeat token round-trip: got %#x, want 0xbaadf00d", ack.HeartbeatAck.GetToken())
	}

	if err := stdin.Close(); err != nil {
		t.Fatalf("close stdin: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("agent exited non-zero: %v; stderr=%q", err, stderr.String())
	}
}

// TestKensaAgent_L014_FilePermissionsApply locks AC-06 of
// agent-handler-port-filepermissions: the complete L-007..L-014
// stack — spawn bin/kensa agent --stdio, open an AgentClient
// on its pipes, send a real file_permissions ApplyRequest
// with valid params, observe the file's mode actually
// change on disk.
//
// This is the bridge proof: wire protocol → framing → typed
// dispatch → real handler → local syscall → observable side
// effect.
//
// @spec agent-handler-port-filepermissions
// @ac AC-06
func TestKensaAgent_L014_FilePermissionsApply(t *testing.T) {
	t.Log("// @spec agent-handler-port-filepermissions")
	t.Log("// @ac AC-06")
	repoRoot := findRepoRootE2E(t)
	binPath := filepath.Join(repoRoot, "bin", "kensa")
	if !fileExists(binPath) {
		t.Skipf("bin/kensa not built (run `make build`); skipping L-014 E2E")
	}

	// File we'll chmod via the agent.
	dir := t.TempDir()
	target := filepath.Join(dir, "test-file")
	if err := os.WriteFile(target, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, "agent", "--stdio")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Build the typed request directly (AgentClient is in
	// internal/agent/client; this test is in cmd/kensa, so
	// to avoid an import-cycle thicket we send the request
	// directly via the agent.Read/Write helpers).
	params, err := wirev1.APIParamsToWire(map[string]any{
		"path": target,
		"mode": "0644",
	})
	if err != nil {
		t.Fatal(err)
	}
	req := &wirev1.Request{
		SchemaVersion: 1,
		CorrelationId: 0xc014,
		Payload: &wirev1.Request_Apply{
			Apply: &wirev1.ApplyRequest{
				Mechanism: "file_permissions",
				Params:    params,
			},
		},
	}
	reqBytes, _ := proto.Marshal(req)
	if err := agent.Write(stdin, agent.FramePayload, reqBytes, nil); err != nil {
		t.Fatalf("Write: %v", err)
	}

	_, respBytes, err := agent.Read(stdout, nil)
	if err != nil {
		t.Fatalf("Read: %v; stderr=%q", err, stderr.String())
	}
	var resp wirev1.Response
	if err := proto.Unmarshal(respBytes, &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.GetError() != nil {
		t.Fatalf("unexpected envelope Error: %v; stderr=%q", resp.GetError(), stderr.String())
	}
	applyResp, ok := resp.GetPayload().(*wirev1.Response_ApplyResp)
	if !ok {
		t.Fatalf("expected ApplyResp; got %T", resp.GetPayload())
	}
	sr := applyResp.ApplyResp.GetStepResult()
	if sr == nil {
		t.Fatal("nil StepResult in ApplyResponse")
	}
	if !sr.GetSuccess() {
		t.Errorf("Apply failed: detail=%q", sr.GetDetail())
	}

	// Verify the file's mode actually changed — this is
	// the WHOLE POINT of L-014. Wire-protocol roundtrip is
	// nice; observable target-side effect is the proof.
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Errorf("file mode after agent Apply: got %o, want 0644 — handler did not actually change the file", info.Mode().Perm())
	}

	if err := stdin.Close(); err != nil {
		t.Fatalf("close stdin: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("agent exited non-zero: %v; stderr=%q", err, stderr.String())
	}
}

// TestKensaAgent_SIGTERMWhileBlockedOnRead locks the assumption
// baked into spec C-07: when SIGTERM arrives while the agent is
// blocked in io.ReadFull, the 500ms grace-period os.Exit
// fallback in cmd/kensa/agent.go ensures the process exits
// within bounded time. Without that fallback, the loop would
// hang until the controller closed the SSH channel — Go's
// runtime poller does not reliably wake a blocked pipe Read
// when another goroutine calls Close. If a future kernel/
// runtime/Go-version change regresses the grace-period exit,
// this test catches it.
func TestKensaAgent_SIGTERMWhileBlockedOnRead(t *testing.T) {
	repoRoot := findRepoRootE2E(t)
	binPath := filepath.Join(repoRoot, "bin", "kensa")
	if !fileExists(binPath) {
		t.Skipf("bin/kensa not built (run `make build`); skipping SIGTERM test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, "agent", "--stdio")
	// Leave stdin attached but with nothing flowing — the agent
	// blocks on io.ReadFull waiting for the next length prefix.
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	defer stdin.Close()

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Let the agent settle into its read.
	time.Sleep(100 * time.Millisecond)

	// Send SIGTERM. The Go runtime + OS coordinate to close
	// stdin on signal delivery, so the read unblocks with EOF
	// and the agent exits 0 cleanly.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		// SIGTERM-triggered exit on Linux returns non-nil from
		// cmd.Wait if the process was signaled, but the exit
		// code path through agent.Run + the signal.NotifyContext
		// cancel handler returns ctx.Canceled which the CLI
		// maps to exit 0. Either outcome is acceptable per
		// spec C-07; what we lock is "process actually exits
		// within 1s of SIGTERM."
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				t.Logf("exit code %d (acceptable; spec C-07)", exitErr.ExitCode())
			}
		}
	case <-time.After(1 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("agent did not exit within 1s of SIGTERM — spec C-07's stdin-close assumption may have regressed")
	}
}

// findRepoRootE2E anchors to this test file's location via
// runtime.Caller so the path resolves the same regardless of
// the cwd `go test` happens to inherit. Walks up to the
// directory that contains go.mod.
func findRepoRootE2E(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller(0) failed; cannot locate repo root")
	}
	dir := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("walked to filesystem root without finding go.mod")
		}
		dir = parent
	}
}

// fileExists reports whether p is a regular file (or symlink to
// one). One os.Stat call; no subprocesses, no path-vs-name
// distinction.
func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// @spec cli-agent-placeholder
// @ac AC-02
func TestAgentEmptyInput(t *testing.T) {
	t.Log("// @spec cli-agent-placeholder")
	t.Log("// @ac AC-02")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(findRepoRootE2E(t), "bin", "kensa"), "agent", "--stdio")
	if out, err := cmd.CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatalf("empty input: %v, output %q", err, out)
	}
}

// @spec cli-agent-placeholder
// @ac AC-06
func TestAgentSmokeMatrix(t *testing.T) {
	t.Log("// @spec cli-agent-placeholder")
	t.Log("// @ac AC-06")
	root := findRepoRootE2E(t)
	for _, tc := range []struct {
		arg  string
		exit int
		text string
	}{{"--help", 0, "length-prefixed"}, {"-h", 0, "length-prefixed"}, {"", 2, "--stdio"}, {"--bogus", 2, "bogus"}} {
		args := []string{"agent"}
		if tc.arg != "" {
			args = append(args, tc.arg)
		}
		cmd := exec.CommandContext(t.Context(), filepath.Join(root, "bin", "kensa"), args...)
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.exit || !strings.Contains(string(out), tc.text) {
			t.Fatalf("%v: %v, output %q", args, err, out)
		}
	}
	cmd := exec.CommandContext(t.Context(), "bash", "scripts/cli-smoke-agent.sh")
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("heartbeat: %v: %s", err, out)
	}
}
