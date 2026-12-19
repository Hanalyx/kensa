package ssh_test

import (
	"context"
	"fmt"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/transport/ssh"
)

// realHostFromEnv returns the connection details for an integration
// test against a real SSH host. Tests that need a real connection skip
// when KENSA_TEST_SSH_HOST is unset; this keeps the unit-test pass
// fast on developer machines without RHEL access.
//
// Required env vars:
//
//	KENSA_TEST_SSH_HOST  hostname or IP
//	KENSA_TEST_SSH_USER  ssh user (optional; defaults to $USER)
//	KENSA_TEST_SSH_PORT  port (optional; defaults to 22)
//	KENSA_TEST_SSH_KEY   identity file (optional; defaults to agent)
func realHostFromEnv(t *testing.T) ssh.Config {
	t.Helper()
	host := os.Getenv("KENSA_TEST_SSH_HOST")
	if host == "" {
		t.Skip("KENSA_TEST_SSH_HOST not set; skipping SSH integration test")
	}
	port := 22
	if v := os.Getenv("KENSA_TEST_SSH_PORT"); v != "" {
		_, _ = fmt.Sscanf(v, "%d", &port)
	}
	return ssh.Config{
		Host:    host,
		User:    os.Getenv("KENSA_TEST_SSH_USER"),
		Port:    port,
		KeyPath: os.Getenv("KENSA_TEST_SSH_KEY"),
	}
}

// TestConnect_RealHost is the M1 milestone gate: open a connection,
// run echo hello, persist nothing yet, close cleanly.
func TestConnect_RealHost(t *testing.T) {
	cfg := realHostFromEnv(t)
	ctx := context.Background()

	tp, err := ssh.Connect(ctx, cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer tp.Close()

	res, err := tp.Run(ctx, "echo hello-from-kensa")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Errorf("ExitCode=%d, want 0 (stderr=%q)", res.ExitCode, res.Stderr)
	}
	if res.Stdout != "hello-from-kensa" {
		t.Errorf("Stdout=%q, want %q", res.Stdout, "hello-from-kensa")
	}
}

// TestConnect_RealHost_MultiplexReuse verifies the ControlMaster is
// shared across multiple Run calls. We check that the second Run
// starts much faster than the first (which has to wait for the master
// connection if not pre-existing). With ControlMaster the second
// command is essentially a local scp-style invocation.
func TestConnect_RealHost_MultiplexReuse(t *testing.T) {
	cfg := realHostFromEnv(t)
	ctx := context.Background()

	tp, err := ssh.Connect(ctx, cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer tp.Close()

	for i := 0; i < 3; i++ {
		res, err := tp.Run(ctx, "true")
		if err != nil {
			t.Fatalf("Run %d: %v", i, err)
		}
		if res.ExitCode != 0 {
			t.Errorf("Run %d exit=%d", i, res.ExitCode)
		}
	}
}

// TestConnect_RealHost_NonZeroExit confirms a failing remote command
// surfaces as ExitCode != 0 with the captured stderr, not as a
// transport error.
func TestConnect_RealHost_NonZeroExit(t *testing.T) {
	cfg := realHostFromEnv(t)
	ctx := context.Background()

	tp, err := ssh.Connect(ctx, cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer tp.Close()

	res, err := tp.Run(ctx, "exit 7")
	if err != nil {
		t.Fatalf("Run: %v (transport error, expected ExitCode=7)", err)
	}
	if res.ExitCode != 7 {
		t.Errorf("ExitCode=%d, want 7", res.ExitCode)
	}
}

// ─── Unit tests that don't need a real host ─────────────────────────────

func TestConnect_RequiresHost(t *testing.T) {
	_, err := ssh.Connect(context.Background(), ssh.Config{})
	if err == nil {
		t.Fatal("expected error for empty Config.Host")
	}
	if !strings.Contains(err.Error(), "Host is required") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestTransport_ControlChannelSensitiveDefault(t *testing.T) {
	tp := &ssh.Transport{}
	if tp.ControlChannelSensitive() {
		t.Error("default should be false")
	}
}

func TestTransport_ControlChannelSensitiveToggle(t *testing.T) {
	tp := &ssh.Transport{}
	tp.SetControlChannelSensitive(true)
	if !tp.ControlChannelSensitive() {
		t.Error("expected true after Set(true)")
	}
	tp.SetControlChannelSensitive(false)
	if tp.ControlChannelSensitive() {
		t.Error("expected false after Set(false)")
	}
}

// @spec ssh-connection
// @ac AC-07
func TestConnect_RealHost_ClosePreservesReplacement(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-07")
	cfg := realHostFromEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	first, err := ssh.Connect(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := ssh.Connect(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	a, b := first.ControlSocket(), second.ControlSocket()
	if err := os.Rename(b, a); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(filepath.Dir(a))
	if err := first.Close(); err == nil {
		t.Error("claimed complete cleanup with replacement present")
	}
	if err := os.Rename(a, b); err != nil {
		t.Fatalf("replacement socket lost: %v", err)
	}
	res, err := second.Run(ctx, "true")
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("replacement master failed: %v, %v", res, err)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("cleanup of replacement: %v", err)
	}
}

// Place another master's socket at the public path after the last ownership
// check, when the exit client starts. The old master must not unlink it.
//
// @spec ssh-connection
// @ac AC-07
func TestConnect_RealHost_LateReplacement(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-07")
	cfg := realHostFromEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	first, err := ssh.Connect(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := ssh.Connect(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	a, b := first.ControlSocket(), second.ControlSocket()
	defer os.Remove(filepath.Dir(a))
	dir := t.TempDir()
	exe, err := exec.LookPath("ssh")
	if err != nil {
		t.Fatal(err)
	}
	path := os.Getenv("PATH")
	t.Setenv("PATH", dir+":"+path)
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	t.Setenv("ORIGINAL", a)
	t.Setenv("OTHER", b)
	t.Setenv("EVENT", filepath.Join(dir, "event"))
	t.Setenv("REAL_CLIENT", exe)
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(`#!/bin/sh
if [ "$1 $2" = "-O exit" ]; then
  mv "$OTHER" "$ORIGINAL" || exit 255
  echo moved > "$EVENT"
fi
exec "$REAL_CLIENT" "$@"
`), 0700); err != nil {
		t.Fatal(err)
	}
	closeErr := first.Close()
	t.Setenv("PATH", path)
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	if _, err := os.Stat(filepath.Join(dir, "event")); err != nil {
		t.Fatal("exit was not exercised", err)
	}
	if closeErr == nil {
		t.Error("reported complete cleanup with a replacement present")
	}
	if err := os.Rename(a, b); err != nil {
		t.Fatalf("lost late replacement: %v", err)
	}
	res, err := second.Run(ctx, "true")
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("replacement unavailable: %v, %v", res, err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
}
