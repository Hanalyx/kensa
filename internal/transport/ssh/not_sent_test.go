package ssh

import (
	"context"
	"fmt"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/completion"
)

// A call refused because the transport is closed starts no ssh or scp
// process, so nothing of it reached the host. In a rollback or
// compensation call its observation is neither acknowledged nor unknown,
// and the detection hook is not run: the closed refusal is not sent. In
// any other call, such as Apply's, it stays unknown, as before.
//
// @spec engine-transaction
// @ac AC-58
func TestAClosedTransportRefusalIsNotSent(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-58")
	dir := t.TempDir()
	for _, tool := range []string{"ssh", "scp"} {
		if err := os.WriteFile(filepath.Join(dir, tool), []byte("#!/bin/sh\ntouch \"$KENSA_STARTED\"\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	started := filepath.Join(dir, "started")
	t.Setenv("KENSA_STARTED", started)
	tr := &Transport{cfg: Config{Host: "fixture.invalid", Port: 22}, closed: true}
	for name, call := range map[string]func(context.Context) error{
		"Run": func(ctx context.Context) error { _, err := tr.Run(ctx, "true"); return err },
		"Put": func(ctx context.Context) error { return tr.Put(ctx, filepath.Join(dir, "ssh"), "/tmp/x", 0o600) },
		"Get": func(ctx context.Context) error { return tr.Get(ctx, "/tmp/x", filepath.Join(dir, "got")) },
	} {
		for _, restoring := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/restoring=%v", name, restoring), func(t *testing.T) {
				hooked := false
				ctx := completion.WithUnknownHandler(context.Background(), func(error) { hooked = true })
				if restoring {
					ctx = completion.ForRestoration(ctx)
				}
				ctx, finish := tr.BeginTransactionCall(ctx)
				if err := call(ctx); err == nil {
					t.Fatal("a closed transport ran the call")
				}
				ack, problem := finish()
				if _, err := os.Stat(started); err == nil {
					t.Fatal("fixture: a process started")
				}
				_, refused, _ := completion.Calls(ctx)
				if restoring && (ack || problem != nil || hooked || refused != 1) {
					t.Fatalf("a rollback call refused before any process started was not recorded as not sent: ack=%v problem=%v hook=%v refused=%d", ack, problem, hooked, refused)
				}
				if !restoring && (ack || problem == nil || !hooked || refused != 0) {
					t.Fatalf("a refused call outside a rollback is not unknown: ack=%v problem=%v hook=%v refused=%d", ack, problem, hooked, refused)
				}
			})
		}
	}
}

// A Put whose scp ran is not refused as a whole when the transport closes
// before its chmod: the upload started, so its completion is unknown.
//
// @spec engine-transaction
// @ac AC-58
func TestAPutWhoseUploadRanIsUnknownWhenItsChmodIsRefused(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-58")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "scp"), []byte("#!/bin/sh\nsleep 0.3\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	tr := &Transport{cfg: Config{Host: "fixture.invalid", Port: 22}}
	go func() {
		time.Sleep(100 * time.Millisecond)
		tr.mu.Lock()
		tr.closed = true
		tr.mu.Unlock()
	}()
	hooked := false
	ctx := completion.WithUnknownHandler(context.Background(), func(error) { hooked = true })
	ctx, finish := tr.BeginTransactionCall(ctx)
	if err := tr.Put(ctx, filepath.Join(dir, "scp"), "/tmp/x", 0o600); err == nil {
		t.Fatal("fixture: the chmod after the upload was not refused")
	}
	ack, problem := finish()
	if ack || problem == nil || !hooked {
		t.Fatalf("an upload that ran was not recorded as unknown: ack=%v problem=%v hook=%v", ack, problem, hooked)
	}
}
