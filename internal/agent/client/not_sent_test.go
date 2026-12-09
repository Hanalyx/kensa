package client

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent"
	"github.com/Hanalyx/kensa/internal/completion"
)

// A request refused because the client is closed writes no frame, so no
// byte of it left the controller. In a rollback or compensation call its
// observation is neither acknowledged nor unknown, and the detection hook
// is not run. In any other call it stays unknown, as before.
//
// @spec engine-transaction
// @ac AC-58
func TestAClosedClientRefusalIsNotSent(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-58")
	clientIn, clientOut, serverIn, serverOut := pipePair()
	c, err := Open(clientIn, clientOut)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverOut.Close() })
	frames := make(chan error, 1)
	go func() { _, _, err := agent.Read(serverIn, nil); frames <- err }()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	for _, restoring := range []bool{true, false} {
		hooked := false
		ctx := completion.WithUnknownHandler(context.Background(), func(error) { hooked = true })
		if restoring {
			ctx = completion.ForRestoration(ctx)
		}
		ctx, finish := c.BeginTransactionCall(ctx)
		if _, err := c.Rollback(ctx, api.PreState{Mechanism: "file_content"}); !errors.Is(err, ErrClientClosed) {
			t.Fatalf("fixture: want ErrClientClosed, got %v", err)
		}
		ack, problem := finish()
		_, refused, _ := completion.Calls(ctx)
		if restoring && (ack || problem != nil || hooked || refused != 1) {
			t.Fatalf("a rollback request that wrote no frame was not recorded as not sent: ack=%v problem=%v hook=%v refused=%d", ack, problem, hooked, refused)
		}
		if !restoring && (ack || problem == nil || !hooked || refused != 0) {
			t.Fatalf("a refused request outside a rollback is not unknown: ack=%v problem=%v hook=%v refused=%d", ack, problem, hooked, refused)
		}
	}
	select {
	case err := <-frames:
		if err == nil {
			t.Fatal("fixture: a frame was written")
		}
	case <-time.After(50 * time.Millisecond):
	}
}

// A request that cannot be encoded writes no frame and leaves the client
// open. In a rollback call it is not sent; in any other call it is unknown.
//
// @spec engine-transaction
// @ac AC-58
func TestAnUnencodableRequestIsNotSent(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-58")
	clientIn, clientOut, serverIn, serverOut := pipePair()
	c, err := Open(clientIn, clientOut)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(); _ = serverOut.Close() })
	frames := make(chan error, 1)
	go func() { _, _, err := agent.Read(serverIn, nil); frames <- err }()
	for _, restoring := range []bool{true, false} {
		hooked := false
		ctx := completion.WithUnknownHandler(context.Background(), func(error) { hooked = true })
		if restoring {
			ctx = completion.ForRestoration(ctx)
		}
		ctx, finish := c.BeginTransactionCall(ctx)
		// A proto3 string field must hold valid UTF-8, so this mechanism
		// cannot be marshaled.
		_, err := c.Rollback(ctx, api.PreState{Mechanism: "\xff"})
		if err == nil || !strings.Contains(err.Error(), "marshal Request") {
			t.Fatalf("fixture: want a marshal failure, got %v", err)
		}
		ack, problem := finish()
		_, refused, _ := completion.Calls(ctx)
		if restoring && (ack || problem != nil || hooked || refused != 1) {
			t.Fatalf("an unencodable rollback request was not recorded as not sent: ack=%v problem=%v hook=%v refused=%d", ack, problem, hooked, refused)
		}
		if !restoring && (ack || problem == nil || !hooked || refused != 0) {
			t.Fatalf("an unencodable request outside a rollback is not unknown: ack=%v problem=%v hook=%v refused=%d", ack, problem, hooked, refused)
		}
	}
	select {
	case err := <-frames:
		t.Fatalf("fixture: a frame was written or the pipe failed: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	select {
	case <-c.closed:
		t.Fatal("the marshal failure closed the client")
	default:
	}
}
