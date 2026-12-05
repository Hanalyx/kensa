package engine_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// @spec engine-transaction
// @ac AC-40
func TestExecutePlanRecoveryFenceProcess(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-40")
	if path := os.Getenv("KN359_FENCE_CHILD_PATH"); path != "" {
		lock, err := store.AcquireRecoverLock(path, true)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("fence-ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		if err := lock.Release(); err != nil {
			t.Fatal(err)
		}
		return
	}
	lockPath := filepath.Join(t.TempDir(), "store.recover.lock")
	h := &engine.FakeHandler{HandlerName: "fenced-plan", IsCapturable: true}
	reg := handler.NewRegistry()
	reg.Register(h)
	e := engine.New(engine.WithRegistry(reg), engine.WithRecoverLock(lockPath))
	plan, err := e.PlanTransaction(context.Background(), engine.NewFakeTransport(), basicRule(h.Name(), true))
	if err != nil {
		t.Fatal(err)
	}
	h.CaptureCalls = 0
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(binary, "-test.run=^TestExecutePlanRecoveryFenceProcess$")
	child.Env = append(os.Environ(), "KN359_FENCE_CHILD_PATH="+lockPath)
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	released := false
	t.Cleanup(func() {
		if !released {
			_ = stdin.Close()
			_ = child.Wait()
		}
	})
	ready := make(chan string, 1)
	go func() { line, _ := bufio.NewReader(stdout).ReadString('\n'); ready <- line }()
	select {
	case line := <-ready:
		if line != "fence-ready\n" {
			t.Fatalf("child fence=%q", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("child fence never ready")
	}
	start := time.Now()
	r, err := e.ExecutePlan(context.Background(), engine.NewFakeTransport(), plan)
	if !errors.Is(err, api.ErrRecoverActive) || r != nil || h.CaptureCalls != 0 || h.ApplyCalls != 0 {
		t.Fatalf("fence result=%+v err=%v capture=%d apply=%d", r, err, h.CaptureCalls, h.ApplyCalls)
	}
	if time.Since(start) > time.Second {
		t.Fatal("contention waited")
	}
	_ = stdin.Close()
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
	released = true
	r, err = e.ExecutePlan(context.Background(), engine.NewFakeTransport(), plan)
	if err != nil || r == nil || r.Status != api.StatusCommitted {
		t.Fatalf("release result=%+v err=%v", r, err)
	}
	beforeApply := h.ApplyCalls
	h.CapturePreState = &api.PreState{Data: map[string]interface{}{"stale": true}}
	_, err = e.ExecutePlan(context.Background(), engine.NewFakeTransport(), plan)
	var stale *api.PlanStaleError
	if !errors.As(err, &stale) || h.ApplyCalls != beforeApply {
		t.Fatalf("staleness weakened: err=%v applies=%d", err, h.ApplyCalls)
	}
}
