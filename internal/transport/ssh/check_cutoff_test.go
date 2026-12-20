package ssh

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/targetenv"
)

// An ssh -O check that its deadline cuts off is not an answer that no
// master is there: its error wraps the context's error.
//
// @spec ssh-connection
// @ac AC-16
func TestACutOffMasterCheckWrapsTheContextError(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-16")
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte("#!/bin/sh\nexec sleep 5\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	marked, err := checkOwnMaster(ctx, Config{Host: "h.invalid", User: "u"}, filepath.Join(bin, "m"), "kensa-connect-0016")
	if marked {
		t.Error("a cut-off check reported this Connect's master")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error %v, want one wrapping context.DeadlineExceeded", err)
	}
	if strings.Contains(err.Error(), "no master answers") {
		t.Errorf("a cut-off check reads as no master: %v", err)
	}
}

func checkOwnMaster(ctx context.Context, cfg Config, socketPath, mark string) (bool, error) {
	tr := &Transport{cfg: cfg, socketPath: socketPath, bindPath: socketPath, mark: mark}
	return tr.checkOwnMaster(ctx)
}
