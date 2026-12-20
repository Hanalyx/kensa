package sysctlset_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/sysctlset"
	"github.com/Hanalyx/kensa/internal/targetenv"
)

// shellOnly hides the local transport's fsatomic and kernel-IO methods, so the
// handler takes its direct-SSH path while every command runs under a real sh.
type shellOnly struct{ api.Transport }

// stubSysctl puts a sysctl on PATH that reads 0 and logs every write, so a
// test can tell whether the runtime value was touched.
func stubSysctl(t *testing.T) (log string) {
	t.Helper()
	bin := t.TempDir()
	log = filepath.Join(bin, "writes.log")
	script := "#!/bin/sh\nif [ \"$1\" = -w ]; then echo \"$2\" >> " + log + "; else echo 0; fi\n"
	if err := os.WriteFile(filepath.Join(bin, "sysctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	return log
}

// A link at the persist drop-in is refused over direct SSH before the runtime
// value is written, and Rollback refuses a pre-state an earlier release wrote
// through one.
// @spec handler-sysctl-set
// @ac AC-09
func TestDirect_SymlinkedPersistFileRefusedBeforeRuntimeWrite(t *testing.T) {
	t.Run("handler-sysctl-set/AC-09", func(t *testing.T) {})
	ctx := context.Background()
	log := stubSysctl(t)
	dir := t.TempDir()
	persist := filepath.Join(dir, "99-kensa.conf")
	target := filepath.Join(dir, "elsewhere.conf")
	params := api.Params{"key": "net.ipv4.conf.all.log_martians", "value": "1", "persist_file": persist}
	h := sysctlset.New()
	tr := shellOnly{local.New()}

	pre, err := h.Capture(ctx, tr, params)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, persist); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Capture(ctx, tr, params); err == nil {
		t.Error("Capture of a dangling link must refuse")
	}
	if res, err := h.Apply(ctx, tr, params, nil); err == nil && res.Success {
		t.Errorf("Apply must refuse; detail: %s", res.Detail)
	}
	if b, _ := os.ReadFile(log); len(b) != 0 {
		t.Errorf("the runtime value was written before the refusal: %q", b)
	}
	if _, err := os.Lstat(target); err == nil {
		t.Errorf("Apply wrote %s through the link", target)
	}
	if err := os.WriteFile(target, []byte("net.ipv4.conf.all.log_martians = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rb, err := h.Rollback(ctx, tr, pre); err == nil && rb.Success {
		t.Errorf("Rollback through a link must refuse; detail: %s", rb.Detail)
	}
	if fi, err := os.Lstat(persist); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link at %s must be left in place: %v", persist, err)
	}
	if b, _ := os.ReadFile(log); strings.TrimSpace(string(b)) != "" {
		t.Errorf("rollback wrote the runtime value: %q", b)
	}
}
