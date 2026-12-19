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

// A Run whose ssh the caller's deadline ends is a lost connection, as any
// ssh ended by a signal is, and its error also wraps the context's error
// and says the caller's deadline or cancellation ended ssh before the
// result arrived; it does not claim the remote command stopped.
//
// @spec ssh-connection
// @ac AC-17
func TestARunTheCallerCutsOffWrapsTheContextError(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-17")
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte("#!/bin/sh\nexec sleep 5\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	tr := &Transport{cfg: Config{Host: "h.invalid", User: "u"}, socketPath: filepath.Join(bin, "m")}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	res, err := tr.Run(ctx, "true")
	if res != nil {
		t.Errorf("a cut-off Run returned a result: %+v", res)
	}
	if !errors.Is(err, ErrConnectionLost) {
		t.Errorf("error %v, want one wrapping ErrConnectionLost", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error %v, want one wrapping context.DeadlineExceeded", err)
	}
	if err == nil || !strings.Contains(err.Error(), "the caller's deadline or cancellation ended ssh before its result arrived") {
		t.Errorf("error %v, want it to say the caller's deadline or cancellation ended ssh", err)
	}
}

// A Run the caller cuts off shows neither password in its error, as every
// other error built from ssh's output does: the text ssh wrote before it was
// ended passes through scrubSecrets.
//
// @spec ssh-connection
// @ac AC-15
func TestACutOffRunHidesThePasswords(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-15")
	bin := t.TempDir()
	script := "#!/bin/sh\nprintf '%s\\n' 'ssh=" + leakSSHPassword + " sudo=" + leakSudoPassword + "' >&2\nexec sleep 5\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	cfg := Config{Host: "h.invalid", User: "u", Password: leakSSHPassword, Sudo: true, SudoPassword: leakSudoPassword}
	tr := &Transport{cfg: cfg, socketPath: filepath.Join(bin, "m")}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := tr.Run(ctx, "true")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error %v, want the cut-off error, which wraps context.DeadlineExceeded", err)
	}
	hidesSecrets(t, "Run cut off", err, cfg)
}
