package ssh

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// Output that ends partway through a password, as when ssh is ended or
// stops while it prints one, shows none of it. On Run's error when the
// caller cuts it off, on Run's error for an ssh exit of 255, and on a
// Connect that fails with its output below the bound, every first piece of
// either password, from one byte to all but one, reads as ***. Output that
// ends with a byte no password starts with is kept as it is.
//
// @spec ssh-connection
// @ac AC-15
func TestOutputCutInsideAPasswordShowsNoneOfIt(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-15")
	config := func(t *testing.T) Config {
		return Config{Host: "h.invalid", User: "u", Port: 22, SocketDir: shortSocketDir(t), ConnectTimeout: 5 * time.Second,
			Password: leakSSHPassword, Sudo: true, SudoPassword: leakSudoPassword}
	}
	paths := []struct {
		name string
		err  func(t *testing.T, printed string) error
	}{
		{"Run cut off", func(t *testing.T, printed string) error {
			fakeSSH(t, "printf '%s' '"+printed+"' >&2\nexec sleep 5")
			tr := &Transport{cfg: config(t), socketPath: "/nonexistent/m"}
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			_, err := tr.Run(ctx, "true")
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("error %v, want the cut-off error", err)
			}
			return err
		}},
		{"Run lost", func(t *testing.T, printed string) error {
			fakeSSH(t, "printf '%s' '"+printed+"' >&2\nexit 255")
			tr := &Transport{cfg: config(t), socketPath: "/nonexistent/m"}
			_, err := tr.Run(context.Background(), "true")
			if !errors.Is(err, ErrConnectionLost) || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("error %v, want the lost-connection error", err)
			}
			return err
		}},
		{"Connect failed", func(t *testing.T, printed string) error {
			fakeSSH(t, "printf '%s' '"+printed+"' >&2\nexit 5")
			tr, err := connectWithin(t, config(t), 10*time.Second)
			if tr != nil || err == nil || !strings.Contains(err.Error(), "connect failed") {
				t.Fatalf("Connect: %v, %v; want the connect-failed refusal", tr, err)
			}
			return err
		}},
	}
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			for _, pw := range []string{leakSSHPassword, leakSudoPassword} {
				for k := 1; k < len(pw); k++ {
					msg := p.err(t, "out="+pw[:k]).Error()
					if !strings.Contains(msg, "(stderr: out=***)") || strings.Contains(msg, "out="+pw[:1]) {
						t.Errorf("output ending with %d byte(s) of a password: %s", k, msg)
					}
				}
			}
			if msg := p.err(t, "out=done").Error(); !strings.Contains(msg, "(stderr: out=done)") {
				t.Errorf("output ending with a byte no password starts with was changed: %s", msg)
			}
		})
	}
}
