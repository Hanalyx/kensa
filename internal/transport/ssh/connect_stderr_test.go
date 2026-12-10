package ssh

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// testPW is the stand-in password the fake sshpass passes on.
const testPW = "s3cret-pw"

// fakeSSH puts an ssh (and an sshpass that runs it) on PATH. For a
// master connection it runs script; "-O exit" from Close does nothing.
// The directory it returns holds the files the script writes.
func fakeSSH(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	ssh := "#!/bin/sh\nD=" + dir + "\nfor a in \"$@\"; do [ \"$a\" = -O ] && exit 0; done\n" + script + "\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(ssh), 0o700); err != nil {
		t.Fatal(err)
	}
	sshpass := "#!/bin/sh\nshift\nexec \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "sshpass"), []byte(sshpass), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}

// connectWithin runs Connect and fails the test if it has not returned
// within limit.
func connectWithin(t *testing.T, cfg Config, limit time.Duration) (*Transport, error) {
	t.Helper()
	type result struct {
		tr  *Transport
		err error
	}
	done := make(chan result, 1)
	go func() {
		tr, err := Connect(context.Background(), cfg)
		done <- result{tr, err}
	}()
	select {
	case r := <-done:
		if r.tr != nil {
			t.Cleanup(func() { _ = r.tr.Close() })
		}
		return r.tr, r.err
	case <-time.After(limit):
		t.Fatalf("Connect has not returned after %s", limit)
		return nil, nil
	}
}

// Connect returns when the ssh that starts the master exits, though the
// master it leaves behind keeps the stderr it was started with, as an
// OpenSSH 8.0 client's does. The ssh error text of a failed connect still
// reaches the error: the strict host-key hint, a password scrubbed, and at
// most 64 KiB of it. A connect whose error file cannot be made is refused
// before ssh runs.
//
// @spec transport-ssh-connect
// @ac AC-01
// @ac AC-02
// @ac AC-03
func TestConnectReturnsWhileTheMasterKeepsItsStderr(t *testing.T) {
	t.Run("transport-ssh-connect/AC-01", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			cfg  Config
		}{
			{"a key", Config{Host: "target", User: "u"}},
			{"a password, through sshpass", Config{Host: "target", User: "u", Password: testPW}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				// The "master": a background child holding fd 2, as -f leaves it.
				dir := fakeSSH(t, "sleep 60 &\necho $! > \"$D/master.pid\"\nexit 0")
				t.Cleanup(func() {
					b, err := os.ReadFile(filepath.Join(dir, "master.pid"))
					if err != nil {
						return
					}
					if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
						_ = syscall.Kill(pid, syscall.SIGKILL)
					}
				})
				sockets := t.TempDir()
				start := time.Now()
				cfg := tc.cfg
				cfg.SocketDir = sockets
				if _, err := connectWithin(t, cfg, 10*time.Second); err != nil {
					t.Fatalf("Connect: %v", err)
				}
				if took := time.Since(start); took > 5*time.Second {
					t.Errorf("Connect took %s", took)
				}
				if _, err := os.Stat(filepath.Join(dir, "master.pid")); err != nil {
					t.Fatalf("the fake master did not start: %v", err)
				}
				left, _ := filepath.Glob(filepath.Join(sockets, "kensa-ssh-stderr-*"))
				if len(left) != 0 {
					t.Errorf("the error file is still linked: %v", left)
				}
			})
		}
	})

	t.Run("transport-ssh-connect/AC-02", func(t *testing.T) {
		t.Run("the host-key failure and its hint", func(t *testing.T) {
			fakeSSH(t, "echo 'Host key verification failed.' >&2\nexit 255")
			_, err := connectWithin(t, Config{Host: "target", User: "u", SocketDir: t.TempDir(), StrictHostKeys: true}, 10*time.Second)
			if err == nil || !strings.Contains(err.Error(), "Host key verification failed.") || !strings.Contains(err.Error(), "ssh-keyscan") {
				t.Fatalf("error %v, want ssh's text and the strict host-key hint", err)
			}
		})
		t.Run("the password scrubbed from what is read", func(t *testing.T) {
			pw := testPW
			fakeSSH(t, "echo \"denied for $SSHPASS\" >&2\nexit 5")
			_, err := connectWithin(t, Config{Host: "target", User: "u", SocketDir: t.TempDir(), Password: pw}, 10*time.Second)
			if err == nil || strings.Contains(err.Error(), pw) || !strings.Contains(err.Error(), "denied for ***") {
				t.Fatalf("error %v, want the text with the password scrubbed", err)
			}
		})
		t.Run("a password across the 64 KiB bound", func(t *testing.T) {
			pw := testPW
			// The password starts four bytes before the bound.
			fakeSSH(t, "head -c 65532 /dev/zero | tr '\\0' z >&2\nprintf '%s\\n' \"$SSHPASS\" >&2\nexit 5")
			_, err := connectWithin(t, Config{Host: "target", User: "u", SocketDir: t.TempDir(), Password: pw}, 10*time.Second)
			if err == nil {
				t.Fatal("Connect succeeded")
			}
			if strings.Contains(err.Error(), pw[:4]) {
				t.Errorf("the error holds the start of the password: ...%s", err.Error()[max(0, len(err.Error())-40):])
			}
			if !strings.Contains(err.Error(), "***") {
				t.Errorf("the error does not hold the scrubbed password: ...%s", err.Error()[max(0, len(err.Error())-40):])
			}
		})
		t.Run("at most 64 KiB of it", func(t *testing.T) {
			fakeSSH(t, "head -c 100000 /dev/zero | tr '\\0' z >&2\nexit 255")
			_, err := connectWithin(t, Config{Host: "target", User: "u", SocketDir: t.TempDir()}, 10*time.Second)
			if err == nil {
				t.Fatal("Connect succeeded")
			}
			if n := strings.Count(err.Error(), "z"); n != 64<<10 {
				t.Errorf("the error holds %d bytes of ssh's output, want %d", n, 64<<10)
			}
		})
	})

	t.Run("transport-ssh-connect/AC-03", func(t *testing.T) {
		dir := fakeSSH(t, "touch \"$D/ran\"\nexit 0")
		_, err := connectWithin(t, Config{Host: "target", User: "u", SocketDir: filepath.Join(t.TempDir(), "missing")}, 10*time.Second)
		if err == nil || !strings.Contains(err.Error(), "cannot create a file for ssh's error output") {
			t.Fatalf("error %v, want a refusal", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "ran")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("ssh ran: %v", err)
		}
	})
}

// The file ssh's stderr goes to is mode 0600 and is unlinked before
// Connect runs ssh.
//
// @spec transport-ssh-connect
// @ac AC-04
func TestTheConnectErrorFileIsPrivateAndUnlinked(t *testing.T) {
	t.Run("transport-ssh-connect/AC-04", func(t *testing.T) {
		dir := t.TempDir()
		f, err := connectStderrFile(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		st, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("mode %v, want 0600", st.Mode().Perm())
		}
		if _, err := os.Stat(f.Name()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still linked: %v", f.Name(), err)
		}
		entries, _ := os.ReadDir(dir)
		if len(entries) != 0 {
			t.Errorf("the directory holds %d entries", len(entries))
		}
	})
}

// readConnectStderr returns an error, not empty text, when the file it
// reads back is closed.
func TestReadingBackAClosedErrorFileIsAnError(t *testing.T) {
	f, err := connectStderrFile(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if text, err := readConnectStderr(f, ""); err == nil {
		t.Errorf("reading a closed file gave %q and no error", text)
	}
}
