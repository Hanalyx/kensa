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

	"github.com/Hanalyx/kensa/internal/targetenv"
	"github.com/Hanalyx/kensa/internal/transport/sshtest"
)

// testPW is the stand-in password the fake sshpass passes on.
const testPW = "s3cret-pw"

// fakeSSH puts an ssh (and an sshpass that runs it) on PATH. For a
// master connection it runs script; it answers "-O check" and "-O exit" for
// the master whose pid script records at the ControlPath ($sock), as
// sshtest.MasterShell does. The directory it returns holds the files the
// script writes.
func fakeSSH(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	ssh := "#!/bin/sh\nD=" + dir + "\n" + sshtest.MasterShell + "[ \"$1\" = -O ] && kensa_master \"$@\"\n" +
		"sock=; for a do case \"$a\" in ControlPath=*) sock=${a#ControlPath=};; esac; done\n" + script + "\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(ssh), 0o700); err != nil {
		t.Fatal(err)
	}
	sshpass := "#!/bin/sh\nshift\nexec \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "sshpass"), []byte(sshpass), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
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
				// The "master": a background child with the master's
				// arguments, holding fd 2, as -f leaves it.
				dir := fakeSSH(t, "kensa_start_holder \"$sock\" \"$@\" </dev/null >/dev/null\ncat \"$sock\" > \"$D/master.pid\"\nexit 0")
				t.Cleanup(func() {
					b, err := os.ReadFile(filepath.Join(dir, "master.pid"))
					if err != nil {
						return
					}
					if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
						_ = syscall.Kill(pid, syscall.SIGKILL)
					}
				})
				sockets := shortSocketDir(t)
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
				left, _ := filepath.Glob(filepath.Join(sockets, "kensa-*", "kensa-ssh-stderr-*"))
				if len(left) != 0 {
					t.Errorf("the error file is still linked: %v", left)
				}
			})
		}
	})

	t.Run("transport-ssh-connect/AC-02", func(t *testing.T) {
		t.Run("the host-key failure and its hint", func(t *testing.T) {
			fakeSSH(t, "echo 'Host key verification failed.' >&2\nexit 255")
			_, err := connectWithin(t, Config{Host: "target", User: "u", SocketDir: shortSocketDir(t), StrictHostKeys: true}, 10*time.Second)
			if err == nil || !strings.Contains(err.Error(), "Host key verification failed.") || !strings.Contains(err.Error(), "ssh-keyscan") {
				t.Fatalf("error %v, want ssh's text and the strict host-key hint", err)
			}
		})
		t.Run("the password scrubbed from what is read", func(t *testing.T) {
			pw := testPW
			fakeSSH(t, "echo \"denied for $SSHPASS\" >&2\nexit 5")
			_, err := connectWithin(t, Config{Host: "target", User: "u", SocketDir: shortSocketDir(t), Password: pw}, 10*time.Second)
			if err == nil || strings.Contains(err.Error(), pw) || !strings.Contains(err.Error(), "denied for ***") {
				t.Fatalf("error %v, want the text with the password scrubbed", err)
			}
		})
		t.Run("a password across the 64 KiB bound", func(t *testing.T) {
			pw := testPW
			// The password starts four bytes before the bound.
			fakeSSH(t, "head -c 65532 /dev/zero | tr '\\0' z >&2\nprintf '%s\\n' \"$SSHPASS\" >&2\nexit 5")
			_, err := connectWithin(t, Config{Host: "target", User: "u", SocketDir: shortSocketDir(t), Password: pw}, 10*time.Second)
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
			_, err := connectWithin(t, Config{Host: "target", User: "u", SocketDir: shortSocketDir(t)}, 10*time.Second)
			if err == nil {
				t.Fatal("Connect succeeded")
			}
			if n := strings.Count(err.Error(), "z"); n != 64<<10 {
				t.Errorf("the error holds %d bytes of ssh's output, want %d", n, 64<<10)
			}
		})
	})

	t.Run("transport-ssh-connect/AC-03", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			// make stands in for connectStderrFile, given the real one.
			make func(real func(string) (*os.File, error), dir string) (*os.File, error)
			want string
			// bracket puts a '[' in the socket directory's path, which a
			// glob would read as a character class.
			bracket bool
		}{
			{"the file cannot be created", func(real func(string) (*os.File, error), dir string) (*os.File, error) {
				return real(filepath.Join(dir, "missing"))
			}, "cannot create a file for ssh's error output", false},
			{"the unlink fails, leaving the file", func(_ func(string) (*os.File, error), dir string) (*os.File, error) {
				f, err := os.CreateTemp(dir, connectStderrPattern)
				if err != nil {
					return nil, err
				}
				_ = f.Close()
				return nil, errors.New("ssh: cannot unlink the file for ssh's error output: fixture")
			}, "cannot unlink the file for ssh's error output", false},
			{"the unlink fails, leaving the file, in a directory whose path holds '['", func(_ func(string) (*os.File, error), dir string) (*os.File, error) {
				f, err := os.CreateTemp(dir, connectStderrPattern)
				if err != nil {
					return nil, err
				}
				_ = f.Close()
				return nil, errors.New("ssh: cannot unlink the file for ssh's error output: fixture")
			}, "cannot unlink the file for ssh's error output", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := fakeSSH(t, "touch \"$D/ran\"\nexit 0")
				old := connectStderrFile
				connectStderrFile = func(dir string) (*os.File, error) { return tc.make(old, dir) }
				t.Cleanup(func() { connectStderrFile = old })
				sockets := shortSocketDir(t)
				if tc.bracket {
					sockets = filepath.Join(sockets, "[a")
					if err := os.Mkdir(sockets, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				_, err := connectWithin(t, Config{Host: "target", User: "u", SocketDir: sockets}, 10*time.Second)
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("error %v, want a refusal naming %q", err, tc.want)
				}
				if _, err := os.Stat(filepath.Join(dir, "ran")); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("ssh ran: %v", err)
				}
				// Listed, not globbed: the path may hold '['.
				entries, err := os.ReadDir(sockets)
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range entries {
					t.Errorf("the refusal left %s in the socket directory", e.Name())
				}
			})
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
	if text, err := readConnectStderr(f, Config{}); err == nil {
		t.Errorf("reading a closed file gave %q and no error", text)
	}
}

// A failed connect's error cut at the 64 KiB bound shows neither password
// in clear: a sudo password that starts before the bound is replaced
// whole, also one that ends with the SSH password.
//
// @spec transport-ssh-connect
// @ac AC-02
func TestTheConnectErrorHidesEitherPasswordAcrossTheBound(t *testing.T) {
	t.Run("transport-ssh-connect/AC-02", func(t *testing.T) {
		for _, tc := range []struct {
			name, ssh, sudo, printed string
		}{
			{"the sudo password", "", "Zx9-qvTy-Lm7", "Zx9-qvTy-Lm7"},
			{"the SSH password at the end of the sudo password", "Kw4-mj", "Rz-Hp8-Kw4-mj", "Rz-Hp8-Kw4-mj"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				// The printed password starts four bytes before the bound.
				fakeSSH(t, "head -c 65532 /dev/zero | tr '\\0' z >&2\nprintf '%s\\n' '"+tc.printed+"' >&2\nexit 5")
				_, err := connectWithin(t, Config{Host: "target", User: "u", SocketDir: shortSocketDir(t), Password: tc.ssh, Sudo: true, SudoPassword: tc.sudo}, 10*time.Second)
				if err == nil {
					t.Fatal("Connect succeeded")
				}
				msg := err.Error()
				for _, pw := range []string{tc.ssh, tc.sudo} {
					for i := 0; i+4 <= len(pw); i++ {
						if strings.Contains(msg, pw[i:i+4]) {
							t.Errorf("the error holds %q of a password: ...%s", pw[i:i+4], msg[max(0, len(msg)-60):])
						}
					}
				}
				if !strings.Contains(msg, strings.Repeat("z", 65532)+"***") {
					t.Errorf("the error does not end ssh's output with the scrubbed password: ...%s", msg[max(0, len(msg)-60):])
				}
			})
		}
	})
}

// The text read back from ssh's error file is cut at the bound without
// leaving any part of a password in clear, whatever byte the password starts
// at around the bound: one that ends by the bound is replaced and the text
// goes on to the bound, one that crosses it is replaced whole and the text
// ends there, and nothing from the bound on is kept. The longer password
// sets how far past the bound the file is read.
//
// @spec transport-ssh-connect
// @ac AC-02
func TestTheConnectErrorHidesAPasswordAtEveryOffsetAroundTheBound(t *testing.T) {
	t.Run("transport-ssh-connect/AC-02", func(t *testing.T) {
		const n = connectStderrMax
		for _, c := range []struct{ name, ssh, sudo, printed string }{
			{"the SSH password", "Kw4-mj7", "", "Kw4-mj7"},
			{"the sudo password, the longer", "Kw4", "Rz-Hp8-Kw4-mj", "Rz-Hp8-Kw4-mj"},
			{"the SSH password, the shorter", "Kw4-mj", "Rz-Hp8-Lq2-Vb", "Kw4-mj"},
		} {
			t.Run(c.name, func(t *testing.T) {
				cfg := Config{Password: c.ssh, SudoPassword: c.sudo}
				pw := c.printed
				for start := n - len(pw) - 1; start <= n+1; start++ {
					f, err := os.CreateTemp(t.TempDir(), "stderr")
					if err != nil {
						t.Fatal(err)
					}
					if _, err := f.WriteString(strings.Repeat("z", start) + pw + strings.Repeat("y", 64)); err != nil {
						t.Fatal(err)
					}
					read, err := readConnectStderr(f, cfg)
					_ = f.Close()
					if err != nil {
						t.Fatal(err)
					}
					got := scrubWithin(cfg, read, n)
					var want string
					switch {
					case start+len(pw) <= n:
						want = strings.Repeat("z", start) + "***" + strings.Repeat("y", n-start-len(pw))
					case start < n:
						want = strings.Repeat("z", min(start, n-3)) + "***"
					default:
						want = strings.Repeat("z", n)
					}
					if got != want {
						t.Errorf("password at byte %d: the text ends %q, want %q", start, got[max(0, len(got)-24):], want[max(0, len(want)-24):])
					}
				}
			})
		}
	})
}
