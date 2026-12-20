package check

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// shellTransport runs each command in a real /bin/sh on this machine, so a
// config_value test exercises the reader's real test(1) probes and real grep
// against real files, not a stand-in for them.
type shellTransport struct {
	cmds []string
}

func (s *shellTransport) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	s.cmds = append(s.cmds, cmd)
	c := exec.CommandContext(ctx, "/bin/sh", "-c", cmd)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return nil, err
		}
		code = ee.ExitCode()
	}
	return &api.CommandResult{ExitCode: code, Stdout: out.String(), Stderr: errb.String()}, nil
}
func (s *shellTransport) Put(_ context.Context, _, _ string, _ fs.FileMode) error { return nil }
func (s *shellTransport) Get(_ context.Context, _, _ string) error                { return nil }
func (s *shellTransport) ControlChannelSensitive() bool                           { return false }
func (s *shellTransport) Close() error                                            { return nil }

// Special fixture contents.
const (
	fxDir      = "\x00dir"      // a directory
	fxDangling = "\x00dangling" // a symbolic link to nothing
	fxFIFO     = "\x00fifo"     // a named pipe
	fxSocket   = "\x00socket"   // a socket node
	fxToFIFO   = "\x00tofifo"   // a symbolic link to a named pipe
)

// writeFixture creates files under root. A value of fxDir makes a directory,
// fxDangling a dangling symbolic link; anything else is file content.
func writeFixture(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		switch content {
		case fxDir:
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
		case fxDangling:
			if err := os.Symlink(filepath.Join(root, "does-not-exist"), p); err != nil {
				t.Fatal(err)
			}
		case fxFIFO:
			if err := syscall.Mkfifo(p, 0o644); err != nil {
				t.Fatal(err)
			}
		case fxSocket:
			if err := syscall.Mknod(p, syscall.S_IFSOCK|0o644, 0); err != nil {
				t.Fatal(err)
			}
		case fxToFIFO:
			target := filepath.Join(root, "fifo-target")
			if err := syscall.Mkfifo(target, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
		default:
			if err := os.WriteFile(p, []byte(content+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// outcome runs a config_value check and names its outcome.
func outcome(t *testing.T, tr api.Transport, params api.Params) (string, string) {
	t.Helper()
	ok, detail, err := runForTest(context.Background(), tr, api.Check{Method: "config_value", Params: params})
	switch {
	case err != nil:
		return "error", err.Error()
	case ok:
		return "pass", detail
	default:
		return "fail", detail
	}
}

// withParams copies base and sets extra on it.
func withParams(base api.Params, extra api.Params) api.Params {
	out := api.Params{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}
