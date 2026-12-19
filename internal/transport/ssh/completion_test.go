package ssh

import (
	"context"
	"errors"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/internal/completion"
)

// @spec engine-transaction
// @ac AC-29
func TestSSHCompletionClassifiesExit255(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-29")
	dir := t.TempDir()
	script := "#!/bin/sh\nfor arg do command=$arg; done\nexec /bin/sh -c \"$command\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	tr := &Transport{cfg: Config{Host: "fixture.invalid", Port: 22}}
	for _, tc := range []struct {
		name    string
		command string
		unknown bool
	}{
		{name: "0", command: "exit 0"},
		{name: "42", command: "exit 42"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, finish := tr.BeginTransactionCall(context.Background())
			result, err := tr.Run(ctx, tc.command)
			if err != nil || result == nil {
				t.Fatalf("Run changed its return convention: result=%+v err=%v", result, err)
			}
			ack, problem := finish()
			if tc.unknown {
				if ack || problem == nil {
					t.Fatalf("ambiguous completion admitted: result=%+v ack=%v problem=%v", result, ack, problem)
				}
			} else if !ack || problem != nil {
				t.Fatalf("acknowledged exit lost: ack=%v problem=%v", ack, problem)
			}
		})
	}
}

// An ssh exit of 255, or ssh ended by a signal, is never a result: Run
// returns ErrConnectionLost and leaves completion unknown, whether the
// connection was lost or the remote command itself exited 255, which cannot
// be told apart.
//
// @spec ssh-connection
// @ac AC-04
func TestSSHExit255IsAnErrorWithCompletionUnknown(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-04")
	dir := t.TempDir()
	script := "#!/bin/sh\nfor arg do command=$arg; done\nexec /bin/sh -c \"$command\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	tr := &Transport{cfg: Config{Host: "fixture.invalid", Port: 22}}
	if result, err := tr.Run(context.Background(), "echo partial; printf 'first line\\nsecond line\\n' >&2; exit 255"); result != nil || !errors.Is(err, ErrConnectionLost) {
		t.Fatalf("exit 255 returned as a result: result=%+v err=%v", result, err)
	} else {
		if !strings.Contains(err.Error(), "or the remote command itself exited 255 or was ended by a signal") {
			t.Errorf("exit 255 does not say a remote exit of 255 or a remote signal is possible: %v", err)
		}
		if strings.ContainsAny(err.Error(), "\r\n") || !strings.Contains(err.Error(), "first line; second line") {
			t.Errorf("ssh's stderr is not on one line: %q", err)
		}
	}
	ctx, finish := tr.BeginTransactionCall(context.Background())
	if result, err := tr.Run(ctx, "exit 255"); result != nil || !errors.Is(err, ErrConnectionLost) {
		t.Fatalf("exit 255 in a transaction returned as a result: result=%+v err=%v", result, err)
	}
	if ack, problem := finish(); ack || problem == nil {
		t.Fatalf("completion acknowledged: ack=%v problem=%v", ack, problem)
	}
	ctx, finish = tr.BeginTransactionCall(context.Background())
	if result, err := tr.Run(ctx, "kill -TERM $$"); result != nil || !errors.Is(err, ErrConnectionLost) {
		t.Fatalf("ssh ended by a signal returned as a result: result=%+v err=%v", result, err)
	} else if !strings.Contains(err.Error(), "ssh was ended by a signal") {
		t.Errorf("a signal is not named: %v", err)
	}
	if ack, problem := finish(); ack || problem == nil {
		t.Fatalf("completion acknowledged after a signal: ack=%v problem=%v", ack, problem)
	}
	if result, err := tr.Run(context.Background(), "exit 254"); err != nil || result == nil || result.ExitCode != 254 {
		t.Fatalf("exit 254 is the command's result: result=%+v err=%v", result, err)
	}
}

// @spec engine-transaction
// @ac AC-29
func TestSSHCompletionRejectsNilResult(t *testing.T) {
	ctx, finish := completion.Begin(context.Background())
	classifyRemoteCompletion(ctx, nil, nil)
	acknowledged, err := finish()
	if acknowledged || err == nil {
		t.Fatalf("nil result admitted: acknowledged=%v error=%v", acknowledged, err)
	}
}
