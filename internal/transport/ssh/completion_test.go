package ssh

import (
	"context"
	"os"
	"path/filepath"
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
	tr := &Transport{cfg: Config{Host: "fixture.invalid", Port: 22}}
	for _, tc := range []struct {
		name    string
		command string
		unknown bool
	}{
		{name: "0", command: "exit 0"},
		{name: "42", command: "exit 42"},
		{name: "255", command: "exit 255", unknown: true},
		{name: "negative", command: "kill -TERM $$", unknown: true},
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
