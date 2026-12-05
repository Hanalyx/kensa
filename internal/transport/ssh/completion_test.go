package ssh

import (
	"context"
	"os"
	"path/filepath"
	"testing"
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
	for _, code := range []string{"0", "42", "255"} {
		t.Run(code, func(t *testing.T) {
			ctx, finish := tr.BeginTransactionCall(context.Background())
			result, err := tr.Run(ctx, "exit "+code)
			if err != nil || result == nil {
				t.Fatalf("Run changed its return convention: result=%+v err=%v", result, err)
			}
			ack, problem := finish()
			if code == "255" {
				if ack || problem == nil {
					t.Fatalf("ambiguous 255 admitted: ack=%v problem=%v", ack, problem)
				}
			} else if !ack || problem != nil {
				t.Fatalf("acknowledged exit lost: ack=%v problem=%v", ack, problem)
			}
		})
	}
}
