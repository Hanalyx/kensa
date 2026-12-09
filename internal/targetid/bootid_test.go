package targetid

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// bootTarget is a shTransport whose /proc is also rebased under its root,
// so the boot id read runs its real script against a boot id the test
// writes.
type bootTarget struct{ *shTransport }

func (b bootTarget) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	return b.shTransport.Run(ctx, strings.ReplaceAll(cmd, "/proc/", b.root+"/proc/"))
}

func newBootTarget(t *testing.T) bootTarget {
	t.Helper()
	b := bootTarget{newTarget(t)}
	if err := os.MkdirAll(filepath.Join(b.root, "proc/sys/kernel/random"), 0o755); err != nil {
		t.Fatal(err)
	}
	return b
}

func (b bootTarget) boot(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(b.root, BootIDPath), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// @spec target-identity
// @ac AC-32
func TestReadBootIDReadsOnlyAWellFormedBootID(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-32")
	ctx := context.Background()
	b := newBootTarget(t)
	const first = "6f1e2d3c-4b5a-4968-8776-655443322110"
	b.boot(t, first+"\n")
	if got, err := ReadBootID(ctx, b); err != nil || got != first {
		t.Fatalf("a boot id was not read: %q, %v", got, err)
	}
	for name, content := range map[string]string{
		"empty":     "",
		"not a id":  "not-a-boot-id\n",
		"uppercase": strings.ToUpper(first) + "\n",
	} {
		b.boot(t, content)
		if got, err := ReadBootID(ctx, b); err == nil {
			t.Fatalf("%s: %q was read as a boot id", name, got)
		}
	}
	if err := os.Remove(filepath.Join(b.root, BootIDPath)); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadBootID(ctx, b); err == nil {
		t.Fatalf("a missing boot id was read as %q", got)
	}
	if got, err := ReadBootID(ctx, fixedTransport{res: &api.CommandResult{ExitCode: 1, Stdout: first}}); err == nil {
		t.Fatalf("a read that exited nonzero was taken as boot id %q", got)
	}
	if _, err := ReadBootID(ctx, fixedTransport{err: errors.New("connection lost")}); err == nil {
		t.Fatal("a transport error was not reported")
	}
	if _, err := ReadBootID(ctx, nil); err == nil {
		t.Fatal("no connection was not reported")
	}
	for _, run := range b.runs {
		if strings.Contains(run, BootIDTag) && strings.ContainsAny(strings.ReplaceAll(run, b.root, ""), ">") {
			t.Fatalf("the boot id read writes: %q", run)
		}
	}
}

// A reboot changes the boot id and nothing the identity token binds: the
// token for one observation is the same before and after it.
//
// @spec target-identity
// @ac AC-32
func TestTokenIsUnchangedAcrossABootChange(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-32")
	ctx := context.Background()
	b := newBootTarget(t)
	b.boot(t, "6f1e2d3c-4b5a-4968-8776-655443322110\n")
	if _, _, err := Probe(ctx, b, true); err != nil {
		t.Fatal(err)
	}
	txn := uuid.New()
	recorded := &api.TargetIdentity{InstanceID: uuid.NewString(), MachineID: "recorded", HostKeysSHA256: "recorded"}
	tokens := map[string]bool{}
	boots := map[string]bool{}
	for _, boot := range []string{"6f1e2d3c-4b5a-4968-8776-655443322110", "0a9b8c7d-6e5f-4a3b-9c2d-1e0f9a8b7c6d"} {
		b.boot(t, boot+"\n")
		id, err := ReadBootID(ctx, b)
		if err != nil {
			t.Fatal(err)
		}
		boots[id] = true
		outcome, observed, err := Probe(ctx, b, false)
		if err != nil || outcome != Observed {
			t.Fatalf("probe: %v %v", outcome, err)
		}
		tokens[Token(txn, recorded, observed)] = true
	}
	if len(boots) != 2 || len(tokens) != 1 {
		t.Fatalf("a boot change changed the token: boots %v, tokens %v", boots, tokens)
	}
}
