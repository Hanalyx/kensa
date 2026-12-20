package engine_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/configappend"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"github.com/Hanalyx/kensa/internal/transport/ssh"
	"github.com/Hanalyx/kensa/internal/transport/sshtest"
)

// An ssh exit of 255 in the middle of a step leaves that step's completion
// unknown: the step is not compensated, the earlier step is, and the
// outcome is rollback_failed with the marker kept. The handler never sees
// the 255 as a result it could act on.
//
// @spec engine-transaction
// @ac AC-29
func TestAmbiguousSSHExitLatchesHandlerInvocation(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-29")
	f := newCancellationFixture(t)
	dir := t.TempDir()
	// The fake ssh runs every command on this machine's real shell, so it
	// answers the target-identity probe itself and refuses one it missed.
	script := "#!/bin/sh\n" + sshtest.MasterShell + "kensa_master \"$@\"\nfor arg do\n command=$arg\ndone\ncase \"$command\" in *\"/bin/sh -c 'umask 022; grep -qxF \"*) exit 255;; esac\n" +
		probeAnswerScript() + guardScript(t, dir) + "exec /bin/sh -c \"$command\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	tr, err := ssh.Connect(context.Background(), ssh.Config{Host: "fixture.invalid", SocketDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	reg := handler.NewRegistry()
	reg.Register(filecontent.New())
	reg.Register(configappend.New())
	e := engine.New(engine.WithRegistry(reg), engine.WithStore(f.store))
	f.txn.Steps[1] = api.Step{Index: 1, Mechanism: "config_append", Params: api.Params{"path": f.files[1], "line": "after-ambiguous-check"}}
	r, err := e.Run(context.Background(), tr, f.txn, false)
	if err != nil || r == nil || r.Status != api.StatusRollbackFailed || r.Error == nil || r.HostUnchanged {
		t.Fatalf("ambiguous swallowed exit=%+v error=%v", r, err)
	}
	// The SSH transport returns the 255 as an error, so the handler cannot
	// swallow it and reports the step failed; its completion stays unknown.
	if len(r.Steps) != 2 || r.Steps[1].Success || !strings.Contains(r.Steps[1].Detail, "exited 255") {
		t.Fatalf("an ambiguous exit read as the command's result: %+v", r.Steps)
	}
	if len(r.RollbackResults) != 1 || r.RollbackResults[0].StepIndex != 0 {
		t.Fatalf("compensated uncertain handler or lost earlier rollback: %+v", r.RollbackResults)
	}
	f.expectFile(t, 0, true)
	f.expectFile(t, 2, true)
	body, err := os.ReadFile(f.files[1])
	if err != nil || strings.Contains(string(body), "after-ambiguous-check") {
		t.Fatalf("the handler acted on an ambiguous exit: %q %v", body, err)
	}
	f.expectMarker(t, false, true)
}
