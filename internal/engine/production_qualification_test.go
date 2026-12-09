package engine_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/store"
)

// classifiedNativeFixture acknowledges actual local command returns. Native file
// replacement is the real agent filesystem implementation, not a shell surrogate.
// This adapter tests that path without claiming an SSH or live-agent run.
type classifiedNativeFixture struct{ *local.Transport }

func (*classifiedNativeFixture) BeginTransactionCall(ctx context.Context) (context.Context, func() (bool, error)) {
	return completion.Begin(ctx)
}
func (tr *classifiedNativeFixture) Run(ctx context.Context, command string) (*api.CommandResult, error) {
	// The local transport runs on this machine. Answer the target-identity
	// probe as a fixed machine, so the probe never reaches the real
	// /var/lib/kensa, even when the tests run as root.
	if answer, ok := answerIdentityProbe(command); ok {
		completion.Acknowledge(ctx)
		return answer, nil
	}
	if !realShellMayRun(command) {
		return &api.CommandResult{ExitCode: 97, Stderr: "refused by the real-shell guard"}, nil
	}
	r, err := tr.Transport.Run(ctx, command)
	if err != nil {
		completion.Unknown(ctx, err)
	} else {
		completion.Acknowledge(ctx)
	}
	return r, err
}

// @spec handler-interface
// @ac AC-24
func TestProductionFileContentFailedApplyIsUnqualified(t *testing.T) {
	t.Log("// @spec handler-interface\n// @ac AC-24")
	t.Run("direct", func(t *testing.T) {
		f := newCancellationFixture(t)
		f.transport.target, f.transport.mode = f.files[1], "partial"
		result := f.run(context.Background(), t, f.transport)
		if handler.CanRestoreFailedApply(filecontent.New()) || result.Status != api.StatusRollbackFailed || result.HostUnchanged || result.Steps[1].Success {
			t.Fatalf("production handler must remain unqualified: %+v", result)
		}
		if len(result.RollbackResults) != 1 || result.RollbackResults[0].StepIndex != 0 {
			t.Fatalf("failed-step skip or earlier rollback changed: %+v", result.RollbackResults)
		}
		f.expectFile(t, 0, true)
		f.expectFile(t, 1, false)
		f.expectFile(t, 2, true)
		f.expectMarker(t, false, false)
	})
	t.Run("native-xattr", func(t *testing.T) {
		ctx := context.Background()
		dir := t.TempDir()
		path := filepath.Join(dir, "target")
		if err := os.WriteFile(path, []byte("before\n"), 0600); err != nil {
			t.Fatal(err)
		}
		const attribute = "user.kensa_fixture"
		if err := unix.Setxattr(path, attribute, []byte("not-in-capture"), 0); err != nil {
			t.Fatalf("xattr fixture unavailable: %v", err)
		}
		st, err := store.OpenSQLite(ctx, filepath.Join(dir, "store.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		reg := handler.NewRegistry()
		reg.Register(filecontent.New())
		e := engine.New(engine.WithStore(st), engine.WithRegistry(reg))
		txn := &api.Transaction{ID: uuid.New(), RuleID: "native-unqualified", HostID: "fixture", Transactional: true, StartedAt: time.Now().UTC(), Steps: []api.Step{{Index: 0, Mechanism: "file_content", Params: api.Params{"path": path, "content": "after\n", "owner": "kensa-fixture-no-such-user"}}}}
		result, err := e.Run(ctx, &classifiedNativeFixture{local.New()}, txn, false)
		if err != nil || result == nil {
			t.Fatalf("result=%+v %v", result, err)
		}
		if result.Status != api.StatusRollbackFailed || result.HostUnchanged || len(result.Steps) != 1 || result.Steps[0].Success || len(result.RollbackResults) != 0 {
			t.Fatalf("native failed Apply falsely claimed restored: %+v", result)
		}
		body, err := os.ReadFile(path)
		if err != nil || string(body) != "after\n" {
			t.Fatalf("failed step was undone: %q %v", body, err)
		}
		buf := make([]byte, 128)
		_, err = unix.Getxattr(path, attribute, buf)
		if err != unix.ENODATA {
			t.Fatalf("native replacement witness changed: %v", err)
		}
		marker, err := st.LoadResolution(ctx, txn.ID)
		if err != nil || marker == nil || marker.Resolved || !marker.Unrestorable {
			t.Fatalf("unrestored effect lost: %+v %v", marker, err)
		}
	})
}
