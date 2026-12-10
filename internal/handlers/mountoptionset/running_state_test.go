package mountoptionset_test

import (
	"context"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/mountoptionset"
	"github.com/Hanalyx/kensa/internal/restoration"
)

// Each partial mount_option_set rollback holds the captured fstab line, so
// it says only running state is left: through the shell, through kernel IO
// after its rewrite, and through kernel IO when fstab already held the
// line. A clean restore says nothing.
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestEveryMountPartialSaysOnlyRunningStateIsLeft(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	const findmnt = "findmnt -rno OPTIONS '/tmp'"
	pre := func(prior string) *api.PreState {
		return &api.PreState{Data: map[string]interface{}{"mount_point": "/tmp", "option": "noexec", "prior_line": prior}}
	}
	for _, tc := range []struct {
		name    string
		tr      func() api.Transport
		prior   string
		partial bool
	}{
		{"shell: the live mount keeps the option", func() api.Transport {
			tp := engine.NewFakeTransport()
			tp.Results[findmnt] = &api.CommandResult{Stdout: "rw,relatime,noexec\n"}
			return tp
		}, "tmpfs /tmp tmpfs defaults 0 0", true},
		{"shell: restored", func() api.Transport {
			tp := engine.NewFakeTransport()
			tp.Results[findmnt] = &api.CommandResult{Stdout: "rw,relatime\n"}
			return tp
		}, "tmpfs /tmp tmpfs defaults 0 0", false},
		{"kernel: rewritten, the live mount keeps the option", func() api.Transport {
			f := newFstabFake("UUID=bbbb /tmp ext4 defaults,noexec 0 2\n")
			f.RunResults = map[string]*api.CommandResult{findmnt: {Stdout: "rw,relatime,noexec\n"}}
			return f
		}, "UUID=bbbb /tmp ext4 defaults 0 2", true},
		{"kernel: fstab already held the line, the live mount keeps the option", func() api.Transport {
			f := newFstabFake("UUID=bbbb /tmp ext4 defaults 0 2\n")
			f.RunResults = map[string]*api.CommandResult{findmnt: {Stdout: "rw,relatime,noexec\n"}}
			return f
		}, "UUID=bbbb /tmp ext4 defaults 0 2", true},
		{"kernel: restored", func() api.Transport {
			f := newFstabFake("UUID=bbbb /tmp ext4 defaults,noexec 0 2\n")
			f.RunResults = map[string]*api.CommandResult{findmnt: {Stdout: "rw,relatime\n"}}
			return f
		}, "UUID=bbbb /tmp ext4 defaults 0 2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, only := restoration.Begin(context.Background())
			res, err := mountoptionset.New().Rollback(ctx, tc.tr(), pre(tc.prior))
			if err != nil {
				t.Fatal(err)
			}
			if res.PartialRestore != tc.partial {
				t.Fatalf("fixture: partial = %v, want %v: %+v", res.PartialRestore, tc.partial, res)
			}
			if got := only(); got != tc.partial {
				t.Fatalf("running state only = %v, want %v: %q", got, tc.partial, res.Detail)
			}
		})
	}
}
