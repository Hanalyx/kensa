package sysctlset_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/kernelio"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/sysctlset"
	"github.com/Hanalyx/kensa/internal/restoration"
)

// Each partial sysctl_set rollback restored the persist file first, so it
// says only running state is left; a clean restore and a failed persist
// restore say nothing. Through the shell and through kernel IO.
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestEverySysctlPartialSaysOnlyRunningStateIsLeft(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	const persist = "/etc/sysctl.d/99-kensa_kernel.kexec_load_disabled.conf"
	readback := sysctlset.ReadbackCommand("kernel.kexec_load_disabled", persist)
	shell := func(respond func(cmd string) (*api.CommandResult, bool)) api.Transport {
		tp := engine.NewFakeTransport()
		tp.Respond = respond
		return tp
	}
	for _, tc := range []struct {
		name    string
		tr      func() api.Transport
		partial bool
	}{
		{"shell: sysctl -w fails", func() api.Transport {
			return shell(func(cmd string) (*api.CommandResult, bool) {
				if strings.Contains(cmd, "sysctl -w") {
					return &api.CommandResult{ExitCode: 1, Stderr: "permission denied"}, true
				}
				return nil, false
			})
		}, true},
		{"shell: the value stays", func() api.Transport {
			return shell(func(cmd string) (*api.CommandResult, bool) {
				if cmd == readback {
					return &api.CommandResult{Stdout: "1\n"}, true
				}
				return nil, false
			})
		}, true},
		{"shell: the read-back fails", func() api.Transport {
			return shell(func(cmd string) (*api.CommandResult, bool) {
				if cmd == readback {
					return &api.CommandResult{ExitCode: 255}, true
				}
				return nil, false
			})
		}, true},
		{"shell: restored", func() api.Transport {
			return shell(func(cmd string) (*api.CommandResult, bool) {
				if cmd == readback {
					return &api.CommandResult{Stdout: "0\n"}, true
				}
				return nil, false
			})
		}, false},
		{"shell: the persist restore fails", func() api.Transport {
			return shell(func(cmd string) (*api.CommandResult, bool) {
				if strings.Contains(cmd, "rm -f") {
					return &api.CommandResult{ExitCode: 1}, true
				}
				return nil, false
			})
		}, false},
		{"kernel: the write fails", func() api.Transport {
			f := kernelio.NewFakeSysctl()
			f.WriteErr["kernel.kexec_load_disabled"] = errors.New("operation not permitted")
			return f
		}, true},
		{"kernel: the value stays", func() api.Transport {
			f := kernelio.NewFakeSysctl()
			f.Runtime["kernel.kexec_load_disabled"] = "1"
			f.Unchanged = map[string]bool{"kernel.kexec_load_disabled": true}
			return f
		}, true},
		{"kernel: the read-back fails", func() api.Transport {
			f := kernelio.NewFakeSysctl()
			f.ReadErr = map[string]error{"kernel.kexec_load_disabled": errors.New("input/output error")}
			return f
		}, true},
		{"kernel: restored", func() api.Transport { return kernelio.NewFakeSysctl() }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, only := restoration.Begin(context.Background())
			res, err := sysctlset.New().Rollback(ctx, tc.tr(), kexecPre())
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
