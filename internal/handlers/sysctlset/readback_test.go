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
)

func kexecPre() *api.PreState {
	return &api.PreState{Data: map[string]interface{}{
		"key":                  "kernel.kexec_load_disabled",
		"persist_file":         "/etc/sysctl.d/99-kensa_kernel.kexec_load_disabled.conf",
		"runtime_value":        "0",
		"persist_file_content": "",
		"persist_file_existed": false,
	}}
}

// The shell rollback reads the runtime value back after sysctl -w. When
// sysctl -w exits 0 but the kernel kept the value (procps-ng 3.3.17 exits 0
// on EINVAL; kernel.kexec_load_disabled cannot be cleared at runtime), the
// step is partial, the persist file is still restored, and the detail names
// the key, the value it should hold and what it holds.
//
// @spec handler-sysctl-set
// @ac AC-10
func TestRollback_Shell_ReadsTheRuntimeValueBack(t *testing.T) {
	t.Run("handler-sysctl-set/AC-10", func(t *testing.T) {})
	readback := sysctlset.ReadbackCommand("kernel.kexec_load_disabled", "/etc/sysctl.d/99-kensa_kernel.kexec_load_disabled.conf")
	t.Run("sysctl -w exits 0, the value stays", func(t *testing.T) {
		tp := engine.NewFakeTransport()
		tp.Results[readback] = &api.CommandResult{Stdout: "1\n"}
		res, err := sysctlset.New().Rollback(context.Background(), tp, kexecPre())
		if err != nil {
			t.Fatal(err)
		}
		if res.Success || !res.PartialRestore {
			t.Fatalf("a runtime value the kernel kept was reported restored: %+v", res)
		}
		for _, want := range []string{"persist restored", "runtime value not restored", "kernel.kexec_load_disabled", `should be "0"`, `it is "1"`, "does not change it at runtime once it is 1", "until a reboot"} {
			if !strings.Contains(res.Detail, want) {
				t.Errorf("detail %q lacks %q", res.Detail, want)
			}
		}
		if strings.Contains(res.Detail, "sysctl loads") {
			t.Errorf("detail %q says loading the persist files restores the value", res.Detail)
		}
		if !strings.Contains(tp.Runs[0], "rm -f") {
			t.Errorf("the persist file was not restored first: %q", tp.Runs[0])
		}
	})
	t.Run("the read-back fails", func(t *testing.T) {
		tp := engine.NewFakeTransport()
		tp.Results[readback] = &api.CommandResult{ExitCode: 255, Stderr: "sysctl: cannot stat"}
		res, err := sysctlset.New().Rollback(context.Background(), tp, kexecPre())
		if err != nil {
			t.Fatal(err)
		}
		if res.Success || !res.PartialRestore || !strings.Contains(res.Detail, "runtime value not confirmed") || !strings.Contains(res.Detail, "could not be read back") {
			t.Fatalf("an unconfirmed runtime value was not reported unconfirmed: %+v", res)
		}
		if strings.Contains(res.Detail, "not restored") || strings.Contains(res.Detail, "reboot") {
			t.Errorf("a failed read-back states a cause nobody observed: %q", res.Detail)
		}
	})
	for _, tc := range []struct {
		key, want, got string
		note           bool
	}{
		{"kernel.unprivileged_bpf_disabled", "2", "1", true},
		{"kernel.yama.ptrace_scope", "1", "3", true},
		{"kernel.yama.ptrace_scope", "1", "2", false},
		{"net.ipv4.ip_forward", "0", "1", false},
	} {
		t.Run(tc.key+" read back "+tc.got, func(t *testing.T) {
			persist := "/etc/sysctl.d/99-kensa_" + tc.key + ".conf"
			tp := engine.NewFakeTransport()
			tp.Results[sysctlset.ReadbackCommand(tc.key, persist)] = &api.CommandResult{Stdout: tc.got + "\n"}
			pre := &api.PreState{Data: map[string]interface{}{
				"key": tc.key, "persist_file": persist, "runtime_value": tc.want, "persist_file_existed": false,
			}}
			res, err := sysctlset.New().Rollback(context.Background(), tp, pre)
			if err != nil {
				t.Fatal(err)
			}
			if res.Success || !res.PartialRestore || !strings.Contains(res.Detail, "runtime value not restored") {
				t.Fatalf("a value other than the captured one was not reported not restored: %+v", res)
			}
			if got := strings.Contains(res.Detail, "until a reboot"); got != tc.note {
				t.Errorf("one-way note present = %v, want %v: %q", got, tc.note, res.Detail)
			}
			if strings.Contains(res.Detail, "sysctl loads") {
				t.Errorf("detail %q says loading the persist files restores the value", res.Detail)
			}
		})
	}
	t.Run("the value is restored", func(t *testing.T) {
		tp := engine.NewFakeTransport()
		tp.Results[readback] = &api.CommandResult{Stdout: "0\n"}
		res, err := sysctlset.New().Rollback(context.Background(), tp, kexecPre())
		if err != nil || !res.Success {
			t.Fatalf("a restored value was not reported restored: %+v, %v", res, err)
		}
	})
	t.Run("a multi-value key compares field by field", func(t *testing.T) {
		tp := engine.NewFakeTransport()
		tp.Results[sysctlset.ReadbackCommand("net.ipv4.ip_local_port_range", "/etc/sysctl.d/99-kensa_p.conf")] = &api.CommandResult{Stdout: "32768\t60999\n"}
		pre := &api.PreState{Data: map[string]interface{}{
			"key": "net.ipv4.ip_local_port_range", "persist_file": "/etc/sysctl.d/99-kensa_p.conf",
			"runtime_value": "32768 60999", "persist_file_existed": false,
		}}
		res, err := sysctlset.New().Rollback(context.Background(), tp, pre)
		if err != nil || !res.Success {
			t.Fatalf("a value restored with other whitespace was not reported restored: %+v, %v", res, err)
		}
	})
}

// The agent rollback reads the value back too: a write the kernel accepted
// without changing the value is partial, not restored.
//
// @spec handler-sysctl-set
// @ac AC-10
func TestRollback_Kernel_ReadsTheRuntimeValueBack(t *testing.T) {
	t.Run("handler-sysctl-set/AC-10", func(t *testing.T) {})
	f := kernelio.NewFakeSysctl()
	f.Runtime["kernel.kexec_load_disabled"] = "1"
	f.Unchanged = map[string]bool{"kernel.kexec_load_disabled": true}
	f.Files["/etc/sysctl.d/99-kensa_kernel.kexec_load_disabled.conf"] = "kernel.kexec_load_disabled = 1\n"
	res, err := sysctlset.New().Rollback(context.Background(), f, kexecPre())
	if err != nil {
		t.Fatal(err)
	}
	if res.Success || !res.PartialRestore || !strings.Contains(res.Detail, `it is "1"`) {
		t.Fatalf("a runtime value the kernel kept was reported restored: %+v", res)
	}
	if _, ok := f.Files["/etc/sysctl.d/99-kensa_kernel.kexec_load_disabled.conf"]; ok {
		t.Error("the persist file was not removed")
	}
	t.Run("the read-back fails", func(t *testing.T) {
		f := kernelio.NewFakeSysctl()
		f.Runtime["kernel.kexec_load_disabled"] = "1"
		f.ReadErr = map[string]error{"kernel.kexec_load_disabled": errors.New("read /proc/sys/kernel/kexec_load_disabled: input/output error")}
		res, err := sysctlset.New().Rollback(context.Background(), f, kexecPre())
		if err != nil {
			t.Fatal(err)
		}
		if res.Success || !res.PartialRestore || !strings.Contains(res.Detail, "runtime value not confirmed") {
			t.Fatalf("a runtime value the agent could not read back was not reported unconfirmed: %+v", res)
		}
		if strings.Contains(res.Detail, "reboot") {
			t.Errorf("a failed read-back carries the one-way note: %q", res.Detail)
		}
	})
}
