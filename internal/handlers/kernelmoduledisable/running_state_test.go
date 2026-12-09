package kernelmoduledisable_test

import (
	"context"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/kernelio"
	"github.com/Hanalyx/kensa/internal/handlers/kernelmoduledisable"
	"github.com/Hanalyx/kensa/internal/restoration"
)

// A partial kernel_module_disable rollback restored the blacklist drop-in
// before the module failed to re-load, so it says only running state is
// left; a clean re-load says nothing.
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestAModulePartialSaysOnlyRunningStateIsLeft(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	pre := &api.PreState{Data: map[string]interface{}{
		"module": "usb-storage", "path": blPath,
		"file_existed": false, "prior_content": "", "was_loaded": true,
	}}
	for _, tc := range []struct {
		name    string
		modules string
		partial bool
	}{
		{"the module stays unloaded", "ext4 900 1 - Live 0x0\n", true},
		{"the module re-loads", "usb_storage 12345 0 - Live 0x0\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := kernelio.NewFakeSysctl()
			f.Files["/proc/modules"] = tc.modules
			ctx, only := restoration.Begin(context.Background())
			res, err := kernelmoduledisable.New().Rollback(ctx, f, pre)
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
