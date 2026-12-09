package restoration

import (
	"context"
	"testing"
)

// The record says only kept outputs are left when OutputsKept was marked
// and DiskNotRestored was not, in either order, and only once it is
// frozen. A step that also restored its file and left running state is
// still one whose only unrestored state on disk is the kept outputs; it is
// then not read as running state only.
//
// @spec cli-rollback-session-aware
// @ac AC-25
func TestTheRecordSaysOutputsKeptOnlyWithNothingElse(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-25", func(t *testing.T) {})
	for _, tc := range []struct {
		name          string
		marks         []func(context.Context)
		kept, running bool
	}{
		{"nothing marked", nil, false, false},
		{"outputs kept", []func(context.Context){OutputsKept}, true, false},
		{"running state, then outputs kept", []func(context.Context){RunningStateOnly, OutputsKept}, true, false},
		{"outputs kept, then running state", []func(context.Context){OutputsKept, RunningStateOnly}, true, false},
		{"outputs kept and disk not restored", []func(context.Context){OutputsKept, DiskNotRestored}, false, false},
		{"disk not restored and outputs kept", []func(context.Context){DiskNotRestored, OutputsKept}, false, false},
		{"disk not restored", []func(context.Context){DiskNotRestored}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, only := Begin(context.Background())
			for _, m := range tc.marks {
				m(ctx)
			}
			if KeptOutputsOnly(ctx) {
				t.Fatal("the record was read as kept outputs only before it was frozen")
			}
			if got := only(); got != tc.running {
				t.Errorf("running state only = %v, want %v", got, tc.running)
			}
			if got := KeptOutputsOnly(ctx); got != tc.kept {
				t.Errorf("kept outputs only = %v, want %v", got, tc.kept)
			}
		})
	}
	t.Run("no record", func(t *testing.T) {
		OutputsKept(context.Background())
		if KeptOutputsOnly(context.Background()) {
			t.Fatal("a context with no record was read as kept outputs only")
		}
	})
	t.Run("a mark after the record was frozen", func(t *testing.T) {
		ctx, only := Begin(context.Background())
		OutputsKept(ctx)
		only()
		DiskNotRestored(ctx)
		if !KeptOutputsOnly(ctx) {
			t.Fatal("a mark after the record was frozen changed it")
		}
	})
}
