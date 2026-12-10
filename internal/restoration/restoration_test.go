package restoration

import (
	"context"
	"testing"
)

// The record is read as running state only when RunningStateOnly was
// marked and DiskNotRestored was not, in either order; nothing marked, a
// mark outside any record, and a mark after the record was read all leave
// it false.
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestTheRecordSaysRunningStateOnlyOnlyWhenNothingWasKept(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	for _, tc := range []struct {
		name  string
		marks []func(context.Context)
		want  bool
	}{
		{"nothing marked", nil, false},
		{"running state only", []func(context.Context){RunningStateOnly}, true},
		{"disk not restored", []func(context.Context){DiskNotRestored}, false},
		{"running, then kept", []func(context.Context){RunningStateOnly, DiskNotRestored}, false},
		{"kept, then running", []func(context.Context){DiskNotRestored, RunningStateOnly}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, only := Begin(context.Background())
			for _, m := range tc.marks {
				m(ctx)
			}
			if got := only(); got != tc.want {
				t.Fatalf("running state only = %v, want %v", got, tc.want)
			}
		})
	}
	t.Run("a mark outside any record", func(t *testing.T) {
		RunningStateOnly(context.Background())
		DiskNotRestored(context.Background())
	})
	t.Run("a mark after the record was read", func(t *testing.T) {
		ctx, only := Begin(context.Background())
		if only() {
			t.Fatal("an empty record read as running state only")
		}
		RunningStateOnly(ctx)
		if only() {
			t.Fatal("a mark after the record was read changed it")
		}
	})
	t.Run("an inner record does not mark the outer one", func(t *testing.T) {
		outer, outerOnly := Begin(context.Background())
		inner, innerOnly := Begin(outer)
		RunningStateOnly(inner)
		if !innerOnly() || outerOnly() {
			t.Fatal("a mark reached past its own record")
		}
	})
}
