package completion

import (
	"context"
	"errors"
	"testing"
)

// @spec engine-transaction
// @ac AC-29
func TestCompletionLatchAndScopeIsolation(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-29")
	sentinel := errors.New("lost SSH completion")
	calls := 0
	ctx, finish := Begin(WithUnknownHandler(context.Background(), func(err error) {
		calls++
		if !errors.Is(err, sentinel) {
			t.Fatalf("lost cause: %v", err)
		}
	}))
	Acknowledge(ctx)
	Unknown(ctx, sentinel)
	Acknowledge(ctx)
	Unknown(ctx, sentinel)
	ack, err := finish()
	if !ack || !errors.Is(err, sentinel) || calls != 1 {
		t.Fatalf("latch ack=%v error=%v hooks=%d", ack, err, calls)
	}
	// Observation after freeze cannot change a returned verdict or call its hook.
	Unknown(ctx, errors.New("late"))
	if calls != 1 {
		t.Fatal("late hook ran")
	}
	clean, cleanFinish := Begin(context.Background())
	Acknowledge(clean)
	ack, err = cleanFinish()
	if !ack || err != nil {
		t.Fatalf("scope contaminated: %v %v", ack, err)
	}
}
