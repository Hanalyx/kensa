package completion

import (
	"context"
	"errors"
	"testing"
)

// Calls counts each call that started, acknowledged or unknown, and each
// call refused before it was sent. Outside a rollback or compensation, a
// refusal is unknown and counts as started. A context with no observation
// is not observed.
//
// @spec engine-transaction
// @ac AC-58
func TestCallsCountsWhatStartedAndWhatWasRefused(t *testing.T) {
	t.Run("engine-transaction/AC-58", func(t *testing.T) {})
	refusal := errors.New("transport is closed")
	ctx, finish := Begin(ForRestoration(context.Background()))
	Acknowledge(ctx)
	Unknown(ctx, errors.New("lost SSH completion"))
	NotSent(ctx, refusal)
	_, _ = finish()
	if started, refused, observed := Calls(ctx); started != 2 || refused != 1 || !observed {
		t.Errorf("rollback: started %d, refused %d, observed %v; want 2, 1, true", started, refused, observed)
	}
	ctx, finish = Begin(context.Background())
	NotSent(ctx, refusal)
	if _, err := finish(); !errors.Is(err, refusal) {
		t.Errorf("a refusal outside a rollback latched %v, want it unknown", err)
	}
	if started, refused, observed := Calls(ctx); started != 1 || refused != 0 || !observed {
		t.Errorf("apply: started %d, refused %d, observed %v; want 1, 0, true", started, refused, observed)
	}
	if _, _, observed := Calls(context.Background()); observed {
		t.Error("a context with no observation reads observed")
	}
}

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
