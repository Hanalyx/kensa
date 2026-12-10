package api

import (
	"errors"
	"fmt"
	"testing"
)

// A *HostHeldError a caller holds, or wraps in its own error, still
// matches ErrHostHeld and reads back with errors.As; its text is the
// refusal's.
//
// @spec pkg-held-host-integration
// @ac AC-09
func TestAHostHeldErrorMatchesErrHostHeld(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-09")
	held := &HostHeldError{Kind: HoldUnfinished, Detail: "the host has an unfinished transaction"}
	wrapped := fmt.Errorf("scheduling web1: %w", held)
	for _, err := range []error{held, wrapped} {
		if !errors.Is(err, ErrHostHeld) {
			t.Fatalf("errors.Is(%v, ErrHostHeld) is false", err)
		}
		var got *HostHeldError
		if !errors.As(err, &got) || got != held {
			t.Fatalf("errors.As(%v) = %v", err, got)
		}
	}
	if held.Error() != held.Detail {
		t.Fatalf("Error() = %q, want the refusal text %q", held.Error(), held.Detail)
	}
	if errors.Is(errors.New("the host has an unfinished transaction"), ErrHostHeld) {
		t.Fatal("an error with the same text matches ErrHostHeld")
	}
}
