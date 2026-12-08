package engine_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/store"
)

// RouteStoreFault adds the permanent route once to an error whose cause is
// a stored value that cannot be decoded, and leaves any other error as it
// is.
//
// @spec recovery-replay
// @ac AC-32
func TestRouteStoreFaultAddsThePermanentRouteOnce(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-32")
	undecodable := fmt.Errorf("load open journal entries: %w", store.ErrUndecodable)
	once := engine.RouteStoreFault(undecodable)
	if !errors.Is(once, store.ErrUndecodable) || !strings.Contains(once.Error(), "restore the host by hand") || !strings.Contains(once.Error(), "may still be armed") {
		t.Fatalf("the route was not added: %v", once)
	}
	if twice := engine.RouteStoreFault(once); twice.Error() != once.Error() {
		t.Fatalf("the route was added twice: %v", twice)
	}
	other := errors.New("connect: refused")
	if got := engine.RouteStoreFault(other); got != other {
		t.Fatalf("another error was changed: %v", got)
	}
	if engine.RouteStoreFault(nil) != nil {
		t.Fatal("nil was changed")
	}
}
