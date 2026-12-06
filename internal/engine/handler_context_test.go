package engine

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

type traceContextKey struct{}

// @spec handler-interface
// @ac AC-20
func TestOwnedHandlerContextRetainsValues(t *testing.T) {
	t.Log("// @spec handler-interface\n// @ac AC-20")
	caller, cancel := context.WithCancel(context.WithValue(context.Background(), traceContextKey{}, 42))
	defer cancel()
	root := New().withExecution(caller, &api.Transaction{ID: uuid.New()})
	executionOf(root).limits[graceBudget] = 10 * time.Millisecond
	owned, done := admittedContext(root)
	defer done()
	cancel()
	if owned.Value(traceContextKey{}) != 42 || owned.Err() != nil {
		t.Fatalf("caller revoked owned context: value=%v error=%v", owned.Value(traceContextKey{}), owned.Err())
	}
	select {
	case <-owned.Done():
	case <-time.After(time.Second):
		t.Fatal("owned grace did not expire")
	}
	if caller.Err() == nil {
		t.Fatal("fixture caller not canceled")
	}
	for _, kind := range []budgetKind{rollbackBudget, persistBudget} {
		phase, finish := ownedPhase(root, kind)
		if phase.Err() != nil || phase.Value(traceContextKey{}) != 42 {
			t.Fatalf("phase %d inherited ended context: %v", kind, phase.Err())
		}
		finish()
	}
}
