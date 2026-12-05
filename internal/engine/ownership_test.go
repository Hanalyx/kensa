package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// @spec engine-transaction
// @ac AC-36
func TestOwnedApplyHasNoNewDeadline(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-36")
	caller, cancel := context.WithCancel(context.Background())
	defer cancel()
	e := New()
	root := e.withExecution(caller, &api.Transaction{ID: uuid.New()})
	x := executionOf(root)
	x.limits[graceBudget] = time.Millisecond
	owned, done := admittedContext(root)
	defer done()
	if deadline, ok := owned.Deadline(); ok {
		t.Fatalf("new deadline=%v", deadline)
	}
	timer := time.NewTimer(5 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-owned.Done():
		t.Fatal("uncanceled Apply lost ownership")
	case <-timer.C:
	}
	cancel()
	select {
	case <-owned.Done():
	case <-time.After(time.Second):
		t.Fatal("cancellation never ended grace")
	}
	if !errors.Is(owned.Err(), context.Canceled) {
		t.Fatal(owned.Err())
	}
}

// @spec engine-transaction
// @ac AC-38
func TestOwnedBudgetsFitRemainingFireWindow(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-38")
	for _, window := range []time.Duration{120 * time.Second, 60 * time.Second, 5 * time.Second} {
		t.Run(window.String(), func(t *testing.T) {
			caller, cancel := context.WithCancel(context.Background())
			defer cancel()
			ctx := New().withExecution(caller, &api.Transaction{ID: uuid.New()})
			x := executionOf(ctx)
			cancel()
			x.firesAt = time.Now().Add(window)
			original := x.firesAt
			x.rollbackLeft = 2
			duration := x.budget(rollbackBudget)
			if x.firesAt != original || x.issues != nil {
				t.Fatalf("timer extended or diagnostic promoted to Error: fire=%v issue=%v", x.firesAt, x.issues)
			}
			if duration < 0 || duration > 30*time.Second {
				t.Fatalf("invalid per-step duration %s", duration)
			}
			if window == 120*time.Second && x.shortfall {
				t.Fatal("default canceled path should fit")
			}
			if window == 5*time.Second && !x.shortfall {
				t.Fatal("shortfall diagnostic not recorded")
			}
			owned, done := compensationContext(ctx)
			defer done()
			if _, bounded := owned.Deadline(); !bounded {
				t.Fatal("canceled inverse has no bound")
			}
		})
	}
}

// @spec engine-transaction
// @ac AC-33
// @ac AC-37
func TestOwnedCompensationIgnoresCallerDeadline(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-33\n// @ac AC-37")
	caller, cancel := context.WithCancel(context.Background())
	cancel()
	ctx := New().withExecution(caller, &api.Transaction{ID: uuid.New()})
	for kind := rollbackBudget; kind <= cleanupBudget; kind++ {
		owned, done := ownedPhase(ctx, kind)
		if owned.Err() != nil {
			t.Fatalf("phase %d inherited canceled caller: %v", kind, owned.Err())
		}
		if _, ok := owned.Deadline(); !ok {
			t.Fatalf("phase %d has no bound", kind)
		}
		done()
	}
}
