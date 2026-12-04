package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/store"
)

type executionKey struct{}
type budgetKind uint8

const (
	graceBudget budgetKind = iota
	rollbackBudget
	recaptureBudget
	persistBudget
	cancelBudget
	cleanupBudget
)

var ownedBudgets = [...]time.Duration{
	10 * time.Second, 30 * time.Second, 30 * time.Second,
	10 * time.Second, 5 * time.Second, 5 * time.Second,
}

const deadmanMargin = 10 * time.Second

type completionSource interface {
	BeginTransactionCall(context.Context) (context.Context, func() (bool, error))
}

type resolutionStore interface {
	PersistOutcome(context.Context, *api.TransactionResult, store.Resolution) error
	LoadResolution(context.Context, uuid.UUID) (*store.Resolution, error)
	MarkQuiescenceUnknown(context.Context, uuid.UUID, store.Resolution) error
	AcknowledgeQuiescence(context.Context, uuid.UUID, string) error
}

type attemptedStep struct {
	result     api.StepResult
	classified bool
	ack        bool
	qualified  bool
	unknown    bool
	restored   bool
	detection  sync.Once
}

type execution struct {
	mu          sync.Mutex
	caller      context.Context
	txn         *api.Transaction
	engine      *Engine
	steps       map[int]*attemptedStep
	issues      error
	applyErrors error
	firesAt     time.Time
	spent       [6]time.Duration
	limits      [6]time.Duration
	shortfall   bool
	manual      bool
	recovery    bool
	residual    api.TransactionStatus
}

func (e *Engine) withExecution(ctx context.Context, txn *api.Transaction) context.Context {
	x := &execution{caller: ctx, txn: txn, engine: e, steps: make(map[int]*attemptedStep), limits: ownedBudgets}
	return context.WithValue(ctx, executionKey{}, x)
}

func executionOf(ctx context.Context) *execution {
	x, _ := ctx.Value(executionKey{}).(*execution)
	return x
}

func (x *execution) issue(err error) {
	if err != nil {
		x.mu.Lock()
		x.issues = errors.Join(x.issues, err)
		x.mu.Unlock()
	}
}

func (x *execution) budget(kind budgetKind) time.Duration {
	x.mu.Lock()
	defer x.mu.Unlock()
	var remaining [6]time.Duration
	var total time.Duration
	for i, configured := range x.limits {
		remaining[i] = max(0, configured-x.spent[i])
		total += remaining[i]
	}
	if x.firesAt.IsZero() {
		return remaining[kind]
	}
	window := max(0, time.Until(x.firesAt))
	required := total + deadmanMargin
	if window >= required || total == 0 {
		return remaining[kind]
	}
	if !x.shortfall {
		x.issues = errors.Join(x.issues, fmt.Errorf("deadman budget shortfall: required %s, remaining %s", required, window))
		x.shortfall = true
	}
	available := window
	if window > deadmanMargin {
		available -= deadmanMargin
	}
	return time.Duration(float64(remaining[kind]) * float64(available) / float64(total))
}

func ownedPhase(ctx context.Context, kind budgetKind) (context.Context, func()) {
	x := executionOf(ctx)
	duration := ownedBudgets[kind]
	if x != nil {
		duration = x.budget(kind)
	}
	start := time.Now()
	owned, cancel := context.WithTimeout(context.WithoutCancel(ctx), duration)
	return owned, func() {
		cancel()
		if x != nil {
			x.mu.Lock()
			x.spent[kind] += time.Since(start)
			x.mu.Unlock()
		}
	}
}

func (e *Engine) completionSource(transport api.Transport) completionSource {
	if e.agentClient != nil {
		source, _ := e.agentClient.(completionSource)
		return source
	}
	source, _ := transport.(completionSource)
	return source
}

// admittedContext has no new deadline while the caller remains active.
// A caller cancellation starts grace; it never directly cancels the work.
func admittedContext(ctx context.Context) (context.Context, func()) {
	x := executionOf(ctx)
	caller := ctx
	if x != nil {
		caller = x.caller
	}
	owned, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-done:
			return
		case <-caller.Done():
		}
		grace := ownedBudgets[graceBudget]
		if x != nil {
			grace = x.budget(graceBudget)
		}
		start := time.Now()
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-timer.C:
			cancel()
		case <-done:
		}
		if x != nil {
			x.mu.Lock()
			x.spent[graceBudget] += time.Since(start)
			x.mu.Unlock()
		}
	}()
	return owned, func() {
		close(done)
		cancel()
		<-stopped
	}
}

type invocationResult[T any] struct {
	value T
	err   error
}

// invoke waits for completion or the owned limit. A noncooperating custom
// implementation can outlive the limit; that is unknown, never restoration
// proof. The buffered result lets its late return finish without blocking.
func invoke[T any](ctx context.Context, source completionSource, unknown func(error), f func(context.Context) (T, error)) (T, bool, bool, error) {
	classified := source != nil
	var finish func() (bool, error)
	if unknown != nil {
		ctx = completion.WithUnknownHandler(ctx, unknown)
	}
	if classified {
		ctx, finish = source.BeginTransactionCall(ctx)
	}
	replies := make(chan invocationResult[T], 1)
	go func() {
		value, err := f(ctx)
		replies <- invocationResult[T]{value: value, err: err}
	}()
	var value T
	var err error
	select {
	case reply := <-replies:
		value, err = reply.value, reply.err
	case <-ctx.Done():
		err = fmt.Errorf("owned operation ended before completion: %w", ctx.Err())
	}
	ack := false
	var problem error
	if finish != nil {
		ack, problem = finish()
	}
	if ctx.Err() != nil {
		problem = errors.Join(problem, fmt.Errorf("owned completion limit: %w", ctx.Err()))
	}
	if problem != nil && unknown != nil {
		unknown(problem)
	}
	return value, classified && ack && problem == nil, problem != nil, err
}

func (x *execution) detect(index int, problem error) {
	x.mu.Lock()
	step := x.steps[index]
	x.mu.Unlock()
	if step == nil {
		x.issue(problem)
		return
	}
	step.detection.Do(func() {
		x.mu.Lock()
		step.unknown = true
		x.issues = errors.Join(x.issues, fmt.Errorf("step %d: quiescence unknown: %w", index, problem))
		manual := x.manual
		x.mu.Unlock()
		if rs, ok := x.engine.store.(resolutionStore); ok && !manual {
			ctx := context.WithValue(context.WithoutCancel(x.caller), executionKey{}, x)
			pc, done := ownedPhase(ctx, persistBudget)
			defer done()
			r := x.resolution()
			x.issue(rs.MarkQuiescenceUnknown(pc, x.txn.ID, r))
		}
	})
}
