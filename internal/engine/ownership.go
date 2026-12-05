package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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

type retainedDeadmanStore interface {
	RetainedDeadman(context.Context, string, time.Time) (*store.RetainedDeadman, error)
}

func (e *Engine) retainedDeadmanRefusal(ctx context.Context, host string) error {
	rs, ok := e.store.(retainedDeadmanStore)
	if !ok {
		return nil
	}
	retained, err := rs.RetainedDeadman(ctx, host, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("check retained deadman for host %q: %w", host, err)
	}
	if retained == nil {
		return nil
	}
	return fmt.Errorf("host %q has retained deadman timer for transaction %s until %s; wait for it to fire or explicitly acknowledge quiescence before starting new work",
		host, retained.TransactionID, retained.FiresAt.Format(time.RFC3339Nano))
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
	mu           sync.Mutex
	caller       context.Context
	txn          *api.Transaction
	engine       *Engine
	steps        map[int]*attemptedStep
	issues       error
	applyErrors  error
	firesAt      time.Time
	limits       [6]time.Duration
	shortfall    bool
	rollbackLeft int
	timerUnsafe  bool
	timerPending []int
	recovery     bool
	residual     api.TransactionStatus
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

// budget reserves only work still reachable before this timer can be
// canceled. Once Cancel succeeds there is no timer window to allocate.
func (x *execution) budget(kind budgetKind) time.Duration {
	x.mu.Lock()
	defer x.mu.Unlock()
	duration := x.limits[kind]
	if x.firesAt.IsZero() || kind == persistBudget || kind == cleanupBudget {
		return duration
	}
	reserve := time.Duration(0)
	switch kind {
	case graceBudget:
		count := len(x.steps)
		reserve = time.Duration(count)*x.limits[rollbackBudget] + x.limits[cancelBudget]
	case rollbackBudget:
		reserve = time.Duration(max(0, x.rollbackLeft-1))*x.limits[rollbackBudget] + x.limits[cancelBudget]
	case cancelBudget:
		// Successful cancellation makes later phases independent of fire.
	case recaptureBudget:
		reserve = x.limits[persistBudget] + x.limits[cleanupBudget]
	case persistBudget:
		reserve = x.limits[cleanupBudget]
	}
	window := max(0, time.Until(x.firesAt))
	available := max(0, window-deadmanMargin-reserve)
	if available >= duration {
		return duration
	}
	if x.caller.Err() == nil {
		return duration
	}
	if !x.shortfall {
		slog.Warn("deadman budget shortfall", "phase", kind.String(), "required", duration+reserve+deadmanMargin, "remaining", window)
		x.shortfall = true
	}
	return min(duration, available)
}

// ownedPhase preserves base timing until cancellation for phases base did not
// time out. Audit recapture stays detached from caller cancellation, but after
// cancellation its timeout can be clamped to the remaining deadman window.
func ownedPhase(ctx context.Context, kind budgetKind) (context.Context, func()) {
	if kind != recaptureBudget {
		return boundedAfterCancel(ctx, kind)
	}
	duration := ownedBudgets[kind]
	if x := executionOf(ctx); x != nil && x.caller.Err() != nil {
		duration = x.budget(kind)
	}
	return context.WithTimeout(context.WithoutCancel(ctx), duration)
}
func compensationContext(ctx context.Context) (context.Context, func()) {
	return boundedAfterCancel(ctx, rollbackBudget)
}
func boundedAfterCancel(ctx context.Context, kind budgetKind) (context.Context, func()) {
	x := executionOf(ctx)
	caller := ctx
	budget := func() time.Duration {
		if x != nil {
			return x.budget(kind)
		}
		return ownedBudgets[kind]
	}
	if x != nil {
		caller = x.caller
		_ = x.budget(kind)
	}
	if caller.Err() != nil {
		return context.WithTimeout(context.WithoutCancel(ctx), budget())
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
		timer := time.NewTimer(budget())
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			cancel()
		}
	}()
	return owned, func() { close(done); cancel(); <-stopped }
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
	return boundedAfterCancel(ctx, graceBudget)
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

// safetyContext protects detected uncertainty independently of the fire window.
// A timer cannot revoke the controller's local safety-record write.
func safetyContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), ownedBudgets[persistBudget])
}
func (kind budgetKind) String() string {
	switch kind {
	case graceBudget:
		return "completion-grace"
	case rollbackBudget:
		return "restoration"
	case recaptureBudget:
		return "recapture"
	case persistBudget:
		return "recording"
	case cancelBudget:
		return "timer-cancel"
	case cleanupBudget:
		return "journal-cleanup"
	default:
		return "unknown"
	}
}
func (x *execution) retainTimer(pre []api.PreState, reason error) {
	x.mu.Lock()
	x.timerUnsafe = true
	for _, ps := range pre {
		if ps.Capturable {
			x.timerPending = append(x.timerPending, ps.StepIndex)
		}
	}
	x.mu.Unlock()
	x.issue(reason)
	if rs, ok := x.engine.store.(resolutionStore); ok {
		ctx, done := safetyContext(x.caller)
		defer done()
		x.issue(rs.MarkQuiescenceUnknown(ctx, x.txn.ID, x.resolution()))
	}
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
		x.mu.Unlock()
		if rs, ok := x.engine.store.(resolutionStore); ok {
			ctx := context.WithValue(context.WithoutCancel(x.caller), executionKey{}, x)
			pc, done := safetyContext(ctx)
			defer done()
			r := x.resolution()
			x.issue(rs.MarkQuiescenceUnknown(pc, x.txn.ID, r))
		}
	})
}
