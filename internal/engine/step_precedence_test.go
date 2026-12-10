package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
)

// precedenceInput is one combination given to the step classifier.
type precedenceInput struct {
	lost           bool // the owned completion limit ran out (rule (1))
	err            error
	unacknowledged bool
	classified     bool
	calls          []string // "ack", "refused" or "unknown", in order
	result         *api.RollbackResult
}

// byTheRules is engine-transaction C-25's numbered list, read as written:
// the first rule that holds decides the class and the result.
func byTheRules(in precedenceInput) (rollbackoutcome.Class, api.RollbackResult) {
	const (
		notAcknowledged = "restoration completion was not acknowledged"
		noResult        = "the rollback handler returned no result and no error"
		note            = "a command of this rollback was refused before it was sent"
	)
	// A transport that does not observe its calls records none of them.
	started, refused, answerLost := 0, 0, in.lost
	if in.classified {
		for _, c := range in.calls {
			switch c {
			case "ack":
				started++
			case "unknown":
				started++
				answerLost = true
			case "refused":
				refused++
			}
		}
	}
	noneStarted := in.classified && started == 0

	// (1) A call of it lost its answer.
	if answerLost {
		detail := notAcknowledged
		if in.err != nil {
			detail = in.err.Error()
		}
		return rollbackoutcome.Unknown, api.RollbackResult{Detail: detail}
	}
	// (2) The handler returned an error.
	if in.err != nil {
		r := api.RollbackResult{Detail: in.err.Error()}
		if noneStarted {
			return rollbackoutcome.NotSent, r
		}
		if !in.classified {
			return rollbackoutcome.Unknown, r
		}
		return rollbackoutcome.Failed, r
	}
	// (3) An unacknowledged compensation of a failed Apply.
	if in.unacknowledged {
		r := api.RollbackResult{Detail: notAcknowledged}
		if noneStarted {
			return rollbackoutcome.NotSent, r
		}
		return rollbackoutcome.Unknown, r
	}
	// (4) No result and no error.
	if in.result == nil {
		return rollbackoutcome.Failed, api.RollbackResult{Detail: noResult}
	}
	reported := *in.result
	// (5) A call of it was refused before it was sent.
	if refused > 0 {
		r := reported
		r.Success, r.PartialRestore = false, false
		restoration := reported.Success || reported.PartialRestore
		switch {
		case restoration && reported.Detail != "":
			r.Detail = "the handler reported: " + reported.Detail + "; " + note + ", so that report is not confirmed"
		case restoration:
			r.Detail = note + ", so the handler's report of a restoration is not confirmed"
		case reported.Detail != "":
			r.Detail = reported.Detail + "; " + note
		default:
			r.Detail = note
		}
		if started == 0 {
			return rollbackoutcome.NotSent, r
		}
		return rollbackoutcome.Failed, r
	}
	// (6) to (9).
	switch {
	case reported.PartialRestore:
		return rollbackoutcome.Partial, reported
	case reported.Success:
		return rollbackoutcome.Restored, reported
	case noneStarted:
		return rollbackoutcome.NotSent, reported
	}
	return rollbackoutcome.Failed, reported
}

// classify gives in to classifyStep as rollbackSteps does: a transport
// that observes its calls opens a restoring observation, the handler's
// calls are recorded in it, and a call that lost its answer, or the owned
// completion limit running out, is the unknown flag.
func classify(in precedenceInput) (*api.RollbackResult, rollbackoutcome.Class) {
	ctx := context.Background()
	var finish func() (bool, error)
	if in.classified {
		ctx, finish = completion.Begin(completion.ForRestoration(ctx))
	}
	for _, c := range in.calls {
		switch c {
		case "ack":
			completion.Acknowledge(ctx)
		case "unknown":
			completion.Unknown(ctx, errors.New("connection lost"))
		case "refused":
			completion.NotSent(ctx, errors.New("ssh: transport is closed"))
		}
	}
	unknown := in.lost
	if finish != nil {
		if _, problem := finish(); problem != nil {
			unknown = true
		}
	}
	obs := &observedCall{}
	obs.set(ctx)
	var rr *api.RollbackResult
	if in.result != nil {
		copied := *in.result
		rr = &copied
	}
	return classifyStep(rr, in.err, unknown, in.unacknowledged, in.classified, obs)
}

// Every combination of the owned completion limit running out, an error, an unacknowledged
// compensation, a transport that observes its calls or not, the handler's
// calls and its result reads the class and result of the first of C-25's
// numbered rules that holds.
//
// @spec engine-transaction
// @ac AC-58
func TestEachCombinationIsClassedByTheFirstRuleThatHolds(t *testing.T) {
	t.Run("engine-transaction/AC-58", func(t *testing.T) {})
	results := []struct {
		name string
		rr   *api.RollbackResult
	}{
		{"none", nil},
		{"success", &api.RollbackResult{Success: true}},
		{"success with a detail", &api.RollbackResult{Success: true, Detail: "restored"}},
		{"partial", &api.RollbackResult{PartialRestore: true}},
		{"partial with a detail", &api.RollbackResult{PartialRestore: true, Detail: "running value not set"}},
		{"success and partial", &api.RollbackResult{Success: true, PartialRestore: true, Detail: "both"}},
		{"failure with a detail", &api.RollbackResult{Detail: "restore exited 1"}},
	}
	callSets := [][]string{nil, {"ack"}, {"refused"}, {"ack", "refused"}, {"refused", "ack"}, {"unknown", "refused"}, {"refused", "unknown"}}
	boom := errors.New("handler: restore failed")
	n, seen := 0, map[rollbackoutcome.Class]int{}
	for _, lost := range []bool{false, true} {
		for _, err := range []error{nil, boom} {
			for _, unack := range []bool{false, true} {
				for _, classified := range []bool{false, true} {
					for _, calls := range callSets {
						for _, res := range results {
							in := precedenceInput{lost: lost, err: err, unacknowledged: unack, classified: classified, calls: calls, result: res.rr}
							name := fmt.Sprintf("lost=%v err=%v unacknowledged=%v observed=%v calls=[%s] result=%s",
								lost, err != nil, unack, classified, strings.Join(calls, ","), res.name)
							wantClass, want := byTheRules(in)
							got, class := classify(in)
							n++
							seen[wantClass]++
							if class != wantClass || got.Success != want.Success || got.PartialRestore != want.PartialRestore || got.Detail != want.Detail {
								t.Errorf("%s:\n got  %s success=%v partial=%v detail=%q\n want %s success=%v partial=%v detail=%q",
									name, class, got.Success, got.PartialRestore, got.Detail, wantClass, want.Success, want.PartialRestore, want.Detail)
							}
						}
					}
				}
			}
		}
	}
	if n != 784 {
		t.Errorf("%d combinations, want 784", n)
	}
	for _, c := range []rollbackoutcome.Class{rollbackoutcome.Unknown, rollbackoutcome.NotSent, rollbackoutcome.Failed, rollbackoutcome.Partial, rollbackoutcome.Restored} {
		if seen[c] == 0 {
			t.Errorf("no combination reads %s", c)
		}
	}
	t.Logf("%d combinations; by class: %v", n, seen)
}

// A handler still running when the owned completion limit runs out is
// completion unknown by rule (1), with the detail "owned operation ended
// before completion: " and the reason, whatever its calls were.
//
// @spec engine-transaction
// @ac AC-58
func TestAnExpiredOwnedLimitIsUnknownWithItsDetail(t *testing.T) {
	t.Run("engine-transaction/AC-58", func(t *testing.T) {})
	for _, classified := range []bool{false, true} {
		t.Run(fmt.Sprintf("observed=%v", classified), func(t *testing.T) {
			owned, cancel := context.WithTimeout(completion.ForRestoration(context.Background()), 20*time.Millisecond)
			defer cancel()
			var source completionSource
			if classified {
				source = observing{NewFakeTransport()}
			}
			release := make(chan struct{})
			defer close(release)
			obs := &observedCall{}
			rr, ack, unknown, err := invoke(owned, source, nil, func(call context.Context) (*api.RollbackResult, error) {
				obs.set(call)
				completion.Acknowledge(call)
				<-release
				return &api.RollbackResult{Success: true}, nil
			})
			if rr != nil || ack || !unknown {
				t.Fatalf("invoke: result %+v, ack %v, unknown %v; want no result, no ack, unknown", rr, ack, unknown)
			}
			got, class := classifyStep(rr, err, unknown, false, classified, obs)
			want := "owned operation ended before completion: " + context.DeadlineExceeded.Error()
			if class != rollbackoutcome.Unknown || got.Success || got.PartialRestore || got.Detail != want {
				t.Errorf("got %s success=%v partial=%v detail=%q, want %s with detail %q", class, got.Success, got.PartialRestore, got.Detail, rollbackoutcome.Unknown, want)
			}
		})
	}
}
