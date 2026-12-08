package deadman_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine/deadman"
	"github.com/Hanalyx/kensa/internal/handler"
)

func unconfirmedArm(err error) bool {
	var unsafe interface{ UnconfirmedDeadman() bool }
	return errors.As(err, &unsafe) && unsafe.UnconfirmedDeadman()
}

// hookFirst puts h in front of the transport's existing hook, which models
// at(1)'s parsing.
func hookFirst(tp *substringFakeTransport, h func(string) (*api.CommandResult, bool)) {
	prev := tp.Hook
	tp.Hook = func(cmd string) (*api.CommandResult, bool) {
		if r, ok := h(cmd); ok {
			return r, true
		}
		if prev != nil {
			return prev(cmd)
		}
		return nil, false
	}
}

func ranAny(runs []string, part string) bool {
	for _, r := range runs {
		if strings.Contains(r, part) {
			return true
		}
	}
	return false
}

// at(1) refusing outright, with an exit from 1 to 254 and no job ID, queued
// nothing, so the systemd-run timer alone arms the transaction.
//
// @spec deadman-timer
// @ac AC-15
func TestAtRefusingOutrightArmsTheSystemdTimerAlone(t *testing.T) {
	t.Log("// @spec deadman-timer\n// @ac AC-15")
	tp := bothSchedulersTP()
	hookFirst(tp, func(cmd string) (*api.CommandResult, bool) {
		if strings.Contains(cmd, "| at now +") {
			return &api.CommandResult{ExitCode: 1, Stderr: "You do not have permission to use at."}, true
		}
		return nil, false
	})
	a := deadman.New(120*time.Second, handler.Default())
	txn := uuid.New()
	if _, _, err := a.Arm(context.Background(), tp, txn, realPreStates()); err != nil {
		t.Fatalf("at refused outright and the arm failed: %v", err)
	}
	if !ranAny(tp.Runs, "systemd-run --unit=") {
		t.Fatal("the systemd-run timer was not armed")
	}
	if err := a.Cancel(context.Background(), tp, txn); err != nil {
		t.Fatalf("cancel of the systemd-run timer alone: %v", err)
	}
	if ranAny(tp.Runs, "atrm") {
		t.Error("the cancel removed an at job the arm never recorded")
	}
}

// A command that gets no answer while the arm sets its timers is not a
// scheduler's refusal: the arm is refused, and any timer it set is removed,
// rather than going on with one timer and not saying so.
//
// @spec deadman-timer
// @ac AC-15
func TestAnArmThatLosesATimerToNoAnswerIsRefused(t *testing.T) {
	t.Log("// @spec deadman-timer\n// @ac AC-15")
	for _, c := range []struct {
		name  string
		setup func(*substringFakeTransport)
		// written: the arm wrote to the host before it was refused.
		written bool
	}{
		{"the at probe gets a transport error", func(tp *substringFakeTransport) { tp.ErrorOn = "command -v at" }, false},
		{"the at probe gets exit 255", func(tp *substringFakeTransport) {
			hookFirst(tp, func(cmd string) (*api.CommandResult, bool) {
				if strings.Contains(cmd, "command -v at") {
					return &api.CommandResult{ExitCode: 255}, true
				}
				return nil, false
			})
		}, false},
		{"the systemd-run probe gets a transport error", func(tp *substringFakeTransport) { tp.ErrorOn = "command -v systemd-run" }, false},
		{"the timer check after systemd-run gets no answer", func(tp *substringFakeTransport) {
			first := true
			hookFirst(tp, func(cmd string) (*api.CommandResult, bool) {
				if strings.Contains(cmd, "systemctl show -p LoadState --value") && first {
					first = false
					return &api.CommandResult{ExitCode: 255}, true
				}
				return nil, false
			})
		}, true},
		{"the atq check after at gets no answer", func(tp *substringFakeTransport) {
			first := true
			hookFirst(tp, func(cmd string) (*api.CommandResult, bool) {
				if strings.HasPrefix(cmd, "atq") && first {
					first = false
					return &api.CommandResult{ExitCode: 255}, true
				}
				return nil, false
			})
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			tp := bothSchedulersTP()
			c.setup(tp)
			_, _, err := deadman.New(120*time.Second, handler.Default()).Arm(context.Background(), tp, uuid.New(), realPreStates())
			if err == nil {
				t.Fatalf("the arm went on without the timer it lost; runs: %q", tp.Runs)
			}
			if unconfirmedArm(err) {
				t.Fatalf("a confirmed removal is classified unconfirmed: %v", err)
			}
			if errors.Is(err, api.ErrSchedulerUnavailable) {
				t.Fatalf("a lost answer reads as no scheduler: %v", err)
			}
			if wrote := ranAny(tp.Runs, "printf '%s'"); wrote != c.written {
				t.Errorf("the arm wrote its script = %v, want %v", wrote, c.written)
			}
			if c.written {
				if ranAny(tp.Runs, "systemd-run --unit=") && !ranAny(tp.Runs, "systemctl stop") {
					t.Error("the systemd-run timer the arm set was not stopped")
				}
				if !ranAny(tp.Runs, "rm -f") {
					t.Error("the arm's script was not removed")
				}
			}
		})
	}
}

// at(1) printing a job line in a reply whose session exits 255, or below
// zero, does not confirm the submission: the job may be queued, so the arm
// is unconfirmed and the at leg is kept under its job number. It is never
// read as a refusal that leaves the systemd timer alone.
//
// @spec deadman-timer
// @ac AC-15
func TestAnAtJobLineWithALostExitIsUnconfirmed(t *testing.T) {
	t.Log("// @spec deadman-timer\n// @ac AC-15")
	for _, code := range []int{255, -1} {
		t.Run(fmt.Sprintf("exit %d", code), func(t *testing.T) {
			tp := bothSchedulersTP()
			hookFirst(tp, func(cmd string) (*api.CommandResult, bool) {
				if strings.Contains(cmd, "| at now +") {
					return &api.CommandResult{ExitCode: code, Stdout: "job 5 at Mon Dec  7 10:00:00 2026\n"}, true
				}
				return nil, false
			})
			a := deadman.New(120*time.Second, handler.Default())
			txn := uuid.New()
			_, _, err := a.Arm(context.Background(), tp, txn, realPreStates())
			if !unconfirmedArm(err) {
				t.Fatalf("a job line with exit %d armed or refused cleanly: %v; runs: %q", code, err, tp.Runs)
			}
			state, known := a.DeadmanState(txn)
			kept := false
			for _, leg := range state.Legs {
				kept = kept || (leg.Scheduler == "at" && leg.JobID == "5")
			}
			if !known || !kept {
				t.Fatalf("the at leg was not kept: known=%v %+v", known, state)
			}
		})
	}
}
