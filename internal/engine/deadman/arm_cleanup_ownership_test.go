package deadman_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine/deadman"
	"github.com/Hanalyx/kensa/internal/handler"
)

type cancelAfterSchedule struct {
	*substringFakeTransport
	cancel        context.CancelFunc
	live          bool
	failCleanup   bool
	lostReply     bool
	cleanupActive bool
}

func (f *cancelAfterSchedule) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if strings.Contains(cmd, "systemd-run --unit=") {
		f.live = true
		f.cancel()
		return &api.CommandResult{}, nil
	}
	if strings.Contains(cmd, "systemctl stop") {
		f.cleanupActive = true
		if f.lostReply {
			return &api.CommandResult{ExitCode: 255}, nil
		}
		if f.failCleanup {
			return nil, errors.New("connection lost during cleanup")
		}
		f.live = false
		return &api.CommandResult{}, nil
	}
	if strings.Contains(cmd, "ActiveState") {
		if f.lostReply {
			return &api.CommandResult{ExitCode: 255}, nil
		}
		state := "inactive"
		if f.live {
			state = "active"
		}
		return &api.CommandResult{Stdout: "LoadState=loaded\nActiveState=" + state + "\nJob=\nLastTriggerUSecMonotonic=0\n"}, nil
	}
	return f.substringFakeTransport.Run(ctx, cmd)
}

// @spec engine-transaction
// @ac AC-47
// @spec deadman-timer
// @ac AC-15
func TestCanceledArmCleanupRetainsOwnership(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-47\n// @spec deadman-timer\n// @ac AC-15")
	for _, name := range []string{"confirmed", "unconfirmed", "unconfirmed-255"} {
		fail := name != "confirmed"
		t.Run(name, func(t *testing.T) {
			caller, cancel := context.WithCancel(context.Background())
			defer cancel()
			tr := &cancelAfterSchedule{substringFakeTransport: sdrHostTP(), cancel: cancel, failCleanup: name == "unconfirmed", lostReply: name == "unconfirmed-255"}
			_, _, err := deadman.New(0, handler.Default()).Arm(caller, tr, uuid.New(), realPreStates())
			if err == nil {
				t.Fatal("canceled schedule unexpectedly accepted")
			}
			if !tr.cleanupActive {
				t.Fatal("cleanup inherited canceled caller")
			}
			if !fail && tr.live {
				t.Fatal("canceled arm left live orphan")
			}
			var unsafe interface{ UnconfirmedDeadman() bool }
			unconfirmed := errors.As(err, &unsafe) && unsafe.UnconfirmedDeadman()
			if fail && !unconfirmed {
				t.Fatalf("unconfirmed cleanup lost classification: %v", err)
			}
			if !fail && unconfirmed {
				t.Fatalf("a confirmed cleanup is classified unconfirmed: %v", err)
			}
		})
	}
}
