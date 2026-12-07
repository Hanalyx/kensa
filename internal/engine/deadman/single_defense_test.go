package deadman_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine/deadman"
	"github.com/Hanalyx/kensa/internal/handler"
)

const cleanUnit = "LoadState=not-found\nActiveState=inactive\nJob=\n"

// armFor arms a transaction on tp and returns the armer and transaction.
func armFor(t *testing.T, tp *substringFakeTransport) (*deadman.Armer, uuid.UUID) {
	t.Helper()
	a := deadman.New(120*time.Second, handler.Default())
	txn := uuid.New()
	if _, _, err := a.Arm(context.Background(), tp, txn, realPreStates()); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	return a, txn
}

// Each case is caught by exactly one of the cancel's defenses: the others
// all report a clean cancel. Removing the defense named makes that cancel
// read as clean.
//
// @spec deadman-timer
// @ac AC-15
func TestEachCancelDefenseCatchesItsCaseAlone(t *testing.T) {
	t.Log("// @spec deadman-timer\n// @ac AC-15")
	t.Run("the fired marker appears after the timer is stopped", func(t *testing.T) {
		tp := sdrHostTP()
		a, txn := armFor(t, tp)
		stopped := false
		hookFirst(tp, func(cmd string) (*api.CommandResult, bool) {
			switch {
			case strings.Contains(cmd, "systemctl stop"):
				stopped = true
				return &api.CommandResult{}, true
			case strings.Contains(cmd, "test -e") && strings.Contains(cmd, ".fired"):
				if stopped {
					return &api.CommandResult{Stdout: "__FIRED__"}, true
				}
				return &api.CommandResult{}, true
			case strings.Contains(cmd, "systemctl show -p LoadState -p ActiveState"):
				return &api.CommandResult{Stdout: cleanUnit}, true
			}
			return nil, false
		})
		err := a.Cancel(context.Background(), tp, txn)
		if err == nil || !strings.Contains(err.Error(), "fired during cancel") {
			t.Fatalf("a timer that fired during the stop was canceled clean: %v", err)
		}
	})
	t.Run("atrm warns that the job is running", func(t *testing.T) {
		tp := atHostTP()
		a, txn := armFor(t, tp)
		hookFirst(tp, func(cmd string) (*api.CommandResult, bool) {
			switch {
			case strings.HasPrefix(cmd, "atrm"):
				return &api.CommandResult{Stderr: "Warning: deleting running job"}, true
			case strings.HasPrefix(cmd, "atq"):
				return &api.CommandResult{}, true
			case strings.Contains(cmd, "test -e") && strings.Contains(cmd, ".fired"):
				return &api.CommandResult{}, true
			}
			return nil, false
		})
		err := a.Cancel(context.Background(), tp, txn)
		if err == nil || !strings.Contains(err.Error(), "already running") {
			t.Fatalf("a running at job was canceled clean: %v", err)
		}
	})
	t.Run("the timer elapses during the stop and queues the service", func(t *testing.T) {
		tp := sdrHostTP()
		a, txn := armFor(t, tp)
		hookFirst(tp, func(cmd string) (*api.CommandResult, bool) {
			switch {
			case strings.Contains(cmd, "systemctl stop"):
				return &api.CommandResult{}, true
			case strings.Contains(cmd, "test -e") && strings.Contains(cmd, ".fired"):
				return &api.CommandResult{}, true
			case strings.Contains(cmd, "systemctl show -p LoadState -p ActiveState") && strings.Contains(cmd, ".service"):
				return &api.CommandResult{Stdout: "LoadState=loaded\nActiveState=inactive\nJob=77\n"}, true
			case strings.Contains(cmd, "systemctl show -p LoadState -p ActiveState"):
				return &api.CommandResult{Stdout: cleanUnit}, true
			}
			return nil, false
		})
		err := a.Cancel(context.Background(), tp, txn)
		if err == nil || !strings.Contains(err.Error(), "queued job 77") {
			t.Fatalf("a service with a queued start job was canceled clean: %v", err)
		}
	})
	t.Run("a control: every defense reads clean", func(t *testing.T) {
		tp := sdrHostTP()
		a, txn := armFor(t, tp)
		hookFirst(tp, func(cmd string) (*api.CommandResult, bool) {
			switch {
			case strings.Contains(cmd, "systemctl stop"):
				return &api.CommandResult{}, true
			case strings.Contains(cmd, "test -e") && strings.Contains(cmd, ".fired"):
				return &api.CommandResult{}, true
			case strings.Contains(cmd, "systemctl show -p LoadState -p ActiveState"):
				return &api.CommandResult{Stdout: cleanUnit}, true
			}
			return nil, false
		})
		if err := a.Cancel(context.Background(), tp, txn); err != nil {
			t.Fatalf("the clean control did not cancel: %v", err)
		}
	})
}

// The rollback script writes its fired marker as its first effect, before
// the lock and the pid, so a copy that starts at all is visible to a
// cancel. A cancel that finds the timer already fired keeps the marker,
// which is the record that the host was reverted.
//
// @spec deadman-timer
// @ac AC-19
func TestTheFiredMarkerIsWrittenFirstAndKept(t *testing.T) {
	t.Log("// @spec deadman-timer\n// @ac AC-19")
	t.Run("written before the lock and the pid", func(t *testing.T) {
		tp := sdrHostTP()
		armFor(t, tp)
		var script string
		for _, ran := range tp.Runs {
			if strings.Contains(ran, "printf") && strings.Contains(ran, "kensa-rollback") {
				script = ran
			}
		}
		marker := strings.Index(script, `> "$FIRED"`)
		lock := strings.Index(script, `if ! mkdir "$LOCK"`)
		pid := strings.Index(script, `echo $$ > "$LOCK/pid"`)
		if marker < 0 || lock < 0 || pid < 0 || marker > lock || marker > pid {
			t.Fatalf("the marker is not the first effect: marker=%d lock=%d pid=%d\n%s", marker, lock, pid, script)
		}
	})
	t.Run("kept by a cancel that finds the timer fired", func(t *testing.T) {
		tp := sdrHostTP()
		a, txn := armFor(t, tp)
		hookFirst(tp, func(cmd string) (*api.CommandResult, bool) {
			switch {
			case strings.Contains(cmd, "test -e") && strings.Contains(cmd, ".fired"):
				return &api.CommandResult{Stdout: "__FIRED__"}, true
			case strings.Contains(cmd, "systemctl show -p LoadState -p ActiveState"):
				return &api.CommandResult{Stdout: cleanUnit}, true
			}
			return nil, false
		})
		before := len(tp.Runs)
		if err := a.Cancel(context.Background(), tp, txn); err == nil || !strings.Contains(err.Error(), "FIRED") {
			t.Fatalf("a fired timer was not reported: %v", err)
		}
		for _, ran := range tp.Runs[before:] {
			if strings.Contains(ran, "rm ") && strings.Contains(ran, ".fired") {
				t.Fatalf("the cancel removed the fired marker: %s", ran)
			}
		}
	})
}
