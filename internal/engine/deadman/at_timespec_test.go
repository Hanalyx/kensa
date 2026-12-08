package deadman_test

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine/deadman"
	"github.com/Hanalyx/kensa/internal/handler"
)

var atMinutesRe = regexp.MustCompile(`\| at now \+ (\d+) minutes`)

// armAndFindCommand runs Arm and returns the issued command matching match,
// driving the real public path rather than reaching into unexported helpers.
func armAndFindCommand(t *testing.T, tp *substringFakeTransport, window time.Duration, match string) string {
	t.Helper()
	a := deadman.New(window, handler.Default())
	if _, _, err := a.Arm(context.Background(), tp, uuid.New(), realPreStates()); err != nil {
		t.Fatalf("Arm (window %s): %v", window, err)
	}
	for _, cmd := range tp.Runs {
		if strings.Contains(cmd, match) {
			return cmd
		}
	}
	t.Fatalf("no command containing %q was issued; ran: %v", match, tp.Runs)
	return ""
}

// TestAtSchedulingNeverFiresEarly is the regression for a deadman that could
// not be armed at all, and for the obvious-looking fix that would have made
// it fire too soon.
//
// Two facts about at(1) have to hold together. It has no sub-minute unit, so
// `now + N seconds` is a parse error, and on any host carrying at the arm
// failed and the engine refused to apply. It also truncates its base time to
// the whole minute before adding the offset, measured on RHEL 9: a 2-minute
// spec submitted at :03, :10 and :17 past the minute scheduled 117, 110 and
// 103 seconds out. So `now + N minutes` delivers ((N-1)*60, N*60].
//
// ceil(window/60) therefore reads as rounding up and behaves as rounding
// down: a 120-second window would become 2 minutes and deliver 61 to 120
// seconds. A deadman that fires early reverts a transaction still
// legitimately in flight, which is worse than one that fires late.
//
// The assertion is on the delivered LOWER BOUND rather than a literal command
// string, because the lower bound is the safety property and the string is
// only today's encoding of it.
//
// @spec deadman-timer
// @ac AC-12
func TestAtSchedulingNeverFiresEarly(t *testing.T) {
	t.Run("deadman-timer/AC-12", func(t *testing.T) {})

	for _, window := range []time.Duration{
		1 * time.Second,
		59 * time.Second,
		60 * time.Second,
		61 * time.Second,
		120 * time.Second, // the default
		121 * time.Second,
		5 * time.Minute,
		1 * time.Hour,
	} {
		t.Run(window.String(), func(t *testing.T) {
			cmd := armAndFindCommand(t, atHostTP(), window, "| at now +")

			if strings.Contains(cmd, "second") {
				t.Fatalf("at command uses a unit at(1) cannot parse: %q", cmd)
			}
			m := atMinutesRe.FindStringSubmatch(cmd)
			if m == nil {
				t.Fatalf("at command has no `now + N minutes` spec: %q", cmd)
			}
			minutes, err := strconv.Atoi(m[1])
			if err != nil {
				t.Fatalf("unparseable minute count in %q: %v", cmd, err)
			}

			// at truncates to the minute boundary, so the soonest this can
			// fire is (N-1) whole minutes from now.
			earliest := time.Duration(minutes-1) * time.Minute
			if earliest < window {
				t.Errorf("window %s emitted `now + %d minutes`, which can fire after only %s. "+
					"at(1) truncates its base to the minute, so N minutes delivers ((N-1)*60, N*60]; "+
					"firing early reverts a transaction still in flight",
					window, minutes, earliest)
			}
		})
	}
}

// TestAtSchedulingUsesWholeMinutes anchors the encoding for a reader, so the
// property test above is not the only description of what gets emitted.
//
// @spec deadman-timer
// @ac AC-12
func TestAtSchedulingUsesWholeMinutes(t *testing.T) {
	t.Run("deadman-timer/AC-12", func(t *testing.T) {})

	cmd := armAndFindCommand(t, atHostTP(), 120*time.Second, "| at now +")
	if !strings.Contains(cmd, "at now + 3 minutes") {
		t.Errorf("at command = %q, want `at now + 3 minutes` for the 120s default "+
			"(2 minutes would deliver as little as 61s)", cmd)
	}
}

// TestAtArmRefusedWhenAtdIsNotRunning is the guard for a queued job that
// nothing will run.
//
// at(1) writes to a spool; atd(8) executes it. They are separate, and with atd
// stopped at exits ZERO, prints a normal "job N at <time>" line, queues the
// job, and warns on the same stream. atq then lists it, because atq reads the
// spool as well. Every signal the caller checks says armed.
//
// This matters because the arm is what the engine treats as permission to
// apply. Reporting success here mutates a host behind a timer that can never
// fire, and it is reachable on an ordinary machine: the RHEL `at` package
// enables atd without starting it, so a freshly installed host is in exactly
// this state until reboot. Reproduced on RHEL 9.7 (192.168.1.213).
//
// @spec deadman-timer
// @ac AC-13
func TestAtArmRefusedWhenAtdIsNotRunning(t *testing.T) {
	t.Run("deadman-timer/AC-13", func(t *testing.T) {})

	tp := atHostTP()
	tp.AtdStopped = true

	a := deadman.New(120*time.Second, handler.Default())
	_, _, err := a.Arm(context.Background(), tp, uuid.New(), realPreStates())
	if err == nil {
		t.Fatal("Arm reported success on a host where atd is not running; " +
			"the engine would apply behind a timer that cannot fire")
	}
	if !strings.Contains(err.Error(), "will not run") {
		t.Errorf("error does not explain why the arm was refused: %v", err)
	}

	// The job is in the spool. Left there, it would fire a rollback for a
	// transaction that was never armed if atd is started later.
	var removed bool
	for _, ran := range tp.Runs {
		if strings.Contains(ran, "atrm") {
			removed = true
		}
	}
	if !removed {
		t.Error("refused the arm but left the job queued; starting atd later would fire it")
	}
}

// TestAtArmRefusedWhenAtExitsNonZero: the previous code never looked at the
// exit status at all, taking a parsed job ID as proof of scheduling.
//
// @spec deadman-timer
// @ac AC-13
func TestAtArmRefusedWhenAtExitsNonZero(t *testing.T) {
	t.Run("deadman-timer/AC-13", func(t *testing.T) {})

	tp := atHostTP()
	tp.Hook = func(cmd string) (*api.CommandResult, bool) {
		if strings.Contains(cmd, "| at now +") {
			return &api.CommandResult{
				ExitCode: 1,
				Stdout:   "job 42 at Thu Apr 15 12:00:00 2026",
				Stderr:   "at: cannot write to spool",
			}, true
		}
		return nil, false
	}

	a := deadman.New(120*time.Second, handler.Default())
	if _, _, err := a.Arm(context.Background(), tp, uuid.New(), realPreStates()); err == nil {
		t.Fatal("Arm succeeded although at(1) exited non-zero")
	}
}

// silentRollbackHandler is capturable and its Rollback SUCCEEDS while issuing
// no command. That is not a contrived shape: it is what the service_* handlers
// do today. `systemctl show -p UnitFileState -p ActiveState --value` emits
// ActiveState first and the handlers parse the two lines positionally, so every
// captured value lands in the wrong field; the rollback builders then match
// nothing and return cleanly having emitted nothing.
type silentRollbackHandler struct{}

func (silentRollbackHandler) Name() string     { return "kensa_test_silent_rollback" }
func (silentRollbackHandler) Capturable() bool { return true }
func (silentRollbackHandler) Apply(context.Context, api.Transport, api.Params, *api.PreState) (*api.StepResult, error) {
	return &api.StepResult{Success: true}, nil
}
func (silentRollbackHandler) Rollback(context.Context, api.Transport, *api.PreState) (*api.RollbackResult, error) {
	return &api.RollbackResult{Success: true}, nil
}

func silentRollbackRegistry(t *testing.T) *handler.Registry {
	t.Helper()
	r := handler.Default()
	r.Register(silentRollbackHandler{})
	return r
}

// TestNoRollbackCommandsArmsNothing: a capturable step whose rollback has
// nothing to do is NOT a broken capture, and must not fail the arm.
//
// Roughly ten shipped handlers return Success with no command by design when
// the system already matched the captured state, and an empty rollback follows
// whenever Apply itself is a no-op. An earlier version of this guard read that
// as proof of a broken capture and refused, which would have misdiagnosed
// correct behavior and sent the reader hunting a defect that was not there.
//
// The case it was aimed at -- a capture whose values are wrong so the rollback
// builders silently match nothing -- is caught at capture time by
// servicedbus.CheckPreStateOrientation, which can actually prove it.
//
// @spec deadman-timer
// @ac AC-17
func TestNoRollbackCommandsArmsNothing(t *testing.T) {
	t.Run("deadman-timer/AC-17", func(t *testing.T) {})

	// Capturable, and its rollback returns success having emitted nothing.
	preStates := []api.PreState{{
		StepIndex:  0,
		Mechanism:  "kensa_test_silent_rollback",
		Capturable: true,
	}}

	tp := atHostTP()
	a := deadman.New(120*time.Second, silentRollbackRegistry(t))
	txn := uuid.New()
	if _, _, err := a.Arm(context.Background(), tp, txn, preStates); err != nil {
		t.Fatalf("Arm must not fail when there is simply nothing to roll back: %v", err)
	}
	for _, ran := range tp.Runs {
		if strings.Contains(ran, "| at now +") || strings.Contains(ran, "systemd-run --unit=") {
			t.Errorf("scheduled a timer with nothing to roll back: %q", ran)
		}
	}
	if err := a.Cancel(context.Background(), tp, txn); err != nil {
		t.Errorf("Cancel of an inert arm must resolve cleanly, got %v", err)
	}
}

// TestNothingCapturableArmsNothing separates the other cause of an empty
// command list. A transaction with no capturable step has nothing to roll
// back, which is the honest state for a mechanism the rule declares
// non-transactional — command_exec is control-channel sensitive AND
// non-capturable, so it lands here. Arming is pointless, but refusing to apply
// would be wrong: the rule already declared it is not transactional.
//
// Cancel must still resolve, because the engine holds armed=true for any
// successful Arm and reads a Cancel error as "the deadman will fire".
//
// @spec deadman-timer
// @ac AC-17
func TestNothingCapturableArmsNothing(t *testing.T) {
	t.Run("deadman-timer/AC-17", func(t *testing.T) {})

	tp := atHostTP()
	a := deadman.New(120*time.Second, handler.Default())
	txn := uuid.New()

	preStates := []api.PreState{{StepIndex: 0, Mechanism: "command_exec", Capturable: false}}
	if _, _, err := a.Arm(context.Background(), tp, txn, preStates); err != nil {
		t.Fatalf("Arm should succeed with nothing to protect: %v", err)
	}
	for _, ran := range tp.Runs {
		if strings.Contains(ran, "| at now +") || strings.Contains(ran, "kensa-rollback") {
			t.Errorf("scheduled a timer with nothing to roll back: %q", ran)
		}
	}
	if err := a.Cancel(context.Background(), tp, txn); err != nil {
		t.Errorf("Cancel of an inert arm must resolve cleanly, got %v; the engine "+
			"reads a Cancel error as 'the deadman will fire' and rolls back", err)
	}
}

// TestAtJobVerificationIsAnchored: atq lines are "<id>\t<date>...", and the
// date column is full of digits. A bare substring test for job "4" therefore
// matches a queue holding only job 42 — so the last gate before the engine
// applies would pass on somebody else's timer, or on a job that was never
// really queued. verifyAtJobGone already anchors on the tab and carries a
// comment naming this hazard; its sibling did not, and this branch adds new
// reliance on it via the atrm-on-refusal path.
//
// @spec deadman-timer
// @ac AC-04
func TestAtJobVerificationIsAnchored(t *testing.T) {
	t.Run("deadman-timer/AC-04", func(t *testing.T) {})

	tp := atHostTP() // atq reports job 42
	inner := tp.Hook
	tp.Hook = func(cmd string) (*api.CommandResult, bool) {
		if strings.Contains(cmd, "| at now +") {
			// at reports job 4; the spool holds only the unrelated job 42.
			return &api.CommandResult{Stdout: "job 4 at Thu Apr 15 12:00:00 2026"}, true
		}
		if inner != nil {
			return inner(cmd)
		}
		return nil, false
	}

	a := deadman.New(120*time.Second, handler.Default())
	_, _, err := a.Arm(context.Background(), tp, uuid.New(), realPreStates())
	if err == nil {
		t.Fatal("Arm succeeded although job 4 is absent from atq; a substring " +
			"match against job 42 passed the last gate before apply")
	}
}

// TestBothSchedulersAreArmedWhenBothPresent locks the two-net design.
//
// The schedulers cover different failures and neither covers both. systemd-run
// is the timer that fires: its executor is PID 1, so there is no state where
// the job is accepted and nothing runs it, which at(1) has whenever atd is
// down. at(1) is the backstop across a REBOOT: a systemd-run transient unit
// lives in tmpfs and a power cycle erases it, while at's spool is on disk and
// atd runs overdue jobs at start. The exposed case is the deadman's own reason
// for existing -- the operator power-cycles a host they can no longer reach,
// and the reboot does not undo an on-disk change.
//
// Arming only the "better" scheduler silently drops one of those guarantees.
//
// @spec deadman-timer
// @ac AC-15
func TestBothSchedulersAreArmedWhenBothPresent(t *testing.T) {
	t.Run("deadman-timer/AC-15", func(t *testing.T) {})

	tp := bothSchedulersTP()
	cmd := armAndFindCommand(t, tp, 120*time.Second, "systemd-run --unit=")
	if !strings.Contains(cmd, "--on-calendar=") {
		t.Errorf("systemd-run command = %q, want an absolute deadline; a relative "+
			"--on-active window is reset to a full fresh window by any "+
			"daemon-reload, which enable/disable/mask all perform", cmd)
	}
	if strings.Contains(cmd, "--on-active") {
		t.Errorf("systemd-run command = %q still uses a relative window", cmd)
	}
	// systemd's default timer accuracy is ONE MINUTE, so an unpinned
	// --on-active=120 can fire at 180s. Measured on RHEL 9.6 and Ubuntu 22.04.
	if !strings.Contains(cmd, "--timer-property=AccuracySec=1s") {
		t.Errorf("systemd-run command = %q, want AccuracySec pinned; systemd's "+
			"default AccuracyUSec=1min lets the deadman fire up to a minute late", cmd)
	}

	var armedAt bool
	for _, ran := range tp.Runs {
		if strings.Contains(ran, "| at now +") {
			armedAt = true
		}
	}
	if !armedAt {
		t.Error("only systemd-run was armed; a reboot erases a transient timer, " +
			"so the at(1) backstop is what survives the power cycle the operator " +
			"reaches for when the control channel is gone")
	}
}

// TestFallsThroughToAtWhenSystemdRunRefuses covers presence without
// usability, in the direction the preference flip creates.
//
// systemd-run needs privilege it cannot always get and answers "Interactive
// authentication required" without it, while at(1) on the same host schedules
// fine. A scheduler that is installed but refuses must not end the arm while a
// working one sits beside it.
//
// @spec deadman-timer
// @ac AC-15
func TestFallsThroughToAtWhenSystemdRunRefuses(t *testing.T) {
	t.Run("deadman-timer/AC-15", func(t *testing.T) {})

	tp := bothSchedulersTP()
	tp.SystemdRunRefuses = "Failed to start transient timer unit: Interactive authentication required."

	cmd := armAndFindCommand(t, tp, 120*time.Second, "| at now +")
	if !strings.Contains(cmd, "at now + 3 minutes") {
		t.Errorf("fell through to at(1) but emitted %q", cmd)
	}

	// A non-zero exit does not tell us whether a unit was created — polkit
	// refuses before creating one, but other failures do not. The caller
	// cannot distinguish them and moves on to at(1), so the unit is stopped
	// blind rather than left to fire against a committed transaction.
	var stopped bool
	for _, ran := range tp.Runs {
		if strings.Contains(ran, "systemctl stop") {
			stopped = true
		}
	}
	if !stopped {
		t.Error("systemd-run exited non-zero and nothing stopped the unit it may have created")
	}
}

// TestFallsThroughToSystemdRunWhenAtdIsDead is the case that motivated the
// flip, in the other direction: at(1) is present and its daemon is not, and
// the host has a working systemd-run.
//
// Before the fall-through this was a terminal refusal, so a host with a
// perfectly good scheduler aborted the transaction. Refusing to arm is right
// only when there is nothing else to try.
//
// @spec deadman-timer
// @ac AC-15
func TestFallsThroughToSystemdRunWhenAtdIsDead(t *testing.T) {
	t.Run("deadman-timer/AC-15", func(t *testing.T) {})

	tp := bothSchedulersTP()
	tp.AtdStopped = true

	// systemd-run is tried first and succeeds, so at is never reached. Force
	// the ordering question by making systemd-run refuse as well, and confirm
	// the arm then fails rather than accepting the dead at.
	tp.SystemdRunRefuses = "Failed to start transient timer unit: Interactive authentication required."
	a := deadman.New(120*time.Second, handler.Default())
	_, _, err := a.Arm(context.Background(), tp, uuid.New(), realPreStates())
	if err == nil {
		t.Fatal("Arm succeeded with systemd-run refusing and atd dead")
	}
	for _, want := range []string{"systemd-run", "at"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not report the %s attempt: %v", want, err)
		}
	}
}

// TestFailedSystemdRunScheduleLeavesNoTimer: systemd-run exits 0 once the unit
// is queued, so a failed verification can orphan a live timer. The caller then
// advances to at(1) and records only the winner, leaving nothing able to
// cancel it. Sibling of the atrm cleanup on the at path; the class sweep is
// part of the fix.
//
// @spec deadman-timer
// @ac AC-15
func TestFailedSystemdRunScheduleLeavesNoTimer(t *testing.T) {
	t.Run("deadman-timer/AC-15", func(t *testing.T) {})

	tp := bothSchedulersTP()
	tp.Results["LoadState"] = api.CommandResult{Stdout: "not-found"} // verification fails

	if _, _, err := a2(t).Arm(context.Background(), tp, uuid.New(), realPreStates()); err != nil {
		t.Fatalf("Arm should have fallen through to at: %v", err)
	}
	var scheduled, stopped bool
	for _, ran := range tp.Runs {
		if strings.Contains(ran, "systemd-run --unit=") {
			scheduled = true
		}
		if strings.Contains(ran, "systemctl stop") {
			stopped = true
		}
	}
	if !scheduled {
		t.Fatal("systemd-run was never attempted; the test does not cover the orphan case")
	}
	if !stopped {
		t.Error("a systemd-run schedule failed after creating a unit and nothing stopped it")
	}
}

// TestSystemdRunTransportErrorLeavesNoTimer: a transport error does NOT prove
// the command did not run — it may have executed on the host and the reply
// been lost. systemd-run exits 0 once the unit is queued, so the timer can be
// live while the caller believes the attempt failed. The caller then arms the
// next scheduler and records only that one, leaving a timer nothing can
// cancel: it fires a full rollback against a transaction that has since
// committed, with no event and no store record.
//
// @spec deadman-timer
// @ac AC-15
func TestSystemdRunTransportErrorLeavesNoTimer(t *testing.T) {
	t.Run("deadman-timer/AC-15", func(t *testing.T) {})

	tp := bothSchedulersTP()
	tp.SystemdRunTransportErr = "ssh: connection reset by peer"

	// The unit is stopped, and the arm is refused rather than going on with
	// at alone: a timer lost to a transport error is not a scheduler's
	// refusal.
	_, _, err := deadman.New(120*time.Second, handler.Default()).
		Arm(context.Background(), tp, uuid.New(), realPreStates())
	if err == nil {
		t.Fatal("Arm went on without the systemd-run timer its transport error lost")
	}
	var unsafe interface{ UnconfirmedDeadman() bool }
	if errors.As(err, &unsafe) && unsafe.UnconfirmedDeadman() {
		t.Fatalf("a confirmed stop is classified unconfirmed: %v", err)
	}
	for _, ran := range tp.Runs {
		if strings.Contains(ran, "| at now +") {
			t.Errorf("at was armed after the systemd-run timer was lost: %s", ran)
		}
	}
	var stopped bool
	for _, ran := range tp.Runs {
		if strings.Contains(ran, "systemctl stop") {
			stopped = true
		}
	}
	if !stopped {
		t.Error("a lost systemd-run reply left the unit unstopped and untracked; " +
			"it fires a rollback against a committed transaction")
	}
}

// TestCancelRemovesEveryArmedTimer is the obligation arming two schedulers
// creates. Cancel runs on the COMMIT path, so a timer left behind fires a full
// rollback against a transaction that already succeeded — unprompted, with no
// operator watching and no store record to explain it.
//
// @spec deadman-timer
// @ac AC-15
func TestCancelRemovesEveryArmedTimer(t *testing.T) {
	t.Run("deadman-timer/AC-15", func(t *testing.T) {})

	tp := bothSchedulersTP()
	a := deadman.New(120*time.Second, handler.Default())
	txn := uuid.New()
	if _, _, err := a.Arm(context.Background(), tp, txn, realPreStates()); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	if err := a.Cancel(context.Background(), tp, txn); err != nil {
		t.Fatalf("Cancel: %v", err)
	}

	var atrm, stopped bool
	for _, ran := range tp.Runs {
		if strings.Contains(ran, "atrm") {
			atrm = true
		}
		if strings.Contains(ran, "systemctl stop") {
			stopped = true
		}
	}
	if !atrm {
		t.Error("the at(1) job was never removed; it fires after commit and rolls back a committed transaction")
	}
	if !stopped {
		t.Error("the systemd-run timer was never stopped; it fires after commit")
	}
}

func a2(t *testing.T) *deadman.Armer {
	t.Helper()
	return deadman.New(120*time.Second, handler.Default())
}

// TestPartialCancelFailsTheCancel: with two timers armed, one cancel can fail
// while the other succeeds. Reporting success there is the worst outcome in
// this package — the engine records COMMITTED and a live timer contradicts it
// minutes later. The engine treats a Cancel error as "the deadman will fire"
// and rolls back in band, which is the honest verdict.
//
// The FIRST scheduler in the list is the one made to fail. An earlier version
// of this test failed the atrm, which is LAST, so "was the other one still
// attempted" was untrippable by construction and the property it claimed to
// lock survived every mutation. Failing the first is what discriminates
// between attempting all and stopping at the first error.
//
// @spec deadman-timer
// @ac AC-15
func TestPartialCancelFailsTheCancel(t *testing.T) {
	t.Run("deadman-timer/AC-15", func(t *testing.T) {})

	tp := bothSchedulersTP()
	a := deadman.New(120*time.Second, handler.Default())
	txn := uuid.New()
	if _, _, err := a.Arm(context.Background(), tp, txn, realPreStates()); err != nil {
		t.Fatalf("Arm: %v", err)
	}

	// systemd-run is armed first, so failing its cancel puts the failure at the
	// head of the loop. at(1)'s atrm must still be reached.
	tp.Hook = func(cmd string) (*api.CommandResult, bool) {
		if strings.Contains(cmd, "systemctl stop") {
			return &api.CommandResult{ExitCode: 1, Stderr: "Failed to stop: unit not loaded"}, true
		}
		if strings.Contains(cmd, "ActiveState") {
			// Still armed after the failed stop.
			return &api.CommandResult{Stdout: "ActiveState=active\nLastTriggerUSecMonotonic=0"}, true
		}
		return nil, false
	}

	err := a.Cancel(context.Background(), tp, txn)
	if err == nil {
		t.Fatal("Cancel reported success with a timer still armed; the engine " +
			"would record COMMITTED and the survivor would roll it back")
	}
	if !strings.Contains(err.Error(), "1 of 2") {
		t.Errorf("error does not say how many timers survived: %v", err)
	}

	var atrmAttempted bool
	for _, ran := range tp.Runs {
		if strings.HasPrefix(ran, "atrm") {
			atrmAttempted = true
		}
	}
	if !atrmAttempted {
		t.Error("a failed systemd-run cancel short-circuited the loop and the at(1) " +
			"job was never removed; every armed timer must be attempted")
	}
}

// TestRollbackScriptTakesAnAtomicLock: both legs run the same script, so both
// can start. Self-deletion does not prevent that — it removes the file when the
// first copy FINISHES, and two copies 50ms apart both ran to completion. A
// rollback lasting longer than the gap between the legs would otherwise run
// twice, concurrently, against the same host.
//
// @spec deadman-timer
// @ac AC-18
func TestRollbackScriptTakesAnAtomicLock(t *testing.T) {
	t.Run("deadman-timer/AC-18", func(t *testing.T) {})

	tp := bothSchedulersTP()
	a := deadman.New(120*time.Second, handler.Default())
	if _, _, err := a.Arm(context.Background(), tp, uuid.New(), realPreStates()); err != nil {
		t.Fatalf("Arm: %v", err)
	}

	var script string
	for _, ran := range tp.Runs {
		if strings.Contains(ran, "printf") && strings.Contains(ran, "kensa-rollback") {
			script = ran
		}
	}
	if script == "" {
		t.Fatal("no script upload was issued")
	}
	// mkdir is the POSIX atomic test-and-set: it fails if the directory
	// exists, in one operation, with no check-then-create window.
	if !strings.Contains(script, "mkdir \"$LOCK\"") {
		t.Error("the rollback script takes no atomic lock, so both legs can run it concurrently")
	}
	if !strings.Contains(script, "exit 0") {
		t.Error("the losing copy does not exit cleanly")
	}
	// The SCRIPT must be durable across a boot; the LOCK must not be.
	//
	// The lock guards against the two legs running at once, which is a
	// within-one-boot concern: after a reboot only the at(1) job survives and
	// it SHOULD run. A boot-persistent lock inverts that -- a rollback killed
	// mid-flight leaves it behind and the backstop reverts nothing. Reproduced
	// on RHEL 9.6. /run is tmpfs and empty after a reboot.
	if !strings.Contains(script, "/var/lib/kensa/deadman/kensa-rollback-") {
		t.Errorf("script staged outside the durable directory: %q", script)
	}
	if !strings.Contains(script, "LOCK=/run/kensa/deadman/") {
		t.Error("the lock is not boot-scoped; a rollback killed mid-flight would " +
			"leave it behind and the at(1) backstop would revert nothing after the reboot")
	}
	// A held lock only justifies standing down while its holder is alive.
	if !strings.Contains(script, "kill -0") {
		t.Error("the lock has no liveness check, so a lock left by a killed rollback " +
			"silently disables the backstop leg")
	}

	// The script must record that it ran, and the marker must survive its own
	// cleanup. Nothing else can answer "did the deadman fire?": a systemd-run
	// transient timer is garbage-collected within a second of elapsing and then
	// reads identically to one that was canceled, and at(1) leaves no trace at
	// all. Written before the rollback commands, because a rollback that
	// started and then failed has still begun reverting the host.
	if !strings.Contains(script, "$FIRED") {
		t.Error("the rollback script records nothing when it runs, so Cancel cannot " +
			"tell a fired timer from a canceled one and the engine would record " +
			"COMMITTED for a reverted host")
	}
	fired := strings.Index(script, `> "$FIRED"`)
	if fired < 0 {
		fired = strings.Index(script, "$FIRED\" 2>/dev/null")
	}
	firstCmd := strings.Index(script, "rollback step 1")
	if fired >= 0 && firstCmd >= 0 && fired > firstCmd {
		t.Error("the fired marker is written after the rollback commands; a rollback " +
			"that starts and fails would be reported as never having run")
	}
	if strings.Contains(script, `rm -rf "$LOCK"; rm -f "$0"; rm -f "$FIRED"`) {
		t.Error("cleanup removes the fired marker, which is the one thing that must outlive the run")
	}
}

// TestCancelReportsATimerThatAlreadyFired is the difference between "the change
// stands" and "this host has already been reverted".
//
// The previous version asserted the guarantee against a fixture no real host
// produces -- `LastTriggerUSecMonotonic=1226614056435` on a unit that had
// fired. Measured on RHEL 9.6: a systemd-run transient timer carries
// RemainAfterElapse=no, so within about a second of elapsing the unit is
// garbage-collected and the properties read
//
//	fired:     ActiveState=inactive LastTriggerUSecMonotonic=0 LoadState=not-found
//	canceled: ActiveState=inactive LastTriggerUSecMonotonic=0 LoadState=not-found
//
// byte for byte the same. The check was inert and the test certified it anyway,
// which is the fake-disagrees-with-the-host failure this repo has been bitten
// by before. The signal now comes from a marker the rollback script writes
// before touching anything, which outlives both schedulers and the script's own
// self-deletion.
//
// @spec deadman-timer
// @ac AC-19
func TestCancelReportsATimerThatAlreadyFired(t *testing.T) {
	t.Run("deadman-timer/AC-19", func(t *testing.T) {})

	tp := bothSchedulersTP()
	a := deadman.New(120*time.Second, handler.Default())
	txn := uuid.New()
	if _, _, err := a.Arm(context.Background(), tp, txn, realPreStates()); err != nil {
		t.Fatalf("Arm: %v", err)
	}

	// The script ran: its marker is on disk.
	tp.Hook = func(cmd string) (*api.CommandResult, bool) {
		if strings.Contains(cmd, ".fired") && strings.Contains(cmd, "test -e") {
			return &api.CommandResult{Stdout: "__FIRED__"}, true
		}
		return nil, false
	}

	err := a.Cancel(context.Background(), tp, txn)
	if err == nil {
		t.Fatal("Cancel reported success for a timer that had already fired; the " +
			"engine would record COMMITTED for a host the deadman already reverted")
	}
	if !strings.Contains(err.Error(), "FIRED") {
		t.Errorf("error does not distinguish a fired timer from a canceled one: %v", err)
	}
}

// TestCancelChecksTheFiredMarkerBeforeDestroyingIt: both the systemctl stop and
// the script rm destroy evidence, so the question has to be asked first.
//
// @spec deadman-timer
// @ac AC-19
func TestCancelChecksTheFiredMarkerBeforeDestroyingIt(t *testing.T) {
	t.Run("deadman-timer/AC-19", func(t *testing.T) {})

	tp := bothSchedulersTP()
	a := deadman.New(120*time.Second, handler.Default())
	txn := uuid.New()
	if _, _, err := a.Arm(context.Background(), tp, txn, realPreStates()); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	before := len(tp.Runs)
	_ = a.Cancel(context.Background(), tp, txn)

	markerIdx, destroyIdx := -1, -1
	for i, ran := range tp.Runs[before:] {
		if markerIdx < 0 && strings.Contains(ran, ".fired") && strings.Contains(ran, "test -e") {
			markerIdx = i
		}
		if destroyIdx < 0 && (strings.Contains(ran, "systemctl stop") || strings.Contains(ran, "atrm") ||
			strings.HasPrefix(ran, "rm -f")) {
			destroyIdx = i
		}
	}
	if markerIdx < 0 {
		t.Fatal("Cancel never checked whether the deadman had fired")
	}
	if destroyIdx >= 0 && destroyIdx < markerIdx {
		t.Errorf("Cancel destroyed evidence (run %d) before reading the fired marker (run %d); "+
			"the stop and the rm both erase the answer", destroyIdx, markerIdx)
	}
}

// Real at-3.1.23 can return success from atrm after the job started. The
// fired marker therefore has to be checked again after atrm, not only before
// the first cancel command.
//
// @spec deadman-timer
// @ac AC-19
func TestCancelRejectsAtJobThatStartsDuringAtrm(t *testing.T) {
	t.Run("deadman-timer/AC-19", func(t *testing.T) {})
	tp := bothSchedulersTP()
	a := deadman.New(120*time.Second, handler.Default())
	txn := uuid.New()
	if _, _, err := a.Arm(context.Background(), tp, txn, realPreStates()); err != nil {
		t.Fatal(err)
	}
	fired := false
	baseHook := tp.Hook
	tp.Hook = func(cmd string) (*api.CommandResult, bool) {
		switch {
		case strings.HasPrefix(cmd, "atrm "):
			tp.atRemoved = true
			fired = true
			return &api.CommandResult{Stderr: "Warning: deleting running job"}, true
		case fired && strings.Contains(cmd, ".fired") && strings.Contains(cmd, "test -e"):
			return &api.CommandResult{Stdout: "__FIRED__"}, true
		case strings.Contains(cmd, "ActiveState"):
			return &api.CommandResult{Stdout: "LoadState=not-found\nActiveState=inactive\nJob=\n"}, true
		}
		if baseHook != nil {
			return baseHook(cmd)
		}
		return nil, false
	}
	if err := a.Cancel(context.Background(), tp, txn); err == nil || !strings.Contains(strings.ToLower(err.Error()), "fired") {
		t.Fatalf("running at job was accepted as a confirmed cancel: %v", err)
	}
}

// @spec deadman-timer
// @ac AC-19
func TestCancelRequiresCompleteSystemdTimerAndServiceState(t *testing.T) {
	t.Run("deadman-timer/AC-19", func(t *testing.T) {})
	for _, tc := range []struct {
		name  string
		timer string
		svc   string
	}{
		{name: "service-active", timer: "LoadState=loaded\nActiveState=inactive\n", svc: "LoadState=loaded\nActiveState=active\n"},
		{name: "empty-timer", timer: "", svc: "LoadState=not-found\nActiveState=inactive\n"},
		{name: "partial-service", timer: "LoadState=loaded\nActiveState=inactive\n", svc: "ActiveState=inactive\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tp := bothSchedulersTP()
			a := deadman.New(120*time.Second, handler.Default())
			txn := uuid.New()
			if _, _, err := a.Arm(context.Background(), tp, txn, realPreStates()); err != nil {
				t.Fatal(err)
			}
			baseHook := tp.Hook
			tp.Hook = func(cmd string) (*api.CommandResult, bool) {
				switch {
				case strings.Contains(cmd, "systemctl show") && strings.Contains(cmd, ".timer") && strings.Contains(cmd, "ActiveState"):
					return &api.CommandResult{Stdout: tc.timer}, true
				case strings.Contains(cmd, "systemctl show") && strings.Contains(cmd, ".service"):
					return &api.CommandResult{Stdout: tc.svc}, true
				}
				if baseHook != nil {
					return baseHook(cmd)
				}
				return nil, false
			}
			if err := a.Cancel(context.Background(), tp, txn); err == nil {
				t.Fatal("incomplete or active systemd state was accepted as a confirmed cancel")
			}
		})
	}
}

// TestUnverifiableCancelIsNotSuccess: the verification used to return nil on a
// transport error, recording "could not check" as "canceled". That is the one
// direction a safety gate must never fail in. The engine answers a cancel error
// with an in-band rollback, so being wrong here costs a redundant restore;
// being wrong the old way left a live timer reported as gone.
//
// @spec deadman-timer
// @ac AC-19
func TestUnverifiableCancelIsNotSuccess(t *testing.T) {
	t.Run("deadman-timer/AC-19", func(t *testing.T) {})

	tp := bothSchedulersTP()
	a := deadman.New(120*time.Second, handler.Default())
	txn := uuid.New()
	if _, _, err := a.Arm(context.Background(), tp, txn, realPreStates()); err != nil {
		t.Fatalf("Arm: %v", err)
	}

	tp.Hook = func(cmd string) (*api.CommandResult, bool) {
		if strings.Contains(cmd, "ActiveState") {
			return nil, true // handled, nil result => transport error path
		}
		return nil, false
	}
	tp.ErrorOn = "ActiveState"

	if err := a.Cancel(context.Background(), tp, txn); err == nil {
		t.Fatal("Cancel reported success although its verification could not run")
	}
}

// A direct-SSH transport can report a lost channel as a nil Go error with
// process exit 255. That is not proof that systemctl stopped the timer.
//
// @spec deadman-timer
// @ac AC-19
func TestCancelTreatsExit255AsUnknown(t *testing.T) {
	t.Run("deadman-timer/AC-19", func(t *testing.T) {})

	for _, trigger := range []string{"test -e", "systemctl stop", "ActiveState", "atrm ", "atq"} {
		t.Run(trigger, func(t *testing.T) {
			tp := bothSchedulersTP()
			a := deadman.New(120*time.Second, handler.Default())
			txn := uuid.New()
			if _, _, err := a.Arm(context.Background(), tp, txn, realPreStates()); err != nil {
				t.Fatalf("Arm: %v", err)
			}
			tp.Hook = func(cmd string) (*api.CommandResult, bool) {
				if strings.Contains(cmd, trigger) {
					return &api.CommandResult{ExitCode: 255}, true
				}
				if strings.Contains(cmd, "ActiveState") {
					return &api.CommandResult{Stdout: "ActiveState=inactive\nLastTriggerUSecMonotonic=0\n"}, true
				}
				return nil, false
			}
			if err := a.Cancel(context.Background(), tp, txn); err == nil || !strings.Contains(err.Error(), "completion unknown") {
				t.Fatalf("Cancel accepted SSH exit 255 from %q: %v", trigger, err)
			}

			// A failed cancel retains the in-memory job so a later confirmed attempt can
			// still remove it. Deleting it would turn uncertainty into false completion.
			tp.Hook = nil
			if err := a.Cancel(context.Background(), tp, txn); err != nil {
				t.Fatalf("retained timer could not be retried: %v", err)
			}
		})
	}
}

// @spec deadman-timer
// @ac AC-19
func TestArmCleanupTreatsNegativeExitAsUnknown(t *testing.T) {
	t.Run("deadman-timer/AC-19", func(t *testing.T) {})
	tp := sdrHostTP()
	a := deadman.New(120*time.Second, handler.Default())
	tp.Hook = func(cmd string) (*api.CommandResult, bool) {
		switch {
		case strings.Contains(cmd, "LoadState"):
			return &api.CommandResult{ExitCode: 1, Stdout: "not-found"}, true
		case strings.Contains(cmd, "systemctl stop"):
			return &api.CommandResult{ExitCode: -1}, true
		case strings.Contains(cmd, "ActiveState"):
			return &api.CommandResult{Stdout: "ActiveState=inactive\nLastTriggerUSecMonotonic=0\n"}, true
		default:
			return nil, false
		}
	}
	_, _, err := a.Arm(context.Background(), tp, uuid.New(), realPreStates())
	if err == nil {
		t.Fatal("arm cleanup accepted exit -1")
	}
	var unsafe interface{ UnconfirmedDeadman() bool }
	if !errors.As(err, &unsafe) || !unsafe.UnconfirmedDeadman() {
		t.Fatalf("exit -1 cleanup was not classified as unconfirmed: %v", err)
	}
}

// A context-killed ssh process is returned as exit -1 with a nil Go error by
// the transport result path. It is the same unknown completion class as exit
// 255, at every read and write in cancellation.
//
// @spec deadman-timer
// @ac AC-19
func TestCancelTreatsNegativeExitAsUnknown(t *testing.T) {
	t.Run("deadman-timer/AC-19", func(t *testing.T) {})

	for _, trigger := range []string{"test -e", "systemctl stop", "ActiveState", "atrm ", "atq"} {
		t.Run(trigger, func(t *testing.T) {
			tp := bothSchedulersTP()
			a := deadman.New(120*time.Second, handler.Default())
			txn := uuid.New()
			if _, _, err := a.Arm(context.Background(), tp, txn, realPreStates()); err != nil {
				t.Fatalf("Arm: %v", err)
			}
			tp.Hook = func(cmd string) (*api.CommandResult, bool) {
				if strings.Contains(cmd, trigger) {
					return &api.CommandResult{ExitCode: -1}, true
				}
				if strings.Contains(cmd, "ActiveState") {
					return &api.CommandResult{Stdout: "ActiveState=inactive\nLastTriggerUSecMonotonic=0\n"}, true
				}
				return nil, false
			}
			if err := a.Cancel(context.Background(), tp, txn); err == nil || !strings.Contains(err.Error(), "completion unknown") {
				t.Fatalf("Cancel accepted SSH exit -1 from %q: %v", trigger, err)
			}
		})
	}
}

// TestCancelNeverStopsTheBareUnit: `systemctl stop kensa-rollback-<uuid>`
// resolves to the .service, and once the timer has elapsed that service IS the
// rollback. Stopping it mid-flight leaves the host partially reverted, which is
// worse than either finishing or never starting.
//
// @spec deadman-timer
// @ac AC-19
func TestCancelNeverStopsTheBareUnit(t *testing.T) {
	t.Run("deadman-timer/AC-19", func(t *testing.T) {})

	tp := bothSchedulersTP()
	a := deadman.New(120*time.Second, handler.Default())
	txn := uuid.New()
	if _, _, err := a.Arm(context.Background(), tp, txn, realPreStates()); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	if err := a.Cancel(context.Background(), tp, txn); err != nil {
		t.Fatalf("Cancel: %v", err)
	}

	for _, ran := range tp.Runs {
		for _, field := range strings.Split(ran, ";") {
			field = strings.TrimSpace(field)
			if !strings.HasPrefix(field, "systemctl stop ") {
				continue
			}
			if !strings.Contains(field, ".timer") {
				t.Errorf("cancel stops a bare unit name, which resolves to the "+
					".service and would kill a rollback in flight: %q", field)
			}
		}
	}
}

// TestAtJobMatchIsAnchoredAtBothEnds: real atq output is
// "73\tSun Aug  2 18:25:00 2026 a root". A bare substring test for "3" matches
// job 73; a tab-suffixed test for "3\t" still does. The tab closes the prefix
// collision (4 against 42) and leaves the suffix one wide open, so the ID must
// be anchored at the line start as well.
//
// @spec deadman-timer
// @ac AC-04
func TestAtJobMatchIsAnchoredAtBothEnds(t *testing.T) {
	t.Run("deadman-timer/AC-04", func(t *testing.T) {})

	// atq reports job 42 only; at claims to have queued job 2. The suffix
	// collision (2 inside 42) is what a tab-only anchor misses.
	tp := atHostTP()
	inner := tp.Hook
	tp.Hook = func(cmd string) (*api.CommandResult, bool) {
		if strings.Contains(cmd, "| at now +") {
			return &api.CommandResult{Stdout: "job 2 at Thu Apr 15 12:00:00 2026"}, true
		}
		if inner != nil {
			return inner(cmd)
		}
		return nil, false
	}

	a := deadman.New(120*time.Second, handler.Default())
	_, _, err := a.Arm(context.Background(), tp, uuid.New(), realPreStates())
	if err == nil {
		t.Fatal("Arm succeeded although job 2 is absent from atq; job 42 in the " +
			"queue satisfied a suffix-unanchored match, passing the last gate before apply")
	}
}
