package deadman

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/store"
)

// RecordedCancel is the outcome of canceling a transaction's recorded
// deadman legs; see [engine.RecordedCancel].
type RecordedCancel = engine.RecordedCancel

// CancelRecorded cancels a transaction's deadman legs from their record
// alone, for a process that did not arm them, such as recovery. Only a
// positive answer counts: a leg stays in Remaining unless the host answered
// that it is gone. A command with no answer (a transport error, no result,
// exit 255 or a negative exit), an unreadable unit state, an unreadable
// fired marker, a failed atq or at -c, or a kill -0 that is refused keeps
// it.
//
// The answers are positive only from root: another user's at jobs, the
// fired marker and the rollback's lock all read as absent to a non-root
// session. Unless the session says it is root (id -u prints 0), every leg
// is kept and the cancel refuses.
//
// An at leg is found by the fired marker its job body carries, never by its
// job number alone: at(1) reuses numbers. A job without the marker is
// never removed, and the leg is gone once no queued job carries it.
//
// A leg reads as gone on any machine that has no such timer, including a
// machine other than the one that armed it. This does not establish which
// machine the transport reached.
//
// Agent legs, and the sentinel of an agent arm, live in the memory of the
// kensa agent process on the host and cannot be canceled from here; they
// always remain.
func (a *Armer) CancelRecorded(ctx context.Context, transport api.Transport, txnID uuid.UUID, legs []store.DeadmanLeg) (RecordedCancel, error) {
	out := RecordedCancel{}
	if len(legs) == 0 {
		return out, nil
	}
	transport = armCleanupTransport{transport}
	keep := func(leg store.DeadmanLeg, problem string) {
		out.Remaining = append(out.Remaining, leg)
		out.Problems = append(out.Problems, problem)
	}
	// The restoration gate is no timer: it is gone without asking the host.
	timers := legs[:0:0]
	for _, leg := range legs {
		if !store.IsRestorationGate(leg) {
			timers = append(timers, leg)
		}
	}
	legs = timers
	if len(legs) == 0 {
		return out, nil
	}
	hostLegs := false
	for _, leg := range legs {
		hostLegs = hostLegs || !store.IsAgentHeld(leg)
	}
	if hostLegs {
		if err := requireRoot(ctx, transport); err != nil {
			for _, leg := range legs {
				keep(leg, err.Error())
			}
			return out, fmt.Errorf("deadman: no recorded leg of %s is confirmed gone: %w", txnID, err)
		}
	}
	fired, err := firedMarkerAnswered(ctx, transport, txnID)
	if err != nil {
		for _, leg := range legs {
			keep(leg, fmt.Sprintf("the fired marker could not be read: %v", err))
		}
		return out, fmt.Errorf("deadman: the host gave no usable answer, so no recorded leg of %s is confirmed gone: %w", txnID, err)
	}
	out.Fired = fired

	unit := fmt.Sprintf("kensa-rollback-%s", txnID)
	script := fmt.Sprintf("%s/kensa-rollback-%s.sh", scriptDir, txnID)
	for _, leg := range legs {
		var problem error
		if store.IsAgentHeld(leg) {
			keep(leg, "an agent leg cannot be canceled by recovery")
			continue
		}
		switch leg.Scheduler {
		case string(schedulerSystemdRun):
			problem = cancelRecordedUnit(ctx, transport, leg.JobID)
		case string(schedulerAt):
			// By the marker the job body carries: the recorded number
			// may now name another job.
			problem = cancelAtJobsCarrying(ctx, transport, firedMarkerPath(txnID))
		default:
			// arming, opaque or unknown: every timer the arm could have set
			// is found by its deterministic name.
			problem = cancelRecordedUnit(ctx, transport, unit)
			if problem == nil {
				problem = cancelAtJobsCarrying(ctx, transport, script)
			}
		}
		if problem != nil {
			keep(leg, problem.Error())
		}
	}

	// The marker is read again: a leg can fire while the others are stopped.
	firedAfter, err := firedMarkerAnswered(ctx, transport, txnID)
	if err != nil {
		out.Remaining, out.Problems = nil, nil
		for _, leg := range legs {
			keep(leg, fmt.Sprintf("the fired marker could not be reread: %v", err))
		}
		return out, fmt.Errorf("deadman: the fired marker of %s could not be reread: %w", txnID, err)
	}
	out.Fired = out.Fired || firedAfter
	if out.Fired {
		// A fired rollback may still be running. Its legs count as gone
		// only once no copy of the script holds the lock.
		if err := rollbackNotRunning(ctx, transport, txnID); err != nil {
			out.Remaining, out.Problems = nil, nil
			for _, leg := range legs {
				keep(leg, err.Error())
			}
			return out, err
		}
	}
	if len(out.Remaining) > 0 {
		return out, fmt.Errorf("deadman: %d of %d recorded legs of %s are not confirmed gone: %s",
			len(out.Remaining), len(legs), txnID, strings.Join(out.Problems, "; "))
	}
	return out, nil
}

// cancelRecordedUnit stops a recorded systemd-run timer and confirms both
// of its units are gone. A host whose PID 1 is not systemd (no
// /run/systemd/system) has no such unit: a transient unit lives only in a
// running systemd. A host running systemd whose session finds no systemctl
// gives no answer: the unit may be armed.
func cancelRecordedUnit(ctx context.Context, transport api.Transport, unit string) error {
	res, err := transport.Run(ctx, "if [ ! -d /run/systemd/system ]; then echo __SYSTEMD_NOT_PID1__; "+
		"elif command -v systemctl >/dev/null 2>&1; then echo __SYSTEMCTL__; else echo __SYSTEMCTL_MISSING__; fi")
	if err != nil {
		return fmt.Errorf("systemctl probe: %w", err)
	}
	switch {
	case strings.Contains(res.Stdout, "__SYSTEMCTL_MISSING__"):
		return fmt.Errorf("systemctl is not on the session's PATH but systemd is running (/run/systemd/system exists), so whether unit %s is armed is unknown; put systemctl on the PATH", unit)
	case strings.Contains(res.Stdout, "__SYSTEMD_NOT_PID1__"):
		return nil
	case !strings.Contains(res.Stdout, "__SYSTEMCTL__"):
		return fmt.Errorf("systemctl probe gave no usable answer")
	}
	return cancelOne(ctx, transport, scheduledJob{scheduler: schedulerSystemdRun, jobID: unit}, nil)
}

// requireRoot asks the session who it is. Only an explicit uid of 0 lets a
// cancel count anything gone.
func requireRoot(ctx context.Context, transport api.Transport) error {
	res, err := transport.Run(ctx, "id -u")
	if err != nil {
		return fmt.Errorf("whether the host session is root is unknown (%v); rerun with --sudo", err)
	}
	if uid := strings.TrimSpace(res.Stdout); !res.OK() || uid != "0" {
		return fmt.Errorf("the host session is not root (id -u printed %q, exit %d), so other users' at jobs, the fired marker and the rollback's lock cannot all be read; rerun with --sudo", uid, res.ExitCode)
	}
	return nil
}

// atJobsCarrying lists the at jobs whose body contains token. A host
// without atq and without an at spool has none. An atq missing beside an at
// spool, an atq that fails, a job whose body cannot be read or is empty, a
// cut that fails or lists no job from a queue that has one, and a grep that
// neither matches nor fails to match, or that misses the body's own first
// line, are each no answer.
func atJobsCarrying(ctx context.Context, transport api.Transport, token string) ([]string, error) {
	cmd := fmt.Sprintf("NL=$(printf '\\nx'); NL=${NL%%x}; "+
		"if command -v atq >/dev/null 2>&1; then "+
		"Q=$(atq) || { echo __ATQ_FAILED__; exit 0; }; "+
		"J=$(printf '%%s\\n' \"$Q\" | cut -f1) || { echo __CUT_FAILED__; exit 0; }; "+
		"if [ -n \"$Q\" ] && [ -z \"$J\" ]; then echo __CUT_FAILED__; exit 0; fi; "+
		"for j in $J; do "+
		"B=$(at -c \"$j\" 2>/dev/null) || { echo \"__AT_C_FAILED__:$j\"; continue; }; "+
		"[ -n \"$B\" ] || { echo \"__AT_C_FAILED__:$j\"; continue; }; "+
		"F=${B%%%%\"$NL\"*}; "+
		"printf '%%s\\n' \"$B\" | grep -qF -- \"$F\" || { echo \"__GREP_FAILED__:$j\"; continue; }; "+
		"printf '%%s\\n' \"$B\" | grep -qF -- %s; r=$?; "+
		"if [ \"$r\" = 0 ]; then echo \"job:$j\"; elif [ \"$r\" != 1 ]; then echo \"__GREP_FAILED__:$j\"; fi; done; "+
		"echo __ATQ_DONE__; "+
		"elif [ -e /var/spool/at ] || [ -e /var/spool/cron/atjobs ]; then echo __ATQ_MISSING__; "+
		"else echo __NO_AT__; fi",
		shellQuote(token))
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("at job search: %w", err)
	}
	var jobs, unread, unsearched []string
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if id, ok := strings.CutPrefix(line, "job:"); ok && id != "" {
			jobs = append(jobs, id)
		}
		if id, ok := strings.CutPrefix(line, "__AT_C_FAILED__:"); ok {
			unread = append(unread, id)
		}
		if id, ok := strings.CutPrefix(line, "__GREP_FAILED__:"); ok {
			unsearched = append(unsearched, id)
		}
	}
	switch {
	case strings.Contains(res.Stdout, "__ATQ_MISSING__"):
		return nil, fmt.Errorf("atq is not on the session's PATH but an at spool (/var/spool/at or /var/spool/cron/atjobs) exists, so the at queue is unknown; put atq on the PATH, or, if at was uninstalled, its spool is what keeps this answer unknown")
	case strings.Contains(res.Stdout, "__ATQ_FAILED__"):
		return nil, fmt.Errorf("atq failed, so the at queue is unknown")
	case strings.Contains(res.Stdout, "__CUT_FAILED__"):
		return nil, fmt.Errorf("the at queue's job numbers could not be read, so the at queue is unknown")
	case len(unread) > 0:
		return nil, fmt.Errorf("at -c could not read, or printed nothing for, the bodies of at jobs %s, so whether they run this transaction's rollback is unknown", strings.Join(unread, ", "))
	case len(unsearched) > 0:
		return nil, fmt.Errorf("grep could not search the bodies of at jobs %s (it failed, or did not find their own first line), so whether they run this transaction's rollback is unknown", strings.Join(unsearched, ", "))
	case !strings.Contains(res.Stdout, "__ATQ_DONE__") && !strings.Contains(res.Stdout, "__NO_AT__"):
		return nil, fmt.Errorf("at job search gave no usable answer")
	}
	return jobs, nil
}

// cancelAtJobsCarrying removes every at job whose body contains token and
// confirms none is left. A job without the token is never removed.
func cancelAtJobsCarrying(ctx context.Context, transport api.Transport, token string) error {
	jobs, err := atJobsCarrying(ctx, transport, token)
	if err != nil {
		return err
	}
	for _, id := range jobs {
		if err := cancelOne(ctx, transport, scheduledJob{scheduler: schedulerAt, jobID: id}, nil); err != nil {
			return err
		}
	}
	left, err := atJobsCarrying(ctx, transport, token)
	if err != nil {
		return err
	}
	if len(left) > 0 {
		return fmt.Errorf("at jobs %s still carry %s", strings.Join(left, ", "), token)
	}
	return nil
}

// rollbackNotRunning confirms no copy of the transaction's rollback script
// holds its lock: the lock is absent, or its holder is no longer alive.
// A lock without a readable, non-empty pid may be one that is starting, and
// counts as running. Absence counts only from a lock directory the session
// can search, or, when that directory does not exist, under a nearest
// existing ancestor that is a real directory it can search, as for the
// fired marker.
func rollbackNotRunning(ctx context.Context, transport api.Transport, txnID uuid.UUID) error {
	lock := fmt.Sprintf("%s/kensa-rollback-%s.lock", lockDir, txnID)
	// kill -0 fails for a live process the session may not signal (EPERM)
	// as well as for a dead one. Only root's failure means the holder is
	// gone. An empty pid file is one caught mid-write, and a pid that cat
	// cannot print is unknown: both count as running.
	cmd := fmt.Sprintf("L=%s; D=%s; "+
		"if [ -d \"$L\" ]; then "+
		"if [ -r \"$L/pid\" ] && [ -s \"$L/pid\" ]; then P=$(cat \"$L/pid\") || P=; "+
		"if [ -z \"$P\" ]; then echo __RUNNING__; "+
		"elif kill -0 \"$P\" 2>/dev/null; then echo __RUNNING__; "+
		"elif [ \"$(id -u)\" = 0 ]; then echo __IDLE__; else echo __KILL_REFUSED__; fi; "+
		"else echo __RUNNING__; fi; "+
		"elif [ -e \"$L\" ] || [ -L \"$L\" ]; then echo __RUNNING__; "+
		"elif [ -d \"$D\" ] && [ -x \"$D\" ]; then echo __IDLE__; "+
		"elif [ -e \"$D\" ] || [ -L \"$D\" ]; then echo __LOCK_UNREADABLE__; "+
		"else A=$D; while [ ! -e \"$A\" ] && [ ! -L \"$A\" ] && [ \"$A\" != / ]; do A=${A%%/*}; [ -z \"$A\" ] && A=/; done; "+
		"if [ ! -L \"$A\" ] && [ -d \"$A\" ] && [ -x \"$A\" ]; then echo __IDLE__; else echo __LOCK_UNREADABLE__; fi; fi",
		shellQuote(lock), shellQuote(lockDir))
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return fmt.Errorf("deadman: whether the fired rollback of %s still runs is unknown: %w", txnID, err)
	}
	if strings.Contains(res.Stdout, "__IDLE__") {
		return nil
	}
	if strings.Contains(res.Stdout, "__RUNNING__") {
		return fmt.Errorf("deadman: the fired rollback of %s may still be running", txnID)
	}
	if strings.Contains(res.Stdout, "__LOCK_UNREADABLE__") {
		return fmt.Errorf("deadman: the rollback lock directory %s cannot be searched, so whether the fired rollback of %s still runs is unknown", lockDir, txnID)
	}
	if strings.Contains(res.Stdout, "__KILL_REFUSED__") {
		return fmt.Errorf("deadman: kill -0 was refused for the lock holder of %s, so the fired rollback may still be running", txnID)
	}
	return fmt.Errorf("deadman: whether the fired rollback of %s still runs gave no usable answer", txnID)
}

// firedMarkerAnswered reads the fired marker and accepts only an explicit
// answer either way: a reply that says neither is an error.
//
// test -e is false for a marker in a directory the session cannot search,
// so absence counts only from a directory it can search. A host where no
// deadman ever ran has no marker directory, and often no /var/lib/kensa:
// there the marker cannot exist when the nearest existing ancestor is a
// real directory, not a symlink, that the session can search. The walk-up
// uses only the shell: it strips one path component at a time and stops at
// /, which reads as no answer unless it is a directory the session can
// search.
func firedMarkerAnswered(ctx context.Context, transport api.Transport, txnID uuid.UUID) (bool, error) {
	res, err := transport.Run(ctx, fmt.Sprintf("M=%s; D=%s; "+
		"if [ -e \"$M\" ]; then echo __FIRED__; "+
		"elif [ -d \"$D\" ] && [ -x \"$D\" ]; then echo __NOT_FIRED__; "+
		"elif [ -e \"$D\" ] || [ -L \"$D\" ]; then echo __MARKER_UNREADABLE__; "+
		"else A=$D; while [ ! -e \"$A\" ] && [ ! -L \"$A\" ] && [ \"$A\" != / ]; do A=${A%%/*}; [ -z \"$A\" ] && A=/; done; "+
		"if [ ! -L \"$A\" ] && [ -d \"$A\" ] && [ -x \"$A\" ]; then echo __NOT_FIRED__; "+
		"else echo \"__ANCESTOR_UNREADABLE__:$A\"; fi; fi",
		shellQuote(firedMarkerPath(txnID)), shellQuote(scriptDir)))
	if err != nil {
		return false, err
	}
	switch {
	case strings.Contains(res.Stdout, "__MARKER_UNREADABLE__"):
		return false, fmt.Errorf("the fired marker's directory %s exists but cannot be searched", scriptDir)
	case strings.Contains(res.Stdout, "__ANCESTOR_UNREADABLE__:"):
		ancestor := strings.TrimSpace(res.Stdout[strings.Index(res.Stdout, "__ANCESTOR_UNREADABLE__:")+len("__ANCESTOR_UNREADABLE__:"):])
		return false, fmt.Errorf("the fired marker's directory %s does not exist, and its nearest existing ancestor %s is not a directory this session can search", scriptDir, ancestor)
	case strings.Contains(res.Stdout, "__NOT_FIRED__"):
		return false, nil
	case strings.Contains(res.Stdout, "__FIRED__"):
		return true, nil
	}
	return false, fmt.Errorf("the fired-marker check gave no usable answer")
}
