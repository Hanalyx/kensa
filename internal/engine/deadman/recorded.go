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
// exit 255 or a negative exit), an unreadable unit state, or an unreadable
// fired marker keeps it.
//
// A leg reads as gone on any machine that has no such timer, including a
// machine other than the one that armed it. This does not establish which
// machine the transport reached.
//
// Agent legs live in the memory of the kensa agent process on the host and
// cannot be canceled from here; they always remain.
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
		switch leg.Scheduler {
		case "agent":
			keep(leg, "an agent leg cannot be canceled by recovery")
			continue
		case string(schedulerSystemdRun):
			problem = cancelRecordedUnit(ctx, transport, leg.JobID)
		case string(schedulerAt):
			if leg.JobID != "" {
				problem = cancelRecordedAtJob(ctx, transport, leg.JobID)
			} else {
				problem = cancelAtJobsByScript(ctx, transport, script)
			}
		default:
			// arming, opaque or unknown: every timer the arm could have set
			// is found by its deterministic name.
			problem = cancelRecordedUnit(ctx, transport, unit)
			if problem == nil {
				problem = cancelAtJobsByScript(ctx, transport, script)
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
// of its units are gone. A host without systemctl has no such unit.
func cancelRecordedUnit(ctx context.Context, transport api.Transport, unit string) error {
	res, err := transport.Run(ctx, "command -v systemctl >/dev/null 2>&1 && echo __SYSTEMCTL__ || echo __NO_SYSTEMCTL__")
	if err != nil {
		return fmt.Errorf("systemctl probe: %w", err)
	}
	switch {
	case strings.Contains(res.Stdout, "__NO_SYSTEMCTL__"):
		return nil
	case !strings.Contains(res.Stdout, "__SYSTEMCTL__"):
		return fmt.Errorf("systemctl probe gave no usable answer")
	}
	return cancelOne(ctx, transport, scheduledJob{scheduler: schedulerSystemdRun, jobID: unit}, nil)
}

// cancelRecordedAtJob removes a recorded at job and confirms it is gone. A
// job atq no longer lists is gone already.
func cancelRecordedAtJob(ctx context.Context, transport api.Transport, jobID string) error {
	res, err := transport.Run(ctx, "atq 2>/dev/null")
	if err != nil {
		return fmt.Errorf("atq: %w", err)
	}
	if !res.OK() {
		return fmt.Errorf("atq failed (exit %d)", res.ExitCode)
	}
	if !atqListsJob(res.Stdout, jobID) {
		return nil
	}
	return cancelOne(ctx, transport, scheduledJob{scheduler: schedulerAt, jobID: jobID}, nil)
}

// atJobsByScript lists the at jobs whose body runs script. A host without
// atq has none.
func atJobsByScript(ctx context.Context, transport api.Transport, script string) ([]string, error) {
	cmd := fmt.Sprintf("if command -v atq >/dev/null 2>&1; then for j in $(atq | cut -f1); do at -c \"$j\" 2>/dev/null | grep -qF -- %s && echo \"job:$j\"; done; echo __ATQ_DONE__; else echo __NO_AT__; fi",
		shellQuote(script))
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("at job search: %w", err)
	}
	if !strings.Contains(res.Stdout, "__ATQ_DONE__") && !strings.Contains(res.Stdout, "__NO_AT__") {
		return nil, fmt.Errorf("at job search gave no usable answer")
	}
	var jobs []string
	for _, line := range strings.Split(res.Stdout, "\n") {
		if id, ok := strings.CutPrefix(strings.TrimSpace(line), "job:"); ok && id != "" {
			jobs = append(jobs, id)
		}
	}
	return jobs, nil
}

// cancelAtJobsByScript removes every at job that runs script and confirms
// none is left.
func cancelAtJobsByScript(ctx context.Context, transport api.Transport, script string) error {
	jobs, err := atJobsByScript(ctx, transport, script)
	if err != nil {
		return err
	}
	for _, id := range jobs {
		if err := cancelOne(ctx, transport, scheduledJob{scheduler: schedulerAt, jobID: id}, nil); err != nil {
			return err
		}
	}
	left, err := atJobsByScript(ctx, transport, script)
	if err != nil {
		return err
	}
	if len(left) > 0 {
		return fmt.Errorf("at jobs %s still run %s", strings.Join(left, ", "), script)
	}
	return nil
}

// rollbackNotRunning confirms no copy of the transaction's rollback script
// holds its lock: the lock is absent, or its holder is no longer alive.
// A lock without a readable pid may be one that is starting, and counts as
// running.
func rollbackNotRunning(ctx context.Context, transport api.Transport, txnID uuid.UUID) error {
	lock := fmt.Sprintf("%s/kensa-rollback-%s.lock", lockDir, txnID)
	cmd := fmt.Sprintf("L=%s; if [ ! -d \"$L\" ]; then echo __IDLE__; elif [ -r \"$L/pid\" ] && ! kill -0 \"$(cat \"$L/pid\")\" 2>/dev/null; then echo __IDLE__; else echo __RUNNING__; fi",
		shellQuote(lock))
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
	return fmt.Errorf("deadman: whether the fired rollback of %s still runs gave no usable answer", txnID)
}

// firedMarkerAnswered reads the fired marker and accepts only an explicit
// answer either way: a reply that says neither is an error.
func firedMarkerAnswered(ctx context.Context, transport api.Transport, txnID uuid.UUID) (bool, error) {
	res, err := transport.Run(ctx, fmt.Sprintf("test -e %s && echo __FIRED__ || echo __NOT_FIRED__", shellQuote(firedMarkerPath(txnID))))
	if err != nil {
		return false, err
	}
	switch {
	case strings.Contains(res.Stdout, "__NOT_FIRED__"):
		return false, nil
	case strings.Contains(res.Stdout, "__FIRED__"):
		return true, nil
	}
	return false, fmt.Errorf("the fired-marker check gave no usable answer")
}
