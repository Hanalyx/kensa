package deadman_test

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine/deadman"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// scriptedHost answers each command from a rule list; a command no rule
// answers fails the test, so every command the cancel sends is accounted
// for. It answers id -u as root.
type scriptedHost struct {
	t     *testing.T
	rules []func(cmd string) (*api.CommandResult, error, bool)
	runs  []string
}

func (h *scriptedHost) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	h.runs = append(h.runs, cmd)
	if cmd == "id -u" {
		// A scripted host is a root session.
		return out("0\n"), nil
	}
	for _, r := range h.rules {
		if res, err, ok := r(cmd); ok {
			return res, err
		}
	}
	h.t.Fatalf("unanswered command: %s", cmd)
	return nil, nil
}
func (h *scriptedHost) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (h *scriptedHost) Get(context.Context, string, string) error              { return nil }
func (h *scriptedHost) Close() error                                           { return nil }
func (h *scriptedHost) ControlChannelSensitive() bool                          { return false }

func on(part string, res *api.CommandResult) func(string) (*api.CommandResult, error, bool) {
	return func(cmd string) (*api.CommandResult, error, bool) {
		if strings.Contains(cmd, part) {
			return res, nil, true
		}
		return nil, nil, false
	}
}

func out(s string) *api.CommandResult { return &api.CommandResult{Stdout: s} }

var (
	notFired   = on("echo __NOT_FIRED__", out("__NOT_FIRED__"))
	hasCtl     = on("command -v systemctl", out("__SYSTEMCTL__"))
	stopOK     = on("systemctl stop", out(""))
	unitGone   = on("systemctl show -p LoadState -p ActiveState -p Job", out("LoadState=not-found\nActiveState=inactive\nJob=\n"))
	noAtJobs   = on("Q=$(atq)", out("__ATQ_DONE__\n"))
	lockIdle   = on("kill -0", out("__IDLE__"))
	lockActive = on("kill -0", out("__RUNNING__"))
)

// CancelRecorded counts a recorded leg gone only on a positive answer from
// the host, reports a fired rollback as fired, and keeps every leg it
// cannot confirm.
//
// @spec deadman-timer
// @ac AC-22
func TestCancelRecordedCountsOnlyPositiveAnswers(t *testing.T) {
	t.Log("// @spec deadman-timer\n// @ac AC-22")
	txn := uuid.New()
	unit := "kensa-rollback-" + txn.String()
	sd := store.DeadmanLeg{Scheduler: "systemd-run", JobID: unit}
	at := store.DeadmanLeg{Scheduler: "at", JobID: "42", Marker: "/m"}
	for _, c := range []struct {
		name      string
		legs      []store.DeadmanLeg
		rules     []func(string) (*api.CommandResult, error, bool)
		remaining int
		fired     bool
		wantErr   bool
	}{
		{"a systemd leg confirmed gone", []store.DeadmanLeg{sd}, []func(string) (*api.CommandResult, error, bool){notFired, hasCtl, stopOK, unitGone}, 0, false, false},
		{"an at leg no queued job carries", []store.DeadmanLeg{at}, []func(string) (*api.CommandResult, error, bool){notFired, noAtJobs}, 0, false, false},
		{"a unit state without Job", []store.DeadmanLeg{sd}, []func(string) (*api.CommandResult, error, bool){notFired, hasCtl, stopOK,
			on("systemctl show", out("LoadState=not-found\nActiveState=inactive\n"))}, 1, false, true},
		{"a marker probe with exit 255", []store.DeadmanLeg{sd, at}, []func(string) (*api.CommandResult, error, bool){
			on("__NOT_FIRED__", &api.CommandResult{ExitCode: 255})}, 2, false, true},
		{"a marker probe with an empty reply", []store.DeadmanLeg{sd}, []func(string) (*api.CommandResult, error, bool){
			on("__NOT_FIRED__", out(""))}, 1, false, true},
		{"a transport error on the unit check", []store.DeadmanLeg{sd}, []func(string) (*api.CommandResult, error, bool){notFired, hasCtl, stopOK,
			func(cmd string) (*api.CommandResult, error, bool) {
				if strings.Contains(cmd, "systemctl show") {
					return nil, errors.New("connection reset"), true
				}
				return nil, nil, false
			}}, 1, false, true},
		{"an agent leg", []store.DeadmanLeg{{Scheduler: "agent", JobID: txn.String()}}, []func(string) (*api.CommandResult, error, bool){notFired}, 1, false, true},
		// The host shows nothing for an agent arm's sentinel: its timer
		// would be in the agent's memory. It stays.
		{"an agent arm's sentinel with nothing on the host", []store.DeadmanLeg{{Scheduler: store.AgentArmingScheduler, JobID: txn.String(), BootID: "b"}},
			[]func(string) (*api.CommandResult, error, bool){notFired, hasCtl, stopOK, unitGone, noAtJobs}, 1, false, true},
		{"an opaque leg with nothing on the host", []store.DeadmanLeg{{Scheduler: "opaque", JobID: txn.String()}},
			[]func(string) (*api.CommandResult, error, bool){notFired, hasCtl, stopOK, unitGone, noAtJobs}, 0, false, false},
		{"an opaque leg whose at job is found by its script", []store.DeadmanLeg{{Scheduler: "opaque", JobID: txn.String()}},
			[]func(string) (*api.CommandResult, error, bool){notFired, hasCtl, stopOK, unitGone, func() func(string) (*api.CommandResult, error, bool) {
				searched := 0
				return func(cmd string) (*api.CommandResult, error, bool) {
					switch {
					case strings.Contains(cmd, "Q=$(atq)"):
						searched++
						if searched == 1 {
							return out("job:7\n__ATQ_DONE__\n"), nil, true
						}
						return out("__ATQ_DONE__\n"), nil, true
					case strings.HasPrefix(cmd, "atrm"):
						return out(""), nil, true
					case strings.HasPrefix(cmd, "atq"):
						return out(""), nil, true
					}
					return nil, nil, false
				}
			}()}, 0, false, false},
		{"a fired rollback that has finished", []store.DeadmanLeg{sd}, []func(string) (*api.CommandResult, error, bool){
			on("__NOT_FIRED__", out("__FIRED__")), hasCtl, stopOK, unitGone, lockIdle}, 0, true, false},
		{"a fired rollback that may still run", []store.DeadmanLeg{sd}, []func(string) (*api.CommandResult, error, bool){
			on("__NOT_FIRED__", out("__FIRED__")), hasCtl, stopOK, unitGone, lockActive}, 1, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			host := &scriptedHost{t: t, rules: c.rules}
			got, err := deadman.New(0, handler.Default()).CancelRecorded(context.Background(), host, txn, c.legs)
			if (err != nil) != c.wantErr || len(got.Remaining) != c.remaining || got.Fired != c.fired {
				t.Fatalf("remaining=%d fired=%v err=%v; want remaining=%d fired=%v error=%v\nruns: %q",
					len(got.Remaining), got.Fired, err, c.remaining, c.fired, c.wantErr, host.runs)
			}
			if len(got.Problems) != len(got.Remaining) {
				t.Fatalf("a kept leg has no reason: %+v", got)
			}
		})
	}
}
