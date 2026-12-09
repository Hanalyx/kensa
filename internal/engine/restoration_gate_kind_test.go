package engine_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/engine/deadman"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/store"
)

// entryOn prepares an interrupted one-step entry on the fixture's host that
// wrote content to one of its files. Its pre-state is the file as it is
// now, so a later entry on the same file starts from this one's change.
// legs are recorded for it; unknown marks its completion unknown.
func entryOn(t *testing.T, f *cancellationFixture, file int, content string, legs []store.DeadmanLeg, unknown bool) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	step := api.Step{Index: 0, Mechanism: "file_content", Params: api.Params{"path": f.files[file], "content": content, "mode": "0600"}}
	pre, err := filecontent.New().Capture(ctx, f.transport, step.Params)
	if err != nil {
		t.Fatal(err)
	}
	pre.StepIndex = 0
	id := uuid.New()
	if err := f.store.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: engine.FakeObservedIdentity(engine.FakeTargetIdentity), TxnID: id, HostID: f.txn.HostID, RuleID: "entry-" + content, Transactional: true,
		Phase: "applying", Cursor: 0, Intent: []api.Step{step}, CreatedAt: time.Now().UTC()}, []api.PreState{*pre}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.files[file], []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(legs) > 0 {
		if err := f.store.RecordDeadman(ctx, id, legs, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	if unknown {
		// What the engine records once step 0 was dispatched: it is pending.
		if err := f.store.MarkQuiescenceUnknown(ctx, id, store.Resolution{Pending: []int{0}, DeadmanLegs: legs, WorkQuiescenceUnknown: true}); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

func atLeg(job string) []store.DeadmanLeg { return []store.DeadmanLeg{{Scheduler: "at", JobID: job}} }

// settled reports whether a transaction's restoration is recorded with
// nothing pending.
func settled(t *testing.T, f *cancellationFixture, id uuid.UUID) bool {
	t.Helper()
	m, err := f.store.LoadResolution(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return m == nil || m.Resolved
}

func fileIs(t *testing.T, f *cancellationFixture, file int, want string) {
	t.Helper()
	if got, _ := os.ReadFile(f.files[file]); string(got) != want {
		t.Fatalf("file %d is %q, want %q", file, got, want)
	}
}

// legsStay never confirms a recorded leg gone.
type legsStay struct{}

func (legsStay) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	return "", 0, nil
}
func (legsStay) Cancel(context.Context, api.Transport, uuid.UUID) error { return nil }
func (legsStay) CancelRecorded(_ context.Context, _ api.Transport, _ uuid.UUID, legs []store.DeadmanLeg) (engine.RecordedCancel, error) {
	return engine.RecordedCancel{Remaining: legs}, errors.New("the timer may still be live")
}

// rootSession answers id -u as a root session does; every other command
// runs on the fixture's /bin/sh.
type rootSession struct{ *cancellationTransport }

func (r rootSession) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if strings.TrimSpace(cmd) == "id -u" {
		return &api.CommandResult{Stdout: "0\n"}, nil
	}
	return r.cancellationTransport.Run(ctx, cmd)
}

// bareHost is a root session on a host where no deadman ever ran, whatever
// the machine running the test has: the deadman's directories are under an
// empty temporary root, systemd is not PID 1, and at(1) has an empty queue.
type bareHost struct {
	rootSession
	root, bin string
}

func newBareHost(t *testing.T, tr *cancellationTransport) bareHost {
	t.Helper()
	h := bareHost{rootSession: rootSession{tr}, root: t.TempDir(), bin: t.TempDir()}
	for name, body := range map[string]string{"atq": "#!/bin/sh\nexit 0\n", "atrm": "#!/bin/sh\nexit 1\n"} {
		if err := os.WriteFile(filepath.Join(h.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func (h bareHost) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	host := false
	for _, p := range []string{"/var/lib/kensa", "/run/kensa", "/run/systemd/system", "atq", "atrm"} {
		host = host || strings.Contains(cmd, p)
	}
	if !host {
		return h.rootSession.Run(ctx, cmd)
	}
	for _, p := range []string{"/var/lib/kensa", "/run/kensa", "/run/systemd/system"} {
		cmd = strings.ReplaceAll(cmd, p, h.root+p)
	}
	return h.rootSession.Run(ctx, "PATH="+h.bin+":$PATH; export PATH; "+cmd)
}

// The restoration gate has its own kind. An unconfirmed arm's opaque leg,
// recorded with its completion known, is a possibly live timer and never an
// idle gate: another entry's restoration stays refused. The gate itself is
// released without asking the host, so the real deadman releases it on a
// host where no deadman ever ran.
//
// @spec recovery-replay
// @ac AC-28
func TestTheRestorationGateHasItsOwnKind(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-28")
	ctx := context.Background()

	t.Run("the gate is not an opaque leg", func(t *testing.T) {
		id := uuid.New()
		if gate := store.RestorationGate(id); gate.Scheduler == "opaque" || gate == (store.DeadmanLeg{Scheduler: "opaque", JobID: id.String()}) {
			t.Fatalf("the restoration gate is the same value as an unconfirmed arm's leg: %+v", gate)
		}
	})

	t.Run("an arm's opaque leg with completion known refuses another restoration", func(t *testing.T) {
		f := newCancellationFixture(t, engine.WithDeadman(legsStay{}))
		armed := entryOn(t, f, 1, "by the armed run\n", nil, false)
		if err := f.store.RecordDeadman(ctx, armed, []store.DeadmanLeg{{Scheduler: "opaque", JobID: armed.String()}}, time.Time{}); err != nil {
			t.Fatal(err)
		}
		later := entryOn(t, f, 0, "by later work\n", nil, false)
		report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range report.Results {
			if r.TransactionID == later {
				t.Fatalf("%s was restored while another transaction's arm leg may still be live", later)
			}
		}
		fileIs(t, f, 0, "by later work\n")
	})

	withRealDeadman := func(t *testing.T) *cancellationFixture {
		t.Helper()
		return preparedEntry(t, false, engine.WithDeadman(deadman.New(0, nil)))
	}
	t.Run("a clean failure, then a plain recover, with the real deadman", func(t *testing.T) {
		f := withRealDeadman(t)
		tr := rootSession{f.transport}
		f.rearm("partial")
		if _, err := f.engine.RecoverReport(ctx, tr, f.txn.HostID); err != nil {
			t.Fatal(err)
		}
		f.rearm("")
		report, err := f.engine.RecoverReport(ctx, tr, f.txn.HostID)
		if err != nil || len(report.Results) != 1 || report.Results[0].Status != api.StatusRolledBack {
			t.Fatalf("the plain recover did not resume the clean failure: %+v %v", report, err)
		}
		f.expectFile(t, 0, true)
		if r := workOn(t, f.engine, f); r.Status != api.StatusCommitted {
			t.Fatalf("new work was not admitted after the restoration: %+v %v", r, r.Error)
		}
	})
	t.Run("a killed restoration, then the acknowledgment, with the real deadman", func(t *testing.T) {
		f := withRealDeadman(t)
		killed := snapshotOnRestore(t, f, "")
		if _, err := f.engine.RecoverReport(ctx, rootSession{f.transport}, f.txn.HostID); err != nil {
			t.Fatal(err)
		}
		next, _ := afterTheKill(t, killed, engine.WithDeadman(deadman.New(0, nil)))
		if err := os.WriteFile(f.files[0], []byte("changed\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		f.rearm("")
		report, err := next.RecoverAcknowledged(ctx, rootSession{f.transport}, f.txn.HostID, f.txn.ID)
		if err != nil || len(report.Results) != 1 {
			t.Fatalf("the acknowledgment did not resume the killed restoration: %+v %v", report, err)
		}
		f.expectFile(t, 0, true)
	})
	t.Run("an at leg on a host without /var/lib/kensa, with the real deadman", func(t *testing.T) {
		f := withRealDeadman(t)
		if err := f.store.RecordDeadman(ctx, f.txn.ID, atLeg("7"), time.Time{}); err != nil {
			t.Fatal(err)
		}
		report, err := f.engine.RecoverReport(ctx, newBareHost(t, f.transport), f.txn.HostID)
		if err != nil || len(report.Results) != 1 || report.Results[0].Status != api.StatusRecovered {
			t.Fatalf("a host that never had a deadman directory could not confirm the at leg gone: %+v %v", report, err)
		}
		f.expectFile(t, 0, true)
	})
}
