package engine

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// recordedTimer cancels recorded legs as told: confirmed gone, kept, or
// fired.
type recordedTimer struct {
	confirm bool
	fired   bool
	calls   int
}

func (*recordedTimer) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	return "", 0, nil
}
func (*recordedTimer) Cancel(context.Context, api.Transport, uuid.UUID) error { return nil }
func (d *recordedTimer) CancelRecorded(_ context.Context, _ api.Transport, _ uuid.UUID, legs []store.DeadmanLeg) (RecordedCancel, error) {
	d.calls++
	if d.confirm {
		return RecordedCancel{Fired: d.fired}, nil
	}
	problems := make([]string, len(legs))
	for i := range problems {
		problems[i] = "no answer"
	}
	return RecordedCancel{Remaining: legs, Problems: problems, Fired: d.fired}, errors.New("the host gave no usable answer")
}

// Recovery cancels a transaction's recorded deadman legs over its
// connection before it restores the host or acknowledges the transaction,
// and keeps every leg it cannot confirm gone: the gate stays, and new work
// on the host is refused.
//
// @spec recovery-replay
// @ac AC-23
func TestRecoveryCancelsRecordedLegsBeforeItClearsThem(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-23")
	ctx := context.Background()
	legs := []store.DeadmanLeg{{Scheduler: "at", JobID: "42", Marker: "/m"}}
	setup := func(t *testing.T, timer *recordedTimer, unknown bool) (*store.SQLite, *Engine, *FakeHandler, uuid.UUID) {
		s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		h := &FakeHandler{HandlerName: "owned", IsCapturable: true}
		reg := handler.NewRegistry()
		reg.Register(h)
		e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer))
		txn := &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "interrupted", Transactional: true, StartedAt: time.Now().UTC(),
			Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
		if err := e.prepare(ctx, txn, []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}}}, store.HostKeys{}, FakeObservedIdentity(FakeTargetIdentity)); err != nil {
			t.Fatal(err)
		}
		if err := s.RecordDeadman(ctx, txn.ID, legs, time.Time{}); err != nil {
			t.Fatal(err)
		}
		if unknown {
			if err := s.MarkQuiescenceUnknown(ctx, txn.ID, store.Resolution{QuiescenceUnknown: true, DeadmanLegs: legs}); err != nil {
				t.Fatal(err)
			}
		}
		return s, e, h, txn.ID
	}
	newWork := func(e *Engine, h *FakeHandler) *api.TransactionResult {
		r, _ := e.Run(ctx, NewFakeTransport(), &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "new", Transactional: true,
			Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}, false)
		return r
	}
	gated := func(r *api.TransactionResult) bool {
		var gate *RetainedDeadmanError
		return r != nil && r.Status == api.StatusErrored && errors.As(r.Error, &gate)
	}

	t.Run("recover confirms the legs gone, then restores", func(t *testing.T) {
		timer := &recordedTimer{confirm: true}
		s, e, h, id := setup(t, timer, false)
		report, err := e.RecoverReport(ctx, NewFakeTransport(), "h")
		if err != nil || len(report.Results) != 1 || len(report.Refusals) != 0 || timer.calls != 1 || len(report.LegsCanceled) != 1 {
			t.Fatalf("recovery did not cancel and restore: %+v, %v, calls=%d", report, err, timer.calls)
		}
		if m, _ := s.LoadResolution(ctx, id); m != nil && len(m.DeadmanLegs) != 0 {
			t.Fatalf("confirmed-gone legs are still recorded: %+v", m)
		}
		if r := newWork(e, h); gated(r) {
			t.Fatalf("new work is refused after the legs were confirmed gone: %v", r.Error)
		}
	})
	t.Run("recover cannot confirm the legs gone", func(t *testing.T) {
		timer := &recordedTimer{}
		s, e, h, id := setup(t, timer, false)
		report, err := e.RecoverReport(ctx, NewFakeTransport(), "h")
		if err != nil || len(report.Results) != 0 || len(report.Refusals) != 1 || timer.calls != 1 {
			t.Fatalf("recovery restored past legs it could not confirm gone: %+v, %v", report, err)
		}
		if d := report.Refusals[0].Findings[0].Detail; !strings.Contains(d, "could not be reached") || !strings.Contains(d, "gate stays") || !strings.Contains(d, "at job 42") {
			t.Fatalf("the refusal does not say the host was not reached and the gate stays: %s", d)
		}
		if m, _ := s.LoadResolution(ctx, id); m == nil || len(m.DeadmanLegs) != 1 {
			t.Fatalf("the unconfirmed legs were dropped: %+v", m)
		}
		if r := newWork(e, h); !gated(r) {
			t.Fatalf("new work was admitted past legs not confirmed gone: %+v", r)
		}
	})
	t.Run("an acknowledgment confirms the legs gone first", func(t *testing.T) {
		timer := &recordedTimer{confirm: true}
		s, e, h, id := setup(t, timer, true)
		report, err := e.RecoverAcknowledged(ctx, NewFakeTransport(), "h", id)
		if err != nil || len(report.Acknowledged) != 1 || timer.calls != 1 {
			t.Fatalf("the acknowledgment did not cancel first: %+v, %v, calls=%d", report, err, timer.calls)
		}
		if m, _ := s.LoadResolution(ctx, id); m != nil && len(m.DeadmanLegs) != 0 {
			t.Fatalf("legs are still recorded after a confirmed acknowledgment: %+v", m)
		}
		if r := newWork(e, h); gated(r) {
			t.Fatalf("new work is refused after a confirmed acknowledgment: %v", r.Error)
		}
	})
	t.Run("an acknowledgment that cannot confirm the legs gone", func(t *testing.T) {
		timer := &recordedTimer{}
		s, e, h, id := setup(t, timer, true)
		report, err := e.RecoverAcknowledged(ctx, NewFakeTransport(), "h", id)
		if err != nil || len(report.Acknowledged) != 0 || len(report.Refusals) != 1 {
			t.Fatalf("an acknowledgment dropped legs it could not confirm gone: %+v, %v", report, err)
		}
		if m, _ := s.LoadResolution(ctx, id); m == nil || len(m.DeadmanLegs) != 1 || !m.QuiescenceUnknown {
			t.Fatalf("the record changed although nothing was acknowledged: %+v", m)
		}
		if r := newWork(e, h); !gated(r) {
			t.Fatalf("new work was admitted: %+v", r)
		}
	})
	t.Run("an acknowledgment with no connection", func(t *testing.T) {
		timer := &recordedTimer{confirm: true}
		_, e, _, id := setup(t, timer, true)
		report, err := e.RecoverAcknowledged(ctx, nil, "h", id)
		if timer.calls != 0 || (err == nil && (report == nil || len(report.Acknowledged) != 0 || len(report.Refusals) != 1)) {
			t.Fatalf("legs were acknowledged or canceled with no connection: %+v, %v, calls=%d", report, err, timer.calls)
		}
	})
	// An agent leg is released only once the target's boot id differs from
	// the one its arm recorded, with that reason recorded in the same write.
	const armedBoot = "11111111-2222-4333-8444-555555555555"
	// An agent arm's sentinel, left by a controller that died before the
	// arm's reply was recorded, is held the same way.
	for _, kind := range []string{"agent", store.AgentArmingScheduler} {
		for _, tc := range []struct {
			name, legBoot, nowBoot string
			acknowledged           bool
			refusal                string
		}{
			{"an acknowledgment after a reboot releases an agent leg", armedBoot, FakeBootID, true, ""},
			{"an acknowledgment on the boot that armed an agent leg is refused", armedBoot, armedBoot, false, "reboot the host, then acknowledge again"},
			{"an acknowledgment that cannot read the boot id is refused", armedBoot, "", false, "reboot the host, then acknowledge again"},
			{"an agent leg recorded without a boot id is refused", "", FakeBootID, false, "restore the host by hand"},
		} {
			t.Run(kind+": "+tc.name, func(t *testing.T) {
				timer := &recordedTimer{confirm: true}
				s, e, h, id := setup(t, timer, true)
				if err := s.RecordDeadman(ctx, id, []store.DeadmanLeg{{Scheduler: kind, JobID: id.String(), BootID: tc.legBoot}}, time.Time{}); err != nil {
					t.Fatal(err)
				}
				tr := NewFakeTransport()
				tr.BootID = tc.nowBoot
				report, err := e.RecoverAcknowledged(ctx, tr, "h", id)
				if err != nil {
					t.Fatal(err)
				}
				notes, nerr := s.AcknowledgmentNotes(ctx, id)
				if nerr != nil {
					t.Fatal(nerr)
				}
				m, _ := s.LoadResolution(ctx, id)
				if timer.calls != 0 {
					t.Fatalf("recovery tried to cancel an agent leg (%d calls)", timer.calls)
				}
				if !tc.acknowledged {
					if len(report.Acknowledged) != 0 || len(report.Refusals) != 1 || !strings.Contains(report.Refusals[0].Findings[0].Detail, tc.refusal) {
						t.Fatalf("want a refusal naming %q, nothing acknowledged: %+v", tc.refusal, report)
					}
					if m == nil || len(m.DeadmanLegs) != 1 || len(notes) != 0 {
						t.Fatalf("a refused acknowledgment changed the record or recorded a note: %+v, notes %q", m, notes)
					}
					if r := newWork(e, h); !gated(r) {
						t.Fatalf("new work was admitted after a refused acknowledgment: %+v", r)
					}
					return
				}
				if len(report.Acknowledged) != 1 || len(report.AgentLegsAfterReboot) != 1 ||
					report.AgentLegsAfterReboot[0] != (AgentLegsReboot{TransactionID: id, ArmedBootID: armedBoot, BootIDNow: FakeBootID}) {
					t.Fatalf("the agent leg was not released with both boot ids: %+v", report)
				}
				if len(notes) != 1 || !strings.Contains(notes[0], armedBoot) || !strings.Contains(notes[0], FakeBootID) ||
					!strings.Contains(notes[0], "may have run before the boot id changed") || strings.Contains(notes[0], "reboot") || strings.Contains(notes[0], "restored the") {
					t.Fatalf("the acknowledgment's reason was not recorded as stated: %q", notes)
				}
				if m != nil && len(m.DeadmanLegs) != 0 {
					t.Fatalf("the agent leg is still recorded after the acknowledgment: %+v", m)
				}
			})
		}
	}
	t.Run("a store that cannot record the reason keeps an agent leg", func(t *testing.T) {
		timer := &recordedTimer{confirm: true}
		s, _, h, id := setup(t, timer, true)
		if err := s.RecordDeadman(ctx, id, []store.DeadmanLeg{{Scheduler: "agent", JobID: id.String(), BootID: armedBoot}}, time.Time{}); err != nil {
			t.Fatal(err)
		}
		reg := handler.NewRegistry()
		reg.Register(h)
		e := New(WithStore(noNoteStore{s}), WithRegistry(reg), WithDeadman(timer))
		report, err := e.RecoverAcknowledged(ctx, NewFakeTransport(), "h", id)
		if err != nil || len(report.Acknowledged) != 0 || len(report.Refusals) != 1 ||
			!strings.Contains(report.Refusals[0].Findings[0].Detail, "cannot record why they were released") {
			t.Fatalf("an acknowledgment whose reason cannot be recorded was not refused: %+v, %v", report, err)
		}
		if m, _ := s.LoadResolution(ctx, id); m == nil || len(m.DeadmanLegs) != 1 {
			t.Fatalf("the record changed although nothing was acknowledged: %+v", m)
		}
	})
	t.Run("recover without acknowledgment keeps an agent leg", func(t *testing.T) {
		timer := &recordedTimer{confirm: true}
		s, e, h, id := setup(t, timer, false)
		if err := s.RecordDeadman(ctx, id, []store.DeadmanLeg{{Scheduler: "agent", JobID: id.String()}}, time.Time{}); err != nil {
			t.Fatal(err)
		}
		timer.confirm = false
		report, err := e.RecoverReport(ctx, NewFakeTransport(), "h")
		if err != nil || len(report.Results) != 0 || len(report.Refusals) != 1 {
			t.Fatalf("recovery restored past an agent leg: %+v, %v", report, err)
		}
		if r := newWork(e, h); !gated(r) || !strings.Contains(r.Error.Error(), "an acknowledgment releases it only once the machine the identity check accepted reports a boot id other than the one recorded at its arm; rebooting the host changes the boot id") {
			t.Fatalf("new work was admitted past an agent leg, or its refusal does not say a reboot releases it: %+v", r)
		}
	})
	t.Run("recover without acknowledgment keeps an agent arm's sentinel", func(t *testing.T) {
		timer := &recordedTimer{confirm: true}
		s, e, h, id := setup(t, timer, false)
		if err := s.RecordDeadman(ctx, id, []store.DeadmanLeg{{Scheduler: store.AgentArmingScheduler, JobID: id.String(), BootID: armedBoot}}, time.Time{}); err != nil {
			t.Fatal(err)
		}
		timer.confirm = false
		report, err := e.RecoverReport(ctx, NewFakeTransport(), "h")
		if err != nil || len(report.Results) != 0 || len(report.Refusals) != 1 {
			t.Fatalf("recovery restored past an agent arm's sentinel: %+v, %v", report, err)
		}
		r := newWork(e, h)
		if !gated(r) || !strings.Contains(r.Error.Error(), "an arm of the kensa agent's deadman that was in progress for transaction "+id.String()) ||
			!strings.Contains(r.Error.Error(), "rebooting the host changes the boot id") {
			t.Fatalf("new work was admitted past an agent arm's sentinel, or its refusal does not name it and the reboot: %+v", r)
		}
	})
	t.Run("a mixed acknowledgment that cannot confirm keeps every leg", func(t *testing.T) {
		timer := &recordedTimer{}
		s, e, _, id := setup(t, timer, true)
		mixed := []store.DeadmanLeg{legs[0], {Scheduler: "agent", JobID: id.String()}}
		if err := s.RecordDeadman(ctx, id, mixed, time.Time{}); err != nil {
			t.Fatal(err)
		}
		report, err := e.RecoverAcknowledged(ctx, NewFakeTransport(), "h", id)
		if err != nil || len(report.Acknowledged) != 0 || len(report.Refusals) != 1 {
			t.Fatalf("a mixed record was acknowledged: %+v, %v", report, err)
		}
		if m, _ := s.LoadResolution(ctx, id); m == nil || len(m.DeadmanLegs) != 2 {
			t.Fatalf("legs were dropped although nothing was acknowledged: %+v", m)
		}
	})
	t.Run("a fired rollback is reported as fired, not canceled", func(t *testing.T) {
		timer := &recordedTimer{confirm: true, fired: true}
		_, e, _, _ := setup(t, timer, false)
		report, err := e.RecoverReport(ctx, NewFakeTransport(), "h")
		if err != nil || len(report.Fired) != 1 || len(report.LegsCanceled) != 0 {
			t.Fatalf("a fired rollback was reported as canceled: %+v, %v", report, err)
		}
	})
}

// A target-identity refusal in recovery says whether the entry, recovered
// with the offered token and without an acknowledgment, would be refused for
// its flag. An entry restored now whose recorded legs are its only flag
// cancels them first, so it needs no acknowledgment; one whose quiescence is
// unknown does.
//
// @spec target-identity
// @ac AC-29
func TestIdentityRefusalSaysWhenRecoveryNeedsTheAcknowledgment(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-29")
	ctx := context.Background()
	legs := []store.DeadmanLeg{{Scheduler: "at", JobID: "42", Marker: "/m"}}
	for _, tc := range []struct {
		name                     string
		unknown, withLegs, needs bool
	}{
		{"recorded legs only", false, true, false},
		{"unknown quiescence with legs", true, true, true},
		{"unknown quiescence without legs", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			h := &FakeHandler{HandlerName: "owned", IsCapturable: true}
			reg := handler.NewRegistry()
			reg.Register(h)
			timer := &recordedTimer{confirm: true}
			e := New(WithStore(s), WithRegistry(reg), WithDeadman(timer))
			txn := &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "interrupted", Transactional: true, StartedAt: time.Now().UTC(),
				Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}
			// No identity is recorded, so recovery refuses with a token.
			if err := e.prepare(ctx, txn, []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}}}, store.HostKeys{}, nil); err != nil {
				t.Fatal(err)
			}
			var recorded []store.DeadmanLeg
			if tc.withLegs {
				recorded = legs
				if err := s.RecordDeadman(ctx, txn.ID, legs, time.Time{}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.unknown {
				if err := s.MarkQuiescenceUnknown(ctx, txn.ID, store.Resolution{QuiescenceUnknown: true, DeadmanLegs: recorded}); err != nil {
					t.Fatal(err)
				}
			}
			if m, err := s.LoadResolution(ctx, txn.ID); err != nil || m == nil || m.QuiescenceUnknown != tc.unknown || (len(m.DeadmanLegs) > 0) != tc.withLegs {
				t.Fatalf("the fixture record is not the case: %+v %v", m, err)
			}
			report, err := e.RecoverReport(ctx, NewFakeTransport(), "h")
			if err != nil || len(report.Refusals) != 1 || report.Refusals[0].Target == nil || report.Refusals[0].Target.Token == "" {
				t.Fatalf("no identity refusal with a token: %+v, %v", report, err)
			}
			rf := report.Refusals[0]
			if !rf.Acknowledgeable || rf.NeedsAcknowledgment != tc.needs {
				t.Fatalf("Acknowledgeable=%v NeedsAcknowledgment=%v, want true and %v", rf.Acknowledgeable, rf.NeedsAcknowledgment, tc.needs)
			}
			// The field matches what the engine does with the token alone.
			report, err = e.RecoverSelected(ctx, NewFakeTransport(), "h", txn.ID, RecoverOptions{AcceptTarget: rf.Target.Token})
			if err != nil {
				t.Fatal(err)
			}
			refused := len(report.Refusals) == 1 && len(report.Refusals[0].Findings) == 1 && report.Refusals[0].Findings[0].Code == FindingQuiescenceUnknown &&
				strings.Contains(report.Refusals[0].Findings[0].Detail, "--acknowledge-quiescence")
			recovered := len(report.Results) == 1 && len(report.Refusals) == 0 && report.Results[0].Status == api.StatusRecovered
			if (tc.needs && !refused) || (!tc.needs && (!recovered || len(report.LegsCanceled) != 1)) {
				t.Fatalf("the token without the acknowledgment: %+v (results %d, legs canceled %d)", report.Refusals, len(report.Results), len(report.LegsCanceled))
			}
		})
	}
}

// noNoteStore is a store without AcknowledgeQuiescenceNoted: the method of
// the same name hides the embedded one and does not match the engine's
// interface.
type noNoteStore struct{ *store.SQLite }

func (noNoteStore) AcknowledgeQuiescenceNoted() {}
