package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/store"
)

// An acknowledgment that releases agent legs records its reason in the
// same SQL transaction: when the reason cannot be written, the
// acknowledgment is not written either, and a refused acknowledgment
// writes no reason.
//
// @spec recovery-replay
// @ac AC-23
func TestNotedAcknowledgmentWritesItsReasonOrNothing(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-23")
	s, db, r := resolutionFixture(t)
	ctx := context.Background()
	id := r.TransactionID
	legs := []store.DeadmanLeg{{Scheduler: "agent", JobID: id.String(), BootID: "11111111-2222-4333-8444-555555555555"}}
	if err := s.RecordDeadman(ctx, id, legs, time.Time{}); err != nil {
		t.Fatal(err)
	}
	unchanged := func(when string) {
		t.Helper()
		m, err := s.LoadResolution(ctx, id)
		if err != nil || m == nil || len(m.DeadmanLegs) != 1 || m.DeadmanLegs[0].Scheduler != "agent" {
			t.Fatalf("%s: the record changed: %+v %v", when, m, err)
		}
		if notes, err := s.AcknowledgmentNotes(ctx, id); err != nil || len(notes) != 0 {
			t.Fatalf("%s: a reason was recorded: %q %v", when, notes, err)
		}
	}
	if err := s.AcknowledgeQuiescenceNoted(ctx, id, "host", false, ""); err == nil {
		t.Fatal("an acknowledgment without its reason was accepted")
	}
	unchanged("empty reason")
	if err := s.AcknowledgeQuiescenceNoted(ctx, id, "wrong-host", false, "reason"); err == nil {
		t.Fatal("an acknowledgment for another host was accepted")
	}
	unchanged("wrong host")
	if _, err := db.Exec(`CREATE TRIGGER refuse_note BEFORE INSERT ON rollback_events WHEN NEW.source = '` + store.SourceAgentLegsAfterReboot + `' BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.AcknowledgeQuiescenceNoted(ctx, id, "host", false, "reason"); err == nil || !strings.Contains(err.Error(), "reason") {
		t.Fatalf("a reason that could not be written was not reported: %v", err)
	}
	unchanged("failed reason")
	if _, err := db.Exec(`DROP TRIGGER refuse_note`); err != nil {
		t.Fatal(err)
	}
	if err := s.AcknowledgeQuiescenceNoted(ctx, id, "host", false, "reason"); err != nil {
		t.Fatal(err)
	}
	if m, err := s.LoadResolution(ctx, id); err != nil || (m != nil && len(m.DeadmanLegs) != 0) {
		t.Fatalf("the legs are still recorded after the acknowledgment: %+v %v", m, err)
	}
	var step, success int
	if err := db.QueryRow(`SELECT step_index, success FROM rollback_events WHERE transaction_id = ? AND source = ?`, id.String(), store.SourceAgentLegsAfterReboot).Scan(&step, &success); err != nil || step != -1 || success != 0 {
		t.Fatalf("the reason row is not step -1, success 0: step=%d success=%d %v", step, success, err)
	}
	if notes, err := s.AcknowledgmentNotes(ctx, id); err != nil || len(notes) != 1 || notes[0] != "reason" {
		t.Fatalf("the reason was not recorded once: %q %v", notes, err)
	}
	// The stored source value is permanent once released: it names the
	// boot-id rule, not a reboot.
	var source string
	if err := db.QueryRow(`SELECT source FROM rollback_events WHERE transaction_id = ? AND step_index = -1`, id.String()).Scan(&source); err != nil || source != "agent_legs_boot_id_changed" {
		t.Fatalf("the reason row's source is %q, want agent_legs_boot_id_changed: %v", source, err)
	}
}
