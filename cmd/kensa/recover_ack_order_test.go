package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/internal/engine"
)

// The acknowledgment cancels a transaction's recorded legs before it is
// recorded, and the output says so in that order: what happened to the
// legs first, then the receipt.
//
// @spec recovery-replay
// @ac AC-23
func TestAnAcknowledgmentPrintsItsCancelBeforeItsReceipt(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-23")
	id := uuid.New()
	for name, report := range map[string]*engine.RecoveryReport{
		"canceled":                  {Acknowledged: []uuid.UUID{id}, LegsCanceled: []uuid.UUID{id}},
		"fired":                     {Acknowledged: []uuid.UUID{id}, Fired: []uuid.UUID{id}},
		"agent legs after a reboot": {Acknowledged: []uuid.UUID{id}, AgentLegsAfterReboot: []engine.AgentLegsReboot{{TransactionID: id, ArmedBootID: "a", BootIDNow: "b"}}},
	} {
		t.Run(name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			_ = renderAcknowledgedReport(&out, &errOut, report, id, "h")
			text := errOut.String()
			receipt := strings.Index(text, "operator quiescence acknowledgment recorded for "+id.String())
			legs := strings.Index(text, "kensa recover: the ")
			if receipt < 0 || legs < 0 || legs > receipt || strings.Count(text, "kensa recover: the ") != 1 {
				t.Fatalf("the legs line does not come once, before the receipt:\n%s", text)
			}
		})
	}
}

// A fired leg's line says what the record shows: the fired marker is
// present, so the rollback script ran. Whether it restored the host is not
// recorded, so the line does not say.
//
// @spec recovery-replay
// @ac AC-23
func TestAFiredLegIsReportedOnlyAsTheMarkerShows(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-23")
	id := uuid.New()
	var out, errOut bytes.Buffer
	_ = renderAcknowledgedReport(&out, &errOut, &engine.RecoveryReport{Acknowledged: []uuid.UUID{id}, Fired: []uuid.UUID{id}}, id, "h")
	text := errOut.String()
	want := "kensa recover: the deadman rollback of " + id.String() + " ran on the host (its fired marker is present); its legs are not reported as canceled"
	if !strings.Contains(text, want) {
		t.Fatalf("the fired line does not state the marker and the uncanceled legs:\n%s", text)
	}
	if strings.Contains(text, "restored;") || strings.Contains(text, "may already") {
		t.Fatalf("the fired line goes beyond the record:\n%s", text)
	}
}
