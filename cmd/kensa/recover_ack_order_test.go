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
		"canceled":        {Acknowledged: []uuid.UUID{id}, LegsCanceled: []uuid.UUID{id}},
		"fired":           {Acknowledged: []uuid.UUID{id}, Fired: []uuid.UUID{id}},
		"agent unchecked": {Acknowledged: []uuid.UUID{id}, AgentLegsUnchecked: []uuid.UUID{id}},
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
