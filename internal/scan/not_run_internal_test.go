package scan

import (
	"errors"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// A record for a rule refused before the engine ran matches ErrNotRun, and a
// record for an engine failure does not. Either way the error text and the
// cause it wraps are unchanged.
//
// @spec ssh-connection
// @ac AC-13
func TestErroredResultMarksOnlyRefusalsBeforeTheEngine(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-13")
	rl := &api.Rule{ID: "rule-x"}
	cause := errors.New("the cause")
	refused := erroredResult(rl, cause, true)
	ran := erroredResult(rl, cause, false)
	if !errors.Is(refused.Error, ErrNotRun) {
		t.Errorf("a refusal before the engine ran is not marked: %v", refused.Error)
	}
	if errors.Is(ran.Error, ErrNotRun) {
		t.Errorf("an engine failure is marked as never run: %v", ran.Error)
	}
	for _, r := range []api.TransactionResult{refused, ran} {
		if r.Error.Error() != "rule-x: the cause" || !errors.Is(r.Error, cause) {
			t.Errorf("record error %q does not keep its text and cause", r.Error)
		}
	}
}
