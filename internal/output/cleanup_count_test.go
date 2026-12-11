package output

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// @spec output-writer
// @ac AC-01
func TestCleanupErrorCountsOnce(t *testing.T) {
	t.Log("// @spec output-writer\n// @ac AC-01")
	r := &api.RemediationResult{
		Transactions: []api.TransactionResult{{Status: api.StatusCommitted, Error: errors.New("cleanup failed")}},
		Outcomes:     []api.RuleOutcome{{Status: api.ComplianceError}},
	}
	var b bytes.Buffer
	if err := (textRemediationWriter{}).WriteRemediationResult(&b, "h", nil, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "0 applied, 0 already-compliant, 0 staged (reboot required), 0 rolled_back, 0 refused (host unchanged), 0 stopped (host unchanged), 0 failed after a later rule, 1 errors, 0 skipped") {
		t.Fatalf("one transaction counted in two categories: %s", b.String())
	}
}
