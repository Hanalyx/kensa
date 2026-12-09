package evidence_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/evidence"
)

// signedRollbackPin is the sha256 of the v2 signature over the fixture
// below, computed at the commit before the rollback outcome classes and
// the running-state-only record (90abe2b8). Neither may change what an
// envelope signs: no field joins api.RollbackResult or the envelope.
const signedRollbackPin = "ff0e2a6d35072818daa03c51d4a17a750e72adeff90613f7fdc0b7e2eff4eb6a" // pragma: allowlist secret (a digest of a test signature)

// A v2 envelope carrying a clean and a partial rollback result signs to the
// same bytes as before the rollback outcome work, so every verifier of
// earlier envelopes verifies the new ones.
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestARollbackEnvelopeSignsAsBefore(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	vectors, private := loadVectors(t, "testdata/v1-vectors.json")
	env := vectorEnvelope(t, vectors[0].Envelope)
	env.SchemaVersion = "v2"
	at := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	env.RollbackResults = []api.RollbackResult{
		{StepIndex: 1, Mechanism: "audit_rule_set", Success: false, PartialRestore: true, Detail: "restored the drop-in; but audit.rules.prev was kept", Source: "inline", ExecutedAt: at},
		{StepIndex: 0, Mechanism: "sysctl_set", Success: true, Detail: "restored", Source: "inline", ExecutedAt: at},
	}
	sig, _, err := evidence.New(private).Sign(env)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(sig)
	if got := hex.EncodeToString(sum[:]); got != signedRollbackPin {
		t.Fatalf("the v2 signature over a rollback envelope changed: sha256 %s, want %s", got, signedRollbackPin)
	}
}
