package main

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/evidence"
)

// TestParityEvidenceBindsHost checks the real verifier used by the parity
// test before normalizing run-specific fields.
//
// @spec agent-live-host-parity
// @ac AC-05
func TestParityEvidenceBindsHost(t *testing.T) {
	path, verifier := paritySigningKey(t, t.TempDir())
	signer, err := evidence.LoadSigner(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, schema := range []string{"v1", "v2"} {
		envelope := api.EvidenceEnvelope{SchemaVersion: schema, HostID: "fixture-a", RuleID: "live-parity-fixture",
			TransactionID: uuid.New(), StartedAt: now, FinishedAt: now.Add(time.Second), Decision: api.StatusCommitted}
		envelope.Signature, envelope.SigningKeyID, err = signer.Sign(&envelope)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := verifier.Verify(&envelope)
		if err != nil || verified == nil || !verified.Valid || verified.KeyID != signer.KeyID() {
			t.Fatalf("original evidence rejected: %v", err)
		}
		envelope.HostID = "fixture-b"
		verified, err = verifier.Verify(&envelope)
		if err == nil || verified == nil || verified.Valid {
			t.Fatalf("expected invalid host binding, got %+v, %v", verified, err)
		}
	}
	t.Log("// @spec agent-live-host-parity")
	t.Log("// @ac AC-05")
}
