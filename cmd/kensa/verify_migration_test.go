package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestVerifierMigration exercises the verifier-first rollout using a single trust directory.
// The historical binary runs separately in the extracted snapshot matrix.
// @spec cli-verify-subcommand
// @ac AC-11
func TestVerifierMigration(t *testing.T) {
	t.Log("// @spec cli-verify-subcommand")
	t.Log("// @ac AC-11")
	binary, trust := versionedProcessFixture(t)
	for _, step := range []struct {
		version                         string
		legacy, accepted, authenticated bool
		exit                            int
	}{
		{"v1", false, false, false, 1},
		{"v1", true, true, false, 0},
		{"v2", false, true, true, 0},
	} {
		envelope, _ := processVector(t, step.version)
		path := writeProcessEnvelope(t, envelope)
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		args := []string{path, "--trust-dir", trust, "--format", "json"}
		if step.legacy {
			args = append(args, "--accept-legacy-v1")
		}
		exit, stdout, stderr := verifyProcess(t, binary, args...)
		var body map[string]any
		if err := json.Unmarshal([]byte(stdout), &body); err != nil {
			t.Fatal(err)
		}
		if exit != step.exit || body["valid"] != true || body["accepted"] != step.accepted ||
			body["rollback_results_authenticated"] != step.authenticated ||
			strings.Contains(stderr, legacyV1Warning) != (step.version == "v1") {
			t.Fatalf("migration step %+v: exit=%d body=%v stderr=%q", step, exit, body, stderr)
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("verification changed input: %v", err)
		}
	}
}
