// Tests for the C-060 `kensa verify` subcommand.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/evidence"
)

// makeVerifyFixture creates a temp trust dir with a real keypair
// (PKCS#8 PEM .priv + PKIX PEM .pub) and writes a signed evidence
// envelope file. Returns trustDir, evidencePath, keyID.
//
// Uses the same key format as kensa-keygen and signed remediation
// evidence, so the tests exercise the full disk-load
// → verify pipeline.
func makeVerifyFixture(t *testing.T) (trustDir, evidencePath, keyID string) {
	t.Helper()
	return makeVerifyFixtureFor(t, api.StatusCommitted)
}

func makeVerifyFixtureFor(t *testing.T, decision api.TransactionStatus) (trustDir, evidencePath, keyID string) {
	t.Helper()
	trustDir = t.TempDir()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signer := evidence.New(priv)
	keyID = signer.KeyID()

	// Write the .pub at <keyID>.pub in the trust dir.
	pubDER, _ := x509.MarshalPKIXPublicKey(pub)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	if err := os.WriteFile(filepath.Join(trustDir, keyID+".pub"), pubPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	// Build + sign a representative envelope.
	env := &api.EvidenceEnvelope{
		SchemaVersion: "v2",
		TransactionID: uuid.MustParse("11111111-2222-3333-4444-555555555555"),
		RuleID:        "test-rule",
		HostID:        "test-host",
		StartedAt:     time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC),
		FinishedAt:    time.Date(2026, 5, 10, 12, 0, 5, 0, time.UTC),
		Decision:      decision,
		Severity:      "high",
	}
	sig, sigKeyID, err := signer.Sign(env)
	if err != nil {
		t.Fatal(err)
	}
	env.Signature = sig
	env.SigningKeyID = sigKeyID

	evidencePath = filepath.Join(t.TempDir(), "evidence.json")
	data, _ := json.Marshal(env)
	if err := os.WriteFile(evidencePath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return trustDir, evidencePath, keyID
}

// TestRunVerify_Valid locks AC-01: signed envelope + matching
// .pub in trust dir → exit 0.
// @spec cli-verify-subcommand
// @ac AC-01
func TestRunVerify_Valid(t *testing.T) {
	t.Log("// @spec cli-verify-subcommand")
	t.Log("// @ac AC-01")

	trustDir, evidencePath, _ := makeVerifyFixture(t)
	exit := runCLI([]string{"verify", "--trust-dir", trustDir, evidencePath})
	if exit != 0 {
		t.Errorf("valid envelope should exit 0; got %d", exit)
	}
	stdout, _ := captureRunCLI([]string{"verify", "--trust-dir", trustDir, evidencePath}, t)
	if !strings.Contains(stdout, "VALID") {
		t.Errorf("text output should say VALID; got:\n%s", stdout)
	}
}

// TestRunVerify_Tampered locks AC-02: modify envelope post-sign
// → exit 1.
// @spec cli-verify-subcommand
// @ac AC-02
func TestRunVerify_Tampered(t *testing.T) {
	t.Log("// @spec cli-verify-subcommand")
	t.Log("// @ac AC-02")

	trustDir, evidencePath, _ := makeVerifyFixture(t)

	// Read, mutate severity, write back.
	data, _ := os.ReadFile(evidencePath)
	var env api.EvidenceEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatal(err)
	}
	env.Severity = "low" // attacker mutation
	tamperedJSON, _ := json.Marshal(&env)
	if err := os.WriteFile(evidencePath, tamperedJSON, 0o644); err != nil {
		t.Fatal(err)
	}

	exit := runCLI([]string{"verify", "--trust-dir", trustDir, evidencePath})
	if exit != 1 {
		t.Errorf("tampered envelope should exit 1; got %d", exit)
	}
	_, stderr := captureRunCLI([]string{"verify", "--trust-dir", trustDir, evidencePath}, t)
	if !strings.Contains(stderr, "verify") || strings.Contains(stderr, "VALID\n") {
		t.Errorf("stderr should signal failure; got:\n%s", stderr)
	}
}

// TestRunVerify_MissingKey locks AC-03: trust dir doesn't have a
// matching .pub for the envelope's signing_key_id → exit 1.
// @spec cli-verify-subcommand
// @ac AC-03
func TestRunVerify_MissingKey(t *testing.T) {
	t.Log("// @spec cli-verify-subcommand")
	t.Log("// @ac AC-03")

	_, evidencePath, _ := makeVerifyFixture(t)
	emptyTrustDir := t.TempDir() // no .pub files

	exit := runCLI([]string{"verify", "--trust-dir", emptyTrustDir, evidencePath})
	if exit != 1 {
		t.Errorf("missing key should exit 1; got %d", exit)
	}
}

// TestRunVerify_UsageErrors locks AC-04.
// @spec cli-verify-subcommand
// @ac AC-04
func TestRunVerify_UsageErrors(t *testing.T) {
	t.Log("// @spec cli-verify-subcommand")
	t.Log("// @ac AC-04")

	cases := [][]string{
		{"verify"},                           // no positional arg
		{"verify", "/nonexistent/file.json"}, // file doesn't exist
		{"verify", "--bogus", "f.json"},      // bad flag
		{"verify", "f.json", "extra-arg"},    // too many positional
	}
	for _, args := range cases {
		exit := runCLI(args)
		if exit != 2 {
			t.Errorf("runCLI(%v) = %d, want 2", args, exit)
		}
	}
}

// TestRunVerify_MalformedJSON locks the file-exists-but-not-JSON
// path: usage error (operator gave a wrong file path that
// happened to exist).
// @spec cli-verify-subcommand
// @ac AC-04
func TestRunVerify_MalformedJSON(t *testing.T) {
	t.Log("// @spec cli-verify-subcommand")
	t.Log("// @ac AC-04")

	bogusPath := filepath.Join(t.TempDir(), "not-json.json")
	if err := os.WriteFile(bogusPath, []byte("this is not JSON"), 0o644); err != nil {
		t.Fatal(err)
	}
	exit := runCLI([]string{"verify", bogusPath})
	if exit != 2 {
		t.Errorf("malformed JSON should exit 2; got %d", exit)
	}
}

// TestRunVerify_HelpExitsZero checks the published acceptance policy
// against both help forms, the generated manual and the operator guide.
//
// @spec cli-verify-subcommand
// @ac AC-08
func TestRunVerify_HelpExitsZero(t *testing.T) {
	t.Log("// @spec cli-verify-subcommand\n// @ac AC-08")
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", path))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(string(b)), " ")
	}
	requireText := func(source, text string, phrases ...string) {
		t.Helper()
		for _, phrase := range phrases {
			if !strings.Contains(text, phrase) {
				t.Errorf("%s omits %q", source, phrase)
			}
		}
	}
	checkPolicy := func(source, text string) {
		t.Helper()
		requireText(source, text, "0 signature is valid and accepted by CLI policy",
			"1 invalid/unverified signature or policy rejection (including v1 by default)",
			"2 usage error", "--accept-legacy-v1", legacyV1Warning,
			"v2 authenticates rollback results", "accepted describes CLI policy",
			"Upgrade verifiers before producers", "jq -r .accepted",
			"Kensa signs committed remediation records", "Stored scan records are unsigned",
			"a signing failure can leave an unsigned error record",
			"Recovery and error records can also be signed")
	}
	for _, flag := range []string{"--help", "-h"} {
		code, out, stderr := runCLIAll(t, "verify", flag)
		if code != 0 || stderr != "" {
			t.Fatalf("verify %s exited %d: %s", flag, code, stderr)
		}
		checkPolicy(flag, strings.Join(strings.Fields(out), " "))
	}
	checkPolicy("man/kensa.1", strings.ReplaceAll(read("man/kensa.1"), "\\-", "-"))
	guide := read("docs/guide/09-reference.md")
	requireText("verify reference", guide, legacyV1Warning, "--accept-legacy-v1",
		"| Valid v2 | true | true | true | 0 |", "| Valid v1, default | true | false | false | 1 |",
		"| Valid v1, explicit legacy flag | true | true | false | 0 |",
		"jq -e .accepted", "verifiers before enabling their v2 producers",
		"Kensa signs committed remediation records", "Scans saved by `check --store` are unsigned",
		"a signing failure can leave an unsigned error record",
		"Recovery records can carry a signature", "The decision alone cannot tell you whether a signature exists")
	requireText("integration guide", read("docs/guide/07-integration.md"),
		"scan document is **unsigned** by design", "remediation counterpart, rendering a signed")
	for shell, script := range map[string]string{"bash": bashCompletion(), "zsh": zshCompletion(), "fish": fishCompletion()} {
		requireText(shell, script, legacyV1Warning, "Upgrade verifiers before producers",
			"v2 authenticates rollback results", "Exit 0 means accepted, 1 means unverified or rejected, 2 means usage error")
		found := false
		for _, line := range strings.Split(script, "\n") {
			if !strings.HasPrefix(line, "#") && strings.Contains(line, "verify") && strings.Contains(line, "accept-legacy-v1") {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s completion omits the verify legacy acceptance flag", shell)
		}
	}
}

// A transaction decision cannot substitute for checking a signature.
// A signed error or recovery record can be verified even when an unsigned
// record with the same decision cannot.
func TestVerifySignedAndUnsignedDecisions(t *testing.T) {
	for _, decision := range []api.TransactionStatus{api.StatusCommitted, api.StatusErrored, api.StatusRecovered} {
		t.Run(string(decision), func(t *testing.T) {
			trust, path, _ := makeVerifyFixtureFor(t, decision)
			code, out, stderr := runCLIAll(t, "verify", path, "--trust-dir", trust, "--format", "json")
			var result struct{ Valid, Accepted bool }
			if code != 0 || json.Unmarshal([]byte(out), &result) != nil || !result.Valid || !result.Accepted {
				t.Fatalf("signed %s: exit %d, stdout %q, stderr %q", decision, code, out, stderr)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var env api.EvidenceEnvelope
			if err = json.Unmarshal(data, &env); err != nil {
				t.Fatal(err)
			}
			env.Signature = []byte{}
			env.SigningKeyID = ""
			data, err = json.Marshal(env)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			want := "empty signing_key_id"
			if decision != api.StatusCommitted {
				want = "unsigned " + string(decision) + " transaction"
			}
			for _, extra := range [][]string{nil, {"--accept-legacy-v1"}} {
				code, out, stderr = runCLIAll(t, append([]string{"verify", path, "--trust-dir", trust, "--format", "json"}, extra...)...)
				if code != 1 || out != "" || !strings.Contains(stderr, want) {
					t.Fatalf("unsigned %s: exit %d, stdout %q, stderr %q", decision, code, out, stderr)
				}
			}
		})
	}
}

// TestRunVerify_JSONFormat locks the --format json shape.
// @spec cli-verify-subcommand
// @ac AC-09
func TestRunVerify_JSONFormat(t *testing.T) {
	t.Log("// @spec cli-verify-subcommand")
	t.Log("// @ac AC-09")

	trustDir, evidencePath, _ := makeVerifyFixture(t)
	stdout, _ := captureRunCLI(
		[]string{"verify", "--trust-dir", trustDir, evidencePath, "--format", "json"}, t)
	var got map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("json parse: %v\nstdout:\n%s", err, stdout)
	}
	if got["valid"] != true {
		t.Errorf("valid: got %v, want true", got["valid"])
	}
}

// TestRunVerify_BadFormat locks --format validation.
// @spec cli-verify-subcommand
// @ac AC-04
func TestRunVerify_BadFormat(t *testing.T) {
	t.Log("// @spec cli-verify-subcommand")
	t.Log("// @ac AC-04")

	trustDir, evidencePath, _ := makeVerifyFixture(t)
	exit := runCLI([]string{"verify", "--trust-dir", trustDir, evidencePath, "--format", "yaml"})
	if exit != 2 {
		t.Errorf("bad format should exit 2; got %d", exit)
	}
}

// TestPrintUsage_ListsVerify locks the top-level help advertises
// the new subcommand.
func TestPrintUsage_ListsVerify(t *testing.T) {
	stdout, _ := captureRunCLI([]string{"--help"}, t)
	if !strings.Contains(stdout, "verify") {
		t.Errorf("top-level --help should list 'verify'; got:\n%s", stdout)
	}
}

// TestRunVerify_RejectsPathTraversal locks the C-060 security
// review P0 finding: an envelope whose signing_key_id contains
// path-traversal characters MUST be rejected before being joined
// into the trust-dir filesystem path. Otherwise an attacker who
// can plant a .pub anywhere readable + craft a matching signed
// envelope (their own keypair) makes verify return 0.
//
// Concretely: signing_key_id = "../../tmp/evil" combined with
// trust-dir /etc/kensa/keys would resolve to /tmp/evil.pub.
func TestRunVerify_RejectsPathTraversal(t *testing.T) {
	trustDir, evidencePath, _ := makeVerifyFixture(t)

	// Mutate the envelope's signing_key_id to a traversal string.
	data, _ := os.ReadFile(evidencePath)
	var env api.EvidenceEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatal(err)
	}
	for _, payload := range []string{
		"../../etc/passwd",
		"..\\windows\\system32",
		"keyid/with/slash",
		"keyid with space",
		"UPPERCASE_NOT_ALLOWED",
		"only-63-chars-long-abcdefabcdefabcdefabcdefabcdefabcdefabcdefab",
	} {
		env.SigningKeyID = payload
		mutated, _ := json.Marshal(&env)
		if err := os.WriteFile(evidencePath, mutated, 0o644); err != nil {
			t.Fatal(err)
		}

		exit := runCLI([]string{"verify", "--trust-dir", trustDir, evidencePath})
		if exit == 0 {
			t.Errorf("malformed signing_key_id %q should fail verify (got exit 0)", payload)
		}
	}
}

// TestRunVerify_RejectsEmptySigningKeyID locks the empty-id guard.
// An envelope with `signing_key_id: ""` would otherwise resolve
// to `<trustDir>/.pub` (an exotic filename). Reject explicitly.
func TestRunVerify_RejectsEmptySigningKeyID(t *testing.T) {
	trustDir, evidencePath, _ := makeVerifyFixture(t)

	data, _ := os.ReadFile(evidencePath)
	var env api.EvidenceEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatal(err)
	}
	env.SigningKeyID = ""
	mutated, _ := json.Marshal(&env)
	if err := os.WriteFile(evidencePath, mutated, 0o644); err != nil {
		t.Fatal(err)
	}

	exit := runCLI([]string{"verify", "--trust-dir", trustDir, evidencePath})
	if exit != 1 {
		t.Errorf("empty signing_key_id should exit 1; got %d", exit)
	}
}

// TestRunVerify_RejectsSymlinkInTrustDir locks the symlink-
// rejection guard: even if signing_key_id is a valid 64-char hex,
// if the matching .pub in the trust dir is a symlink, refuse.
// Otherwise an attacker who can write into the trust dir can
// plant a symlink at <hash>.pub pointing at a public key they
// control elsewhere on disk.
func TestRunVerify_RejectsSymlinkInTrustDir(t *testing.T) {
	trustDir, evidencePath, keyID := makeVerifyFixture(t)

	// Replace the .pub with a symlink to itself in /tmp.
	pubPath := filepath.Join(trustDir, keyID+".pub")
	pubData, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	otherDir := t.TempDir()
	otherPub := filepath.Join(otherDir, "real.pub")
	if err := os.WriteFile(otherPub, pubData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(pubPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(otherPub, pubPath); err != nil {
		t.Fatal(err)
	}

	exit := runCLI([]string{"verify", "--trust-dir", trustDir, evidencePath})
	if exit != 1 {
		t.Errorf("symlinked .pub in trust dir should exit 1; got %d", exit)
	}
}

// A refused transaction's envelope is signed like any other and verifies;
// an unsigned one is not excused as unsigned by design, which only errored
// and recovered records are.
//
// @spec engine-transaction
// @ac AC-62
func TestRunVerify_RefusedEnvelope(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-62")
	trustDir, evidencePath, _ := makeVerifyFixtureFor(t, api.StatusRefused)
	stdout, _ := captureRunCLI([]string{"verify", "--trust-dir", trustDir, evidencePath}, t)
	if exit := runCLI([]string{"verify", "--trust-dir", trustDir, evidencePath}); exit != 0 || !strings.Contains(stdout, "VALID") {
		t.Fatalf("a signed refused envelope did not verify: exit %d, output:\n%s", exit, stdout)
	}

	data, _ := os.ReadFile(evidencePath)
	var env api.EvidenceEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatal(err)
	}
	env.Signature = []byte{}
	unsigned, _ := json.Marshal(&env)
	if err := os.WriteFile(evidencePath, unsigned, 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr := captureRunCLI([]string{"verify", "--trust-dir", trustDir, evidencePath}, t)
	if exit := runCLI([]string{"verify", "--trust-dir", trustDir, evidencePath}); exit == 0 || strings.Contains(stdout+stderr, "by design") {
		t.Errorf("an unsigned refused envelope was accepted or excused: exit %d, output:\n%s%s", exit, stdout, stderr)
	}
}
