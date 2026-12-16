// The live test requires an explicitly selected disposable host. It compares
// agent and direct remediation on one private file, rolling each transaction
// back before the next observation. Both modes use the same temporary signer.
// Signatures bind the variable times and IDs, so verify them before comparing
// the rest of each signed payload.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/evidence"
	"github.com/Hanalyx/kensa/internal/transport/ssh"
)

const parityRule = `id: live-parity-fixture
title: Restrict a disposable test file
description: Verify access mode on one private fixture.
rationale: Compare reversible agent and direct remediations.
severity: low
category: filesystem
platforms:
  - family: ubuntu
    min_version: 18
  - family: rhel
    min_version: 8
implementations:
  - default: true
    check:
      method: file_permission
      path: "%s"
      mode: "0600"
    remediation:
      mechanism: file_permissions
      path: "%s"
      mode: "0600"
`

func parityHost(address string) (api.HostConfig, error) {
	cfg := api.HostConfig{Hostname: address, Port: 22, User: os.Getenv("KENSA_TEST_SSH_USER"), KeyPath: os.Getenv("KENSA_TEST_SSH_KEY"), StrictHostKeys: true}
	port := os.Getenv("KENSA_TEST_SSH_PORT")
	if strings.Contains(address, ":") && net.ParseIP(address) == nil {
		host, p, err := net.SplitHostPort(address)
		if err != nil || p == "" || (port != "" && port != p) {
			return cfg, fmt.Errorf("invalid or inconsistent target port")
		}
		cfg.Hostname, port = host, p
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return cfg, fmt.Errorf("invalid port")
		}
		cfg.Port = n
	}
	if net.ParseIP(cfg.Hostname) == nil && !regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*$`).MatchString(cfg.Hostname) {
		return cfg, fmt.Errorf("invalid target host")
	}
	return cfg, nil
}

// Require a canonical, absolute home path before using it in either the rule
// or the observation commands. Only accept a single run-specific child of that home.
func parityFixturePath(home, path string) bool {
	return home != "/" && filepath.IsAbs(home) && filepath.Clean(home) == home &&
		regexp.MustCompile(`^/[A-Za-z0-9_./-]+$`).MatchString(home) &&
		filepath.Dir(path) == home && regexp.MustCompile(`^\.kensa-parity\.[a-f0-9]{32}$`).MatchString(filepath.Base(path))
}

// Only called with a validated absolute path and controller-generated UUID.
// Work relative to the verified home directory. Never follow a replacement
// symlink or remove a file whose contents no longer identify this run.
func parityFileCommand(action, path, marker, original string) string {
	return `python3 -I -c '
import os, stat, sys
action, path, token, original = sys.argv[1:]
home, name = os.path.split(path)
if os.path.realpath(home) != home:
    sys.exit("unexpected home")
directory = os.open(home, os.O_DIRECTORY | os.O_NOFOLLOW)
def identity(info):
    return str(info.st_dev) + ":" + str(info.st_ino)

# Embed the original identity for reconciliation after a lost create reply.
def stamp(info):
    return (token + ":" + identity(info)).encode()

flags = os.O_NOFOLLOW | os.O_NONBLOCK
if action == "create":
    # The kernel discards the unnamed inode on any pre-publication exit.
    # Unsupported filesystems fail closed, without a named staging file.
    fd = os.open(".", os.O_TMPFILE | os.O_RDWR, 0o600, dir_fd=directory)
    os.fchmod(fd, 0o600)
    info = os.fstat(fd)
    if stat.S_IMODE(info.st_mode) != 0o600:
        sys.exit("unreadable marker")
    data = stamp(info)
    if os.write(fd, data) != len(data):
        sys.exit("incomplete marker")
    os.link("/proc/self/fd/" + str(fd), name, dst_dir_fd=directory, follow_symlinks=True)
elif action == "remove":
    try:
        fd = os.open(name, flags, dir_fd=directory)
    except FileNotFoundError:
        if original != "-":
            sys.exit("original fixture missing")
        print("absent")
        sys.exit(0)
else:
    sys.exit("unknown action")
info = os.fstat(fd)
if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
    sys.exit("unexpected fixture ownership or type")
if original != "-" and identity(info) != original:
    sys.exit("original fixture replaced")
data = stamp(info)
if os.pread(fd, len(data)+1, 0) != data:
    sys.exit("foreign fixture")
if os.path.realpath(path) != path or not os.path.samestat(info, os.lstat(path)):
    sys.exit("fixture changed")
if action == "create":
    os.fchmod(fd, 0o644)
    print(path + " " + identity(info))
else:
    # One operator owns the disposable guest. Move the current directory
    # entry into a private directory before deciding whether to unlink it.
    box = ".parity-clean-" + os.urandom(16).hex()
    os.umask(0o077)
    os.mkdir(box, mode=0o700, dir_fd=directory)
    location = os.path.join(home, box, "held")
    try:
        private = os.open(box, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
        owner = os.fstat(private)
        if owner.st_uid != os.getuid() or stat.S_IMODE(owner.st_mode) != 0o700:
            sys.exit("unexpected quarantine ownership")
        os.rename(name, "held", src_dir_fd=directory, dst_dir_fd=private)
        held = os.lstat("held", dir_fd=private)
        if (not os.path.samestat(info, held) or held.st_nlink != 1 or
                held.st_uid != os.getuid() or os.pread(fd, len(data)+1, 0) != data):
            sys.exit("fixture changed during cleanup")
        os.unlink("held", dir_fd=private)
        if not os.path.samestat(owner, os.lstat(box, dir_fd=directory)):
            sys.exit("quarantine changed")
        os.rmdir(box, dir_fd=directory)
    except BaseException:
        print("cleanup unconfirmed, inspect " + location, file=sys.stderr)
        raise
    try:
        os.lstat(path)
    except FileNotFoundError:
        print("absent")
    else:
        sys.exit("fixture still present")
' ` + action + " " + path + " " + marker + " " + original
}

func paritySigningKey(t *testing.T, dir string) (string, *evidence.Signer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "parity.priv")
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return key, evidence.NewVerifier(pub)
}

// Consume a single-use decoded result. Keep details, state data, status,
// validators and signer identity intact, including nil versus populated fields.
func normalizeParity(result *api.RemediationResult) {
	clearTimes := func(states []api.PreState) {
		for i := range states {
			states[i].CapturedAt = time.Time{}
		}
	}
	for i := range result.Transactions {
		tx := &result.Transactions[i]
		tx.TransactionID = uuid.Nil
		tx.StartedAt, tx.FinishedAt = time.Time{}, time.Time{}
		if tx.CommittedAt != nil {
			tx.CommittedAt = &time.Time{}
		}
		if tx.RolledBackAt != nil {
			tx.RolledBackAt = &time.Time{}
		}
		clearTimes(tx.PreStates)
		if env := tx.Envelope; env != nil {
			env.TransactionID = uuid.Nil
			env.StartedAt, env.FinishedAt = time.Time{}, time.Time{}
			env.Signature = nil
			clearTimes(env.PreStateBundle)
			clearTimes(env.PostStateBundle)
		}
	}
}

// TestLiveAgentMode_FilePermissionsParity uses the operator's login for
// fixture creation and checks. KENSA_TEST_SSH_SUDO=1 opts both CLI runs into
// non-interactive sudo on the disposable guest.
//
// @spec agent-live-host-parity
// @ac AC-02
// @ac AC-03
// @ac AC-04
// @ac AC-06
func TestLiveAgentMode_FilePermissionsParity(t *testing.T) {
	address := os.Getenv("KENSA_TEST_SSH_HOST")
	if address == "" || os.Getenv("KENSA_TEST_AGENT_MODE") != "1" {
		t.Skip("requires KENSA_TEST_SSH_HOST and KENSA_TEST_AGENT_MODE=1 for disposable-host parity")
	}
	cfg, err := parityHost(address)
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	binary := filepath.Join(work, "kensa")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v: %s", err, output)
	}
	digest := func() string {
		t.Helper()
		f, err := os.Open(binary)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", h.Sum(nil))
	}
	built := digest()
	t.Logf("cli_sha256_before=%s", built)
	t.Cleanup(func() {
		after := digest()
		t.Logf("cli_sha256_after=%s", after)
		if after != built {
			t.Error("CLI binary changed during parity run")
		}
	})
	key, verifier := paritySigningKey(t, work)
	transport, err := (ssh.Factory{}).Connect(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := transport.Close(); err != nil {
			t.Errorf("close observer: %v", err)
		}
	})
	observe := func(t *testing.T, command string) string {
		t.Helper()
		// Cleanup also runs after testing has canceled t.Context().
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := transport.Run(ctx, command)
		if err != nil || out == nil || !out.OK() {
			t.Fatalf("fixture observation failed: %v, result %v", err, out)
		}
		return out.Stdout
	}
	home := observe(t, `cd "$HOME" && pwd -P`)
	// Register reconciliation before asking the guest to create anything.
	// The name and independent content marker survive a lost create reply.
	path := home + "/.kensa-parity." + strings.ReplaceAll(uuid.NewString(), "-", "")
	if !parityFixturePath(home, path) {
		t.Fatal("unsafe home path")
	}
	marker := uuid.NewString()
	original := "-"
	created, removed := false, false
	remove := func(t *testing.T) {
		t.Helper()
		if !created {
			t.Errorf("creation outcome unknown, cleanup unconfirmed for %s until guest reconciliation", path)
		}
		if !parityCleanupConfirmed(created, observe(t, parityFileCommand("remove", path, marker, original))) {
			t.Fatalf("fixture cleanup unconfirmed at %s", path)
		}
		removed = true
	}
	t.Cleanup(func() {
		if !removed {
			t.Logf("reconciling fixture at %s", path)
			remove(t)
		}
	})
	reply := observe(t, parityFileCommand("create", path, marker, "-"))
	resolved, id, ok := strings.Cut(reply, " ")
	if !ok || !regexp.MustCompile(`^[0-9]+:[0-9]+$`).MatchString(id) {
		t.Fatal("missing fixture identity")
	}
	original = id
	if resolved != path || filepath.Dir(resolved) != home || observe(t, "realpath -- "+path) != resolved {
		t.Fatal("fixture did not resolve under the operator home")
	}
	created = true
	t.Run("agent-live-host-parity/AC-03", func(t *testing.T) {
		if observe(t, "realpath -- "+path) != resolved {
			t.Fatal("fixture no longer resolves to the checked path")
		}
	})
	if t.Failed() {
		return
	}
	// The observer is independent of CLI output. ctime may change with
	// chmod, but must be stable across checks and the no-op remediation.
	snapshot := func(t *testing.T, mode string) parityFixtureState {
		t.Helper()
		state := observe(t, "stat -c '%a %z|%d:%i %u %g %h %s %y' -- "+path+
			" && sha256sum -- "+path+
			` && python3 -I -c 'import hashlib,os,sys; p=sys.argv[1]; print(sorted((k,hashlib.sha256(os.getxattr(p,k)).hexdigest()) for k in os.listxattr(p)))' `+path)
		stamp, identity, ok := strings.Cut(state, "|")
		if !ok || !strings.HasPrefix(stamp, mode+" ") {
			t.Fatalf("expected mode %s, got %q", mode, state)
		}
		if !strings.HasPrefix(identity, original+" ") {
			t.Fatal("fixture no longer matches the original device and inode")
		}
		return parityFixtureState{identity, strings.TrimPrefix(stamp, mode+" ")}
	}
	expected := snapshot(t, "644")
	rule := filepath.Join(work, "fixture.yml")
	if err := os.WriteFile(rule, []byte(fmt.Sprintf(parityRule, path, path)), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, direct bool) api.RemediationResult {
		t.Helper()
		db := filepath.Join(work, fmt.Sprintf("direct-%t.db", direct))
		cli := func(result any, verb string, args ...string) {
			t.Helper()
			flags := []string{"--db", db, verb}
			if verb != "history" {
				flags = append(flags, "-H", cfg.Hostname, "--port", strconv.Itoa(cfg.Port), "--strict-host-keys")
				if os.Getenv("KENSA_TEST_SSH_SUDO") == "1" {
					flags = append(flags, "--sudo")
				}
				if cfg.User != "" {
					flags = append(flags, "--user", cfg.User)
				}
				if cfg.KeyPath != "" {
					flags = append(flags, "--key", cfg.KeyPath)
				}
			}
			cmd := exec.CommandContext(t.Context(), binary, append(flags, args...)...)
			cmd.Dir = work
			for _, pair := range os.Environ() {
				if !strings.HasPrefix(pair, "KENSA_") {
					cmd.Env = append(cmd.Env, pair)
				}
			}
			cmd.Env = append(cmd.Env, "KENSA_SIGNING_KEY="+key)
			if direct {
				cmd.Env = append(cmd.Env, "KENSA_NO_AGENT=1")
			}
			var diagnostics bytes.Buffer
			cmd.Stderr = &diagnostics
			output, err := cmd.Output()
			if err != nil {
				t.Fatalf("%s (direct=%t): %v: %s", verb, direct, err, diagnostics.String())
			}
			// Rollback silently opts out. Only remediate announces direct
			// mode. Check and history never open an agent in this CLI.
			const handshake = "bootstrap+spawn+handshake completed for host "
			wantAgent := !direct && (verb == "remediate" || verb == "rollback")
			log := diagnostics.String()
			if strings.Contains(log, handshake) != wantAgent ||
				(wantAgent && !strings.Contains(log, handshake+cfg.Hostname+"\n")) ||
				strings.Contains(log, "direct-SSH mode (KENSA_NO_AGENT=1)") != (direct && verb == "remediate") {
				t.Fatalf("%s transport diagnostics inconsistent with direct=%t", verb, direct)
			}
			if err := json.Unmarshal(output, result); err != nil {
				t.Fatalf("%s result: %v", verb, err)
			}
		}
		scan := func(want api.ComplianceStatus, mode string, before parityFixtureState) {
			t.Helper()
			var result api.ScanResult
			cli(&result, "check", "--output", "json", rule)
			if result.HostID != cfg.Hostname || len(result.Outcomes) != 1 || result.Outcomes[0].RuleID != "live-parity-fixture" || result.Outcomes[0].Status != want {
				t.Fatalf("unexpected check result for direct=%t: %+v", direct, result.Outcomes)
			}
			detail := result.Outcomes[0].Detail
			prefix := "file_permissions: " + path
			if (want == api.ComplianceFail && detail != prefix+": mode 644 (want 0600)") ||
				(want == api.CompliancePass && !strings.HasPrefix(detail, prefix+" mode=600 owner=")) || snapshot(t, mode) != before {
				t.Fatalf("unexpected check detail or fixture change: %s", detail)
			}
		}
		before := snapshot(t, "644")
		if !expected.unchanged(before) {
			t.Fatal("baseline fixture mismatch")
		}
		scan(api.ComplianceFail, "644", before)
		var result api.RemediationResult
		cli(&result, "remediate", "--output", "json", rule)
		if result.HostID != cfg.Hostname || len(result.Transactions) != 1 {
			t.Fatal("expected one result on the selected host")
		}
		tx := result.Transactions[0]
		if tx.Envelope == nil || tx.Envelope.HostID != cfg.Hostname {
			t.Fatalf("signed host mismatch (direct=%t, missing envelope=%t)", direct, tx.Envelope == nil)
		}
		if tx.TransactionID == uuid.Nil || tx.Status != api.StatusCommitted || tx.AlreadyCompliant || tx.HostUnchanged || tx.Error != nil ||
			len(tx.Steps) != 1 || !tx.Steps[0].Success || tx.Steps[0].Mechanism != "file_permissions" ||
			tx.Envelope.TransactionID != tx.TransactionID || tx.Envelope.RuleID != "live-parity-fixture" {
			t.Fatalf("expected one committed permissions change (direct=%t, status=%s, steps=%d)", direct, tx.Status, len(tx.Steps))
		}
		verified, err := verifier.Verify(tx.Envelope)
		if err != nil || verified == nil || !verified.Valid || len(verified.Warnings) != 0 {
			t.Fatalf("invalid signed evidence: %v", err)
		}
		history := func(want api.TransactionStatus, mode string, prior parityFixtureState) {
			t.Helper()
			var page api.QueryResult
			cli(&page, "history", "--format", "json")
			if !prior.unchanged(snapshot(t, mode)) {
				t.Fatal("fixture changed while reading history")
			}
			if page.Total != 1 || len(page.Transactions) != 1 {
				t.Fatalf("expected one stored transaction, got %d", page.Total)
			}
			row := page.Transactions[0]
			if row.ID != tx.TransactionID || row.Status != want || row.RuleID != "live-parity-fixture" || row.HostID != cfg.Hostname {
				t.Fatalf("unexpected history for %s: status %s", tx.TransactionID, row.Status)
			}
		}
		applied := snapshot(t, "600")
		if applied.identity != expected.identity {
			t.Fatal("fixture changed beyond mode and ctime")
		}
		history(api.StatusCommitted, "600", applied)
		scan(api.CompliancePass, "600", applied)
		var repeat api.RemediationResult
		cli(&repeat, "remediate", "--output", "json", rule)
		if repeat.HostID != cfg.Hostname || len(repeat.Transactions) != 1 {
			t.Fatal("expected one repeat result")
		}
		noop := repeat.Transactions[0]
		if noop.TransactionID == tx.TransactionID || noop.TransactionID == uuid.Nil || !noop.AlreadyCompliant || !noop.HostUnchanged ||
			noop.Status != api.StatusCommitted || noop.Error != nil || len(noop.Steps) != 1 || !noop.Steps[0].Success ||
			noop.Steps[0].Mechanism != "check" || snapshot(t, "600") != applied {
			t.Fatal("repeat remediation was not a check-only no-op")
		}
		history(api.StatusCommitted, "600", applied)
		var rollback api.RollbackResult
		cli(&rollback, "rollback", "--txn", tx.TransactionID.String(), "--format", "json")
		restored := snapshot(t, "644")
		if !rollback.Success || rollback.PartialRestore || restored.identity != expected.identity {
			t.Fatal("rollback did not restore fixture")
		}
		history(api.StatusRolledBack, "644", restored)
		scan(api.ComplianceFail, "644", restored)
		expected = restored
		t.Logf("direct=%t transaction=%s repeat=%s signed_host_match=true stored_host_match=true checks=fail/pass/fail modes=0644/0600/0600/0644 original=rolled_back rollback_handshake=%t", direct, tx.TransactionID, noop.TransactionID, !direct)
		return result
	}
	parityRoundTrips(t, run)
	t.Run("agent-live-host-parity/AC-04", remove)
}

type parityFixtureState struct{ identity, ctime string }

// Read-only intervals include history queries and the gap between modes.
// Only remediation and rollback may advance ctime.
func (prior parityFixtureState) unchanged(current parityFixtureState) bool {
	return prior == current
}

func TestParityReadOnlyIntervals(t *testing.T) {
	prior := parityFixtureState{identity: "same inode and contents", ctime: "first"}
	if !prior.unchanged(prior) {
		t.Fatal("identical snapshot rejected")
	}
	changed := prior
	changed.ctime = "later"
	if prior.unchanged(changed) {
		t.Fatal("ctime-only change missed")
	}
}

func parityCleanupConfirmed(created bool, observation string) bool {
	return created && observation == "absent"
}

// Either criterion can be selected alone. Never retry a failed mutation.
func parityRoundTrips(t *testing.T, run func(*testing.T, bool) api.RemediationResult) {
	t.Helper()
	var agent, direct api.RemediationResult
	started, completed := false, false
	ensure := func(t *testing.T) {
		t.Helper()
		if !started {
			started = true
			agent, direct = run(t, false), run(t, true)
			completed = true
		}
		if !completed {
			t.Fatal("previous round trip failed")
		}
	}
	t.Run("agent-live-host-parity/AC-06", ensure)
	t.Run("agent-live-host-parity/AC-02", func(t *testing.T) {
		ensure(t)
		if len(agent.Transactions) != 1 || len(direct.Transactions) != 1 {
			t.Fatal("both complete round trips required for comparison")
		}
		if agent.Transactions[0].TransactionID == direct.Transactions[0].TransactionID {
			t.Fatal("transaction IDs reused")
		}
		normalizeParity(&agent)
		normalizeParity(&direct)
		if !reflect.DeepEqual(agent, direct) {
			t.Fatal("normalized agent and direct remediation results differ")
		}
	})
}

// @spec agent-live-host-parity
// @ac AC-01
func TestParityRequiresBothInputs(t *testing.T) {
	const name = "TestLiveAgentMode_FilePermissionsParity"
	for _, tc := range []struct {
		name string
		env  []string
	}{
		{"unset", []string{}},
		{"empty", []string{"KENSA_TEST_SSH_HOST=", "KENSA_TEST_AGENT_MODE="}},
		{"mode_only", []string{"KENSA_TEST_AGENT_MODE=1"}},
		{"host_only", []string{"KENSA_TEST_SSH_HOST=invalid host"}},
		{"disabled", []string{"KENSA_TEST_SSH_HOST=invalid host", "KENSA_TEST_AGENT_MODE=0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Capture the actual skip diagnostic. Never inherit a live target.
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+name+"$", "-test.v")
			cmd.Env = tc.env
			out, err := cmd.CombinedOutput()
			if err != nil || !bytes.Contains(out, []byte("--- SKIP: "+name+" ")) ||
				!bytes.Contains(out, []byte("KENSA_TEST_SSH_HOST")) ||
				!bytes.Contains(out, []byte("KENSA_TEST_AGENT_MODE=1")) {
				t.Fatalf("expected skip naming both opt-ins, got %v:\n%s", err, out)
			}
		})
	}
	t.Log("// @spec agent-live-host-parity")
	t.Log("// @ac AC-01")
}

func TestParityFixturePath(t *testing.T) {
	home := "/home/operator"
	suffix := "/.kensa-parity.0123456789abcdef0123456789abcdef"
	if !parityFixturePath(home, home+suffix) {
		t.Fatal("valid fixture rejected")
	}
	for _, path := range []string{"/etc" + suffix, home + "/../other" + suffix, home + "/nested" + suffix, home + "/.kensa-parity.123;456789"} {
		if parityFixturePath(home, path) {
			t.Fatalf("accepted unsafe path %q", path)
		}
	}
}

func TestParityFilteredRoundTrips(t *testing.T) {
	if os.Getenv("KENSA_PARITY_FILTER_CHILD") == "1" {
		var calls []bool
		parityRoundTrips(t, func(_ *testing.T, direct bool) api.RemediationResult {
			calls = append(calls, direct)
			return api.RemediationResult{Transactions: []api.TransactionResult{{TransactionID: uuid.New()}}}
		})
		if !reflect.DeepEqual(calls, []bool{false, true}) {
			t.Fatalf("unexpected transport sequence %v", calls)
		}
		return
	}
	for _, filter := range []string{"02", "06", "(02|06)"} {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestParityFilteredRoundTrips$/^agent-live-host-parity$/^AC-"+filter+"$")
		cmd.Env = []string{"KENSA_PARITY_FILTER_CHILD=1"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("filter %s: %v: %s", filter, err, out)
		}
	}
}

// Probe only the local controller. The live fixture always requires the
// target to support unnamed inodes and publication, with no fallback.
func probeParityPublication(t *testing.T, home string) string {
	t.Helper()
	const probe = `
import errno, os, sys
if not hasattr(os, "O_TMPFILE"):
    print("Python lacks os.O_TMPFILE")
    sys.exit(77)
directory = os.open(sys.argv[1], os.O_DIRECTORY)
try:
    fd = os.open(".", os.O_TMPFILE | os.O_RDWR, 0o600, dir_fd=directory)
    os.link("/proc/self/fd/" + str(fd), "probe", dst_dir_fd=directory, follow_symlinks=True)
except OSError as exc:
    if exc.errno not in (errno.EOPNOTSUPP, errno.EINVAL, errno.EISDIR, errno.ENOENT,
                         errno.ENOSYS, errno.EPERM, errno.EACCES, errno.EXDEV):
        raise
    print(exc)
    sys.exit(77)
os.unlink("probe", dir_fd=directory)
`
	cmd := exec.CommandContext(t.Context(), "python3", "-I", "-c", probe, home)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return ""
	}
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 77 {
		t.Fatalf("local publication probe: %v: %s", err, out)
	}
	return "O_TMPFILE or /proc/self/fd publication unavailable: " + strings.TrimSpace(string(out))
}

const parityTestSuffix = "/.kensa-parity.0123456789abcdef0123456789abcdef"

func parityLocalHome(t *testing.T, parents []string, probe func(*testing.T, string) string) string {
	t.Helper()
	var reasons []string
	for _, parent := range parents {
		dir, err := os.MkdirTemp(parent, "kensa-parity-")
		if err != nil {
			if os.IsNotExist(err) || os.IsPermission(err) {
				reasons = append(reasons, err.Error())
				continue
			}
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.RemoveAll(dir); err != nil {
				t.Error(err)
			}
		})
		home, err := filepath.EvalSymlinks(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !parityFixturePath(home, home+parityTestSuffix) {
			reasons = append(reasons, "unsuitable path "+home)
			continue
		}
		if why := probe(t, home); why != "" {
			reasons = append(reasons, home+": "+why)
			continue
		}
		return home
	}
	message := "no suitable local fixture directory: " + strings.Join(reasons, "; ")
	if os.Getenv("CI") != "" || os.Getenv("GITHUB_ACTIONS") != "" {
		t.Fatal(message)
	}
	t.Skip(message)
	return ""
}

func TestParityLocalFallback(t *testing.T) {
	calls := 0
	home := parityLocalHome(t, []string{"/tmp", "/tmp"}, func(_ *testing.T, dir string) string {
		calls++
		if calls == 1 {
			return "unsupported filesystem"
		}
		return ""
	})
	if calls != 2 || home == "" {
		t.Fatal("did not select supported fallback")
	}
}

func TestParityFixtureReconciliation(t *testing.T) {
	home := parityLocalHome(t, []string{os.TempDir(), "/tmp", "/var/tmp", "/dev/shm"}, probeParityPublication)
	path := home + parityTestSuffix
	marker := uuid.NewString()
	original := "-"
	run := func(action string, wantSuccess bool) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "sh", "-c", parityFileCommand(action, path, marker, original))
		out, err := cmd.CombinedOutput()
		if (err == nil) != wantSuccess {
			t.Fatalf("%s: unexpected outcome %v: %s", action, err, out)
		}
		if action == "create" && err == nil {
			original = strings.TrimPrefix(strings.TrimSpace(string(out)), path+" ")
			if !regexp.MustCompile(`^[0-9]+:[0-9]+$`).MatchString(original) {
				t.Fatal("missing original identity")
			}
		}
	}
	// A delayed create can still publish after the first absence observation.
	run("remove", true)
	if parityCleanupConfirmed(false, "absent") {
		t.Fatal("absence cannot settle an unknown creation")
	}
	short := strings.Replace(parityFileCommand("create", path, marker, "-"), "os.write(fd, data)", "os.write(fd, data[:1])", 1)
	if out, err := exec.CommandContext(t.Context(), "sh", "-c", short).CombinedOutput(); err == nil || !bytes.Contains(out, []byte("incomplete marker")) {
		t.Fatalf("short write did not fail as expected: %v %s", err, out)
	}
	empty := func() {
		t.Helper()
		if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
			t.Fatalf("unexpected fixture residue: %v %v", entries, err)
		}
	}
	empty()
	// End the creator abruptly on either side of the single publication step.
	create := parityFileCommand("create", path, marker, "-")
	for _, published := range []bool{false, true} {
		point, interrupt := "    os.link(", "    os._exit(73)\n    os.link("
		if published {
			point, interrupt = "elif action", "    os._exit(73)\nelif action"
		}
		probe := "umask 0777; " + strings.Replace(create, point, interrupt, 1)
		cmd := exec.CommandContext(t.Context(), "sh", "-c", probe)
		if out, err := cmd.CombinedOutput(); err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 73 {
			t.Fatalf("interruption missed (published=%t): %v %s", published, err, out)
		}
		if published {
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("wrong publication mode under restrictive umask: %v %v", info, err)
			}
			if got, err := os.ReadFile(path); err != nil || !strings.HasPrefix(string(got), marker+":") {
				t.Fatalf("published marker missing: %v", err)
			}
		} else {
			empty()
		}
		run("remove", true)
		empty()
	}
	run("create", true)
	run("remove", true)
	empty()
	original = "-"
	run("create", true)
	original = "-" // Discard the response as if it never arrived.
	run("create", false)
	run("remove", true)
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("fixture remained after cleanup: %v", err)
	}
	run("remove", true)
	if err := os.WriteFile(path, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	run("create", false)
	run("remove", false)
	if contents, err := os.ReadFile(path); err != nil || string(contents) != "foreign" {
		t.Fatal("foreign file changed")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
	run("remove", false)
	if dest, err := os.Readlink(path); err != nil || dest != "missing" {
		t.Fatal("foreign link changed")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	run("create", true)
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	replace := path + ".replacement"
	if err := os.WriteFile(replace, contents, 0600); err != nil {
		t.Fatal(err)
	}
	// Interleave a same-owner replacement after preflight validation.
	swap := strings.Replace(parityFileCommand("remove", path, marker, original),
		"    os.mkdir(box", "    os.replace(path + \".replacement\", path)\n    os.mkdir(box", 1)
	out, err := exec.CommandContext(t.Context(), "sh", "-c", swap).CombinedOutput()
	boxes, globErr := filepath.Glob(home + "/.parity-clean-*/held")
	if err == nil || globErr != nil || len(boxes) != 1 || !bytes.Contains(out, []byte(boxes[0])) {
		t.Fatalf("replacement not quarantined: %v %v %s", err, boxes, out)
	}
	if err := os.Rename(boxes[0], path); err != nil {
		t.Fatal(err)
	}
	run("remove", false) // Same bytes but different original device/inode.
	original = "-"
	run("remove", false) // Lost response still requires an inode-bound marker.
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(contents, got) {
		t.Fatal("same-marker replacement changed")
	}
}

func TestParityNormalization(t *testing.T) {
	fixture := func() api.RemediationResult {
		now := time.Now()
		tid := uuid.New()
		return api.RemediationResult{HostID: "host", Transactions: []api.TransactionResult{{
			TransactionID: tid, StartedAt: now, FinishedAt: now, CommittedAt: &now,
			Steps:    []api.StepResult{{Mechanism: "file_permissions", Success: true, Detail: "changed"}},
			Envelope: &api.EvidenceEnvelope{TransactionID: tid, StartedAt: now, FinishedAt: now, Signature: tid[:], PreStateBundle: []api.PreState{{CapturedAt: now, Data: map[string]any{"mode": "644"}}}},
		}}}
	}
	a, b := fixture(), fixture()
	normalizeParity(&a)
	normalizeParity(&b)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("timing and ID differences survived normalization")
	}
	b.Transactions[0].Steps[0].Detail = "different"
	if reflect.DeepEqual(a, b) {
		t.Fatal("step detail difference lost")
	}
	b.Transactions[0].Steps[0].Detail = "changed"
	b.Transactions[0].Envelope.PreStateBundle[0].Data["mode"] = "600"
	if reflect.DeepEqual(a, b) {
		t.Fatal("pre-state difference lost")
	}
}
