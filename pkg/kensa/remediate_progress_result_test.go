package kensa

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/check"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/detect"
	"github.com/Hanalyx/kensa/internal/progress"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"github.com/Hanalyx/kensa/internal/transport/sshmux"
	"github.com/Hanalyx/kensa/internal/transport/sshtest"
)

// The test executable doubles as SSH only in a subprocess explicitly given
// this fixture file. Every accepted command and SSH argument is enumerated.
func init() {
	if path := os.Getenv("KENSA_KN198_SSH_FIXTURE"); path != "" {
		os.Exit(runRemediationSSH(path, os.Args[1:]))
	}
}

type remediationSSHFixture struct {
	Commands      map[string]api.CommandResult
	RejectConnect bool
	Unexpected    string
	EventLog      string
	// SleepSeconds delays the answer to a command, so a deadline can pass
	// while it runs.
	SleepSeconds map[string]int
}

func runRemediationSSH(path string, args []string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 255
	}
	var fixture remediationSSHFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		return 255
	}
	reject := func() int {
		_ = os.WriteFile(fixture.Unexpected, []byte(fmt.Sprintf("unexpected SSH invocation: %q\n", args)), 0o600)
		return 255
	}
	if len(args) == 24 && strings.HasPrefix(args[8], "ControlPath=") && connectMark.MatchString(args[4]) {
		want := []string{"-fN", "-o", "PermitLocalCommand=no", "-o", args[4], "-o", "ControlMaster=yes", "-o", args[8], "-o", "LogLevel=ERROR", "-o", "ControlPersist=14400", "-o", "ServerAliveInterval=60", "-o", "ServerAliveCountMax=3", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=30", "-p", "22", "fixture-host"}
		if !reflect.DeepEqual(args, want) {
			return reject()
		}
		if fixture.RejectConnect {
			return 255
		}
		return sshtest.StartMaster(args)
	}
	if len(args) == 9 && strings.HasPrefix(args[5], "ControlPath=") {
		for _, verb := range []string{"check", "exit"} {
			if reflect.DeepEqual(args, append(append([]string{"-O", verb}, sshmux.ClientOptions(strings.TrimPrefix(args[5], "ControlPath="))...), "fixture-host")) {
				code, _ := sshtest.Control(args)
				return code
			}
		}
	}
	if len(args) != 10 || !strings.HasPrefix(args[3], "ControlPath=") ||
		!reflect.DeepEqual(args[:9], append(sshmux.ClientOptions(strings.TrimPrefix(args[3], "ControlPath=")), "-p", "22", "fixture-host")) {
		return reject()
	}
	command, wrapped := targetenv.Unwrap(args[len(args)-1])
	if !wrapped {
		return reject()
	}
	result, ok := fixture.Commands[command]
	if !ok {
		return reject()
	}
	record := func(stage string) bool {
		if fixture.EventLog == "" {
			return true
		}
		f, err := os.OpenFile(fixture.EventLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return false
		}
		_, err = fmt.Fprintf(f, "%s\t%s\n", stage, command)
		closeErr := f.Close()
		return err == nil && closeErr == nil
	}
	if !record("start") {
		return 255
	}
	if seconds := fixture.SleepSeconds[command]; seconds > 0 {
		time.Sleep(time.Duration(seconds) * time.Second)
	}
	if _, err := fmt.Fprint(os.Stdout, result.Stdout); err != nil {
		return 255
	}
	if _, err := fmt.Fprint(os.Stderr, result.Stderr); err != nil {
		return 255
	}
	if !record("done") {
		return 255
	}
	return result.ExitCode
}

func installRemediationSSH(t *testing.T, rejectConnect bool) {
	t.Helper()
	dir := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(executable, filepath.Join(dir, "ssh")); err != nil {
		t.Fatal(err)
	}
	fixture := remediationSSHFixture{Commands: make(map[string]api.CommandResult), RejectConnect: rejectConnect, Unexpected: filepath.Join(dir, "unexpected"), EventLog: filepath.Join(dir, "commands.log")}
	// Static command list from detect.go at de5efe8. New commands must be
	// reviewed explicitly rather than being silently accepted by this fixture.
	for _, command := range remediationCapabilityCommands {
		fixture.Commands[command] = api.CommandResult{ExitCode: 1}
	}
	fixture.Commands[detect.OSReleaseCommand] = api.CommandResult{Stdout: "ID=rhel\nVERSION_ID=\"9.6\"\n"}
	fixture.Commands[check.SysctlReadCommand("net.ipv4.ip_forward")] = api.CommandResult{Stdout: "1\n"}
	data, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "fixture.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KENSA_KN198_SSH_FIXTURE", path)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	t.Cleanup(func() {
		data, err := os.ReadFile(fixture.Unexpected)
		if err == nil {
			t.Errorf("%s", data)
		} else if !errors.Is(err, fs.ErrNotExist) {
			t.Error(err)
		}
	})
}

type progressRemediationEngine struct {
	api.Engine
	abort     error
	calls     []*api.Transaction
	committed []api.TransactionResult
}

func (e *progressRemediationEngine) Run(_ context.Context, _ api.Transport, txn *api.Transaction, nonBlocking bool) (*api.TransactionResult, error) {
	e.calls = append(e.calls, txn)
	if nonBlocking {
		return nil, errors.New("unexpected nonblocking Run")
	}
	if len(e.calls) == 2 && e.abort != nil {
		return nil, e.abort
	}
	if len(e.calls) > 2 {
		return nil, errors.New("runner continued after abort")
	}
	result := progressCommittedTransaction(txn.ID, txn.RuleID)
	e.committed = append(e.committed, result)
	return &result, nil
}

func progressCommittedTransaction(id uuid.UUID, ruleID string) api.TransactionResult {
	at := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	steps := []api.StepResult{{StepIndex: 0, Mechanism: "sysctl_set", Capturable: true, Success: true, Detail: "fixture committed sysctl"}}
	pre := []api.PreState{{StepIndex: 0, Mechanism: "sysctl_set", Capturable: true, Data: map[string]interface{}{"value": "1"}, CapturedAt: at}}
	return api.TransactionResult{
		TransactionID: id, Status: api.StatusCommitted, Steps: steps, PreStates: pre,
		StartedAt: at, FinishedAt: at, CommittedAt: &at, Verified: true,
		Envelope: &api.EvidenceEnvelope{
			SchemaVersion: "v2", TransactionID: id, RuleID: ruleID, HostID: "fixture-host",
			Decision: api.StatusCommitted, ApplySteps: steps, PreStateBundle: pre,
			ValidatorResults: []api.ValidatorResult{{Name: "post-apply-recheck", Passed: true, Detail: "verified: rule check passes after apply"}},
			SigningKeyID:     "fixture-key", Signature: []byte{1, 2, 3},
		},
	}
}

func progressRemediationRules() []*api.Rule {
	var rules []*api.Rule
	for _, id := range []string{"first-rule", "second-rule", "must-not-run"} {
		implementation := func(value string) api.Implementation {
			return api.Implementation{
				Check:       api.Check{Method: "sysctl_value", Params: api.Params{"key": "net.ipv4.ip_forward", "expected": "0"}},
				Remediation: api.Remediation{Mechanism: "sysctl_set", Params: api.Params{"key": "net.ipv4.ip_forward", "value": value}},
			}
		}
		ordinary, alternate := implementation("0"), implementation("2")
		ordinary.Default, alternate.When = true, "selinux"
		rules = append(rules, &api.Rule{ID: id, Severity: "medium", Transactional: true, Implementations: []api.Implementation{alternate, ordinary}})
	}
	return rules
}

type remediationProgressSink struct{ updates []progress.Update }

func (s *remediationProgressSink) Update(update progress.Update) {
	s.updates = append(s.updates, update)
}

func requireProgressEvidence(t *testing.T, got *api.RemediationResult, engine *progressRemediationEngine, commits int) {
	t.Helper()
	if got == nil {
		t.Fatal("real runner's partial result was discarded")
	}
	if got.HostID != "fixture-host" {
		t.Errorf("HostID = %q", got.HostID)
	}
	if len(got.Transactions) != commits || len(engine.committed) != commits {
		t.Fatalf("completed transactions = %d, engine commits = %d, want %d", len(got.Transactions), len(engine.committed), commits)
	}
	for i, transaction := range got.Transactions {
		want := progressCommittedTransaction(engine.calls[i].ID, engine.calls[i].RuleID)
		if !reflect.DeepEqual(transaction, want) {
			t.Fatalf("transaction %d lost status, steps or evidence: %#v", i, transaction)
		}
	}
}

func requireProgressAbort(t *testing.T, engine *progressRemediationEngine, gotErr, wantErr error) {
	t.Helper()
	if gotErr != wantErr {
		t.Fatalf("runner error = %v, want the exact fixture error %v", gotErr, wantErr)
	}
	if len(engine.calls) != 2 || len(engine.committed) != 1 || engine.calls[0].RuleID != "first-rule" || engine.calls[1].RuleID != "second-rule" {
		t.Fatalf("fixture did not reach commit-then-abort: calls=%#v, commits=%d", engine.calls, len(engine.committed))
	}
	t.Log("real runner committed first-rule then aborted second-rule with the exact fixture error")
}

// @spec remediation-partial-result
// @ac AC-07
func TestRemediateWithProgressPartialResult(t *testing.T) {
	t.Run("remediation-partial-result/AC-07", func(t *testing.T) {
		installRemediationSSH(t, false)
		wantErr := fmt.Errorf("second rule: %w", api.ErrRecoverActive)
		engine := &progressRemediationEngine{abort: wantErr}
		sink := &remediationProgressSink{}
		got, err := (&Service{eng: engine}).RemediateWithProgress(context.Background(), api.HostConfig{Hostname: "fixture-host"}, progressRemediationRules(), sink)
		requireProgressAbort(t, engine, err, wantErr)
		requireProgressEvidence(t, got, engine, 1)
		if err != wantErr || !errors.Is(err, api.ErrRecoverActive) {
			t.Fatalf("error identity changed: %v", err)
		}
		if len(engine.calls) != 2 || engine.calls[1].RuleID != "second-rule" {
			t.Fatalf("Run calls: %#v", engine.calls)
		}
		if len(sink.updates) != 1 || sink.updates[0].RuleID != "first-rule" || !sink.updates[0].Fixed {
			t.Fatalf("progress = %#v", sink.updates)
		}
	})
}

// @spec remediation-partial-result
// @ac AC-08
func TestRemediateWithProgressOverrides(t *testing.T) {
	t.Run("remediation-partial-result/AC-08", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			caps  api.CapabilitySet
			value string
		}{
			{"plain", nil, "0"}, {"empty", api.CapabilitySet{}, "0"}, {"override", api.CapabilitySet{"selinux": true}, "2"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				installRemediationSSH(t, false)
				wantErr := fmt.Errorf("second rule: %w", api.ErrRecoverActive)
				engine := &progressRemediationEngine{abort: wantErr}
				got, err := (&Service{eng: engine}).RemediateWithProgress(context.Background(), api.HostConfig{Hostname: "fixture-host", Capabilities: tc.caps}, progressRemediationRules(), nil)
				requireProgressAbort(t, engine, err, wantErr)
				requireProgressEvidence(t, got, engine, 1)
				if err != wantErr {
					t.Fatalf("error identity changed: %v", err)
				}
				if len(engine.calls) != 2 || engine.calls[0].Steps[0].Params["value"] != tc.value {
					t.Fatalf("wrong implementation selected: %#v", engine.calls)
				}
			})
		}
	})
}

// @spec remediation-partial-result
// @ac AC-09
func TestRemediateWithProgressErrorIdentity(t *testing.T) {
	t.Run("remediation-partial-result/AC-09", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			sentinel error
		}{
			{"canceled", context.Canceled}, {"deadline", context.DeadlineExceeded}, {"recover-active", api.ErrRecoverActive},
		} {
			t.Run(tc.name, func(t *testing.T) {
				installRemediationSSH(t, false)
				// Only ErrRecoverActive aborts the real runner. Joining the
				// other sentinel proves wrapper identity, not a canceled run.
				wantErr := errors.Join(api.ErrRecoverActive, tc.sentinel)
				engine := &progressRemediationEngine{abort: wantErr}
				got, err := (&Service{eng: engine}).RemediateWithProgress(context.Background(), api.HostConfig{Hostname: "fixture-host"}, progressRemediationRules(), nil)
				requireProgressAbort(t, engine, err, wantErr)
				requireProgressEvidence(t, got, engine, 1)
				if err != wantErr || !errors.Is(err, tc.sentinel) || !errors.Is(err, api.ErrRecoverActive) {
					t.Fatalf("error identity lost: %v", err)
				}
			})
		}
	})
}

// @spec remediation-partial-result
// @ac AC-10
func TestRemediateWithProgressNilResult(t *testing.T) {
	t.Run("remediation-partial-result/AC-10", func(t *testing.T) {
		t.Run("nil-nil", func(t *testing.T) { testProgressNilPair(t, "nil-nil") })
		t.Run("nil-error", func(t *testing.T) { testProgressNilPair(t, "nil-error") })
		t.Run("setup-connect", func(t *testing.T) {
			installRemediationSSH(t, true)
			engine := &progressRemediationEngine{}
			got, err := (&Service{eng: engine}).RemediateWithProgress(context.Background(), api.HostConfig{Hostname: "fixture-host"}, progressRemediationRules(), nil)
			if got != nil || err == nil || !strings.Contains(err.Error(), "ssh: connect failed") || len(engine.calls) != 0 {
				t.Fatalf("connection setup pair: %v, %v", got, err)
			}
		})
		t.Run("engine-not-wired", func(t *testing.T) {
			installRemediationSSH(t, false)
			got, err := (&Service{}).RemediateWithProgress(context.Background(), api.HostConfig{Hostname: "fixture-host"}, progressRemediationRules(), nil)
			if got != nil || err == nil || err.Error() != "scan: engine not wired, cannot remediate" {
				t.Fatalf("runner setup pair: %v, %v", got, err)
			}
		})
	})
}

// The real runner cannot return nil/nil. A compiler overlay forces nil result
// pairs in that
// callee only in a child build, so this tests the public wrapper's guard
// without adding a production injection point or changing source on disk.
// The partial-progress tests above use the unmodified real runner.
func testProgressNilPair(t *testing.T, pair string) {
	if os.Getenv("KENSA_TEST_PROGRESS_NIL_PAIR") == pair {
		installRemediationSSH(t, false)
		defer func() {
			if value := recover(); value != nil {
				t.Fatalf("%s runner panicked instead of returning an error: %v", pair, value)
			}
		}()
		got, err := (&Service{}).RemediateWithProgress(context.Background(), api.HostConfig{Hostname: "fixture-host"}, nil, nil)
		if got != nil || err == nil {
			t.Fatalf("%s runner must yield nil result and error: %v, %v", pair, got, err)
		}
		if pair == "nil-error" && err != api.ErrRecoverActive {
			t.Fatalf("nil/error runner error changed: %v", err)
		}
		return
	}

	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	sourcePath := filepath.Join(root, "internal", "scan", "scan.go")
	source, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	positions := token.NewFileSet()
	parsed, err := parser.ParseFile(positions, sourcePath, source, 0)
	if err != nil {
		t.Fatal(err)
	}
	var matches []*ast.FuncDecl
	for _, declaration := range parsed.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok || function.Name.Name != "RemediateForTarget" || function.Recv == nil || len(function.Recv.List) != 1 {
			continue
		}
		pointer, ok := function.Recv.List[0].Type.(*ast.StarExpr)
		if !ok {
			continue
		}
		receiver, ok := pointer.X.(*ast.Ident)
		if ok && receiver.Name == "Runner" && function.Body != nil {
			matches = append(matches, function)
		}
	}
	if len(matches) != 1 {
		t.Fatalf("nil-pair overlay needs exactly one Runner.RemediateForTarget, found %d", len(matches))
	}
	body := matches[0].Body
	start, end := positions.Position(body.Pos()).Offset, positions.Position(body.End()).Offset
	replacement := append([]byte{}, source[:start]...)
	forcedBody := "{ return nil, nil }"
	if pair == "nil-error" {
		forcedBody = "{ return nil, api.ErrRecoverActive }"
	}
	replacement = append(replacement, []byte(forcedBody)...)
	replacement = append(replacement, source[end:]...)
	dir := t.TempDir()
	replacementPath := filepath.Join(dir, "scan.go")
	if err := os.WriteFile(replacementPath, replacement, 0o600); err != nil {
		t.Fatal(err)
	}
	overlay, err := json.Marshal(map[string]any{"Replace": map[string]string{sourcePath: replacementPath}})
	if err != nil {
		t.Fatal(err)
	}
	overlayPath := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	pattern := "^TestRemediateWithProgressNilResult$/^remediation-partial-result$/^AC-10$/^" + pair + "$"
	command := exec.CommandContext(ctx, "go", "test", "-count=1", "-json", "-overlay", overlayPath, "-run", pattern, "./pkg/kensa")
	command.Dir = root
	command.Env = append(os.Environ(), "KENSA_TEST_PROGRESS_NIL_PAIR="+pair)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("nil-pair public-path child failed: %v\n%s", err, output)
	}
	decoder := json.NewDecoder(bytes.NewReader(output))
	for decoder.More() {
		var event struct{ Action, Test string }
		if err := decoder.Decode(&event); err != nil {
			t.Fatalf("nil-pair child produced invalid test JSON: %v\n%s", err, output)
		}
		if event.Action == "pass" && event.Test == "TestRemediateWithProgressNilResult/remediation-partial-result/AC-10/"+pair {
			return
		}
	}
	t.Fatalf("nil-pair child did not pass the named test:\n%s", output)
}

// @spec remediation-partial-result
// @ac AC-11
func TestRemediateWithProgressSuccess(t *testing.T) {
	t.Run("remediation-partial-result/AC-11", func(t *testing.T) {
		installRemediationSSH(t, false)
		engine := &progressRemediationEngine{}
		got, err := (&Service{eng: engine}).RemediateWithProgress(context.Background(), api.HostConfig{Hostname: "fixture-host"}, progressRemediationRules()[:1], nil)
		requireProgressEvidence(t, got, engine, 1)
		if err != nil {
			t.Fatal(err)
		}
	})
}

type progressRollbackEngine struct {
	api.Engine
	result *api.RollbackResult
	err    error
	got    *api.TransactionRecord
}

func (e *progressRollbackEngine) RollbackTransaction(_ context.Context, _ api.Transport, record *api.TransactionRecord) (*api.RollbackResult, error) {
	e.got = record
	return e.result, e.err
}

type progressRollbackLog struct {
	api.LogQuery
	record *api.TransactionRecord
}

func (l progressRollbackLog) Get(context.Context, uuid.UUID, ...api.GetOption) (*api.TransactionRecord, error) {
	return l.record, nil
}

type progressRollbackTransport struct{}

func (progressRollbackTransport) Run(context.Context, string) (*api.CommandResult, error) {
	return nil, errors.New("unexpected rollback command")
}
func (progressRollbackTransport) Put(context.Context, string, string, fs.FileMode) error {
	return errors.New("unexpected rollback upload")
}
func (progressRollbackTransport) Get(context.Context, string, string) error {
	return errors.New("unexpected rollback download")
}
func (progressRollbackTransport) Close() error                  { return nil }
func (progressRollbackTransport) ControlChannelSensitive() bool { return false }

type progressRollbackFactory struct{}

func (progressRollbackFactory) Connect(context.Context, api.HostConfig) (api.Transport, error) {
	return progressRollbackTransport{}, nil
}

// @spec remediation-partial-result
// @ac AC-12
func TestRemediateWithProgressRollbackPassThrough(t *testing.T) {
	t.Run("remediation-partial-result/AC-12", func(t *testing.T) {
		want := &api.RollbackResult{Success: false, PartialRestore: true, Detail: "remaining step refused"}
		wantErr := errors.New("rollback stopped")
		record := &api.TransactionRecord{}
		engine := &progressRollbackEngine{result: want, err: wantErr}
		k, err := api.New(api.Config{Engine: engine, Log: progressRollbackLog{record: record}, TransportFactory: progressRollbackFactory{}})
		if err != nil {
			t.Fatal(err)
		}
		got, err := (&Service{Kensa: k}).Rollback(context.Background(), api.HostConfig{Hostname: "fixture-host"}, uuid.New())
		if got != want || err != wantErr || engine.got != record {
			t.Fatalf("Rollback changed pair or record: %v, %v", got, err)
		}
	})
}

var remediationCapabilityCommands = []string{
	"[ -d /etc/ssh/sshd_config.d ] && grep -qiE '^\\s*Include\\s+/etc/ssh/sshd_config\\.d' /etc/ssh/sshd_config",
	"command -v authselect >/dev/null 2>&1",
	"command -v update-crypto-policies >/dev/null 2>&1",
	"fips-mode-setup --check 2>/dev/null | grep -q 'FIPS mode is enabled' || [ \"$(cat /proc/sys/crypto/fips_enabled 2>/dev/null)\" = \"1\" ]",
	"systemctl is-active firewalld >/dev/null 2>&1 && command -v nft >/dev/null 2>&1",
	"[ -f /etc/security/faillock.conf ]",
	"command -v pam_tally2 >/dev/null 2>&1 || ls /lib/security/pam_tally2.so /lib/*/security/pam_tally2.so /lib64/security/pam_tally2.so /usr/lib/*/security/pam_tally2.so /usr/lib64/security/pam_tally2.so 2>/dev/null | grep -q .",
	"[ -f /etc/security/pwquality.conf ]",
	"[ -d /boot/loader/entries ]",
	"getenforce 2>/dev/null | grep -q Enforcing",
	"command -v aide >/dev/null 2>&1",
	"systemctl list-unit-files fapolicyd.service 2>/dev/null | grep -q fapolicyd",
	"systemctl list-unit-files usbguard.service 2>/dev/null | grep -q usbguard",
	"command -v dconf >/dev/null 2>&1",
	"command -v gdm >/dev/null 2>&1 || command -v gdm3 >/dev/null 2>&1 || systemctl list-unit-files 2>/dev/null | grep -qiE 'gdm[0-9]*\\.service'",
	"systemctl is-active systemd-resolved >/dev/null 2>&1",
	"systemctl is-active nftables >/dev/null 2>&1",
	"systemctl is-active rsyslog >/dev/null 2>&1",
	"command -v nft >/dev/null 2>&1",
	"systemctl list-unit-files firewalld.service 2>/dev/null | grep -q firewalld",
	"systemctl list-unit-files rsyslog.service 2>/dev/null | grep -q rsyslog",
	"systemctl is-active systemd-journald >/dev/null 2>&1",
	"systemctl is-active auditd >/dev/null 2>&1",
	"systemctl list-unit-files crond.service cron.service 2>/dev/null | grep -qE '(crond|cron)\\.service'",
	"command -v at >/dev/null 2>&1",
	"systemctl list-unit-files systemd-coredump.socket 2>/dev/null | grep -q coredump",
	"systemctl list-unit-files sssd.service 2>/dev/null | grep -q sssd",
	"[ -s /etc/sssd/sssd.conf ] || ls /etc/sssd/conf.d/*.conf >/dev/null 2>&1 || systemctl is-active sssd >/dev/null 2>&1",
	"realm list 2>/dev/null | grep -q 'domain-name:' || grep -qE '^[[:space:]]*passwd:.*(ldap|winbind)' /etc/nsswitch.conf 2>/dev/null || { grep -qE '^[[:space:]]*passwd:.*sss' /etc/nsswitch.conf 2>/dev/null && { grep -qhE '^[[:space:]]*\\[domain/' /etc/sssd/sssd.conf /etc/sssd/conf.d/*.conf 2>/dev/null || systemctl is-active sssd >/dev/null 2>&1; }; } || systemctl is-active nslcd >/dev/null 2>&1",
	"systemctl list-unit-files chronyd.service 2>/dev/null | grep -q chronyd",
	"systemctl list-unit-files dnf-automatic.timer 2>/dev/null | grep -q dnf-automatic",
	"command -v subscription-manager >/dev/null 2>&1",
	"command -v dpkg >/dev/null 2>&1",
	"command -v apt-get >/dev/null 2>&1",
	"aa-status 2>/dev/null | grep -q 'apparmor module is loaded'",
	"systemctl list-unit-files ufw.service 2>/dev/null | grep -q ufw",
	"dpkg -l unattended-upgrades 2>/dev/null | grep -q '^ii'",
	"command -v ua >/dev/null 2>&1 || command -v pro >/dev/null 2>&1",
	"[ -S /run/dbus/system_bus_socket ] && [ -x /usr/libexec/kensa-systemd-helper ] && systemctl --version >/dev/null 2>&1",
}
