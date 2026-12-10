package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/pkg/kensa"
)

// armFails is a deadman armer whose Arm fails before it schedules anything.
type armFails struct{}

func (armFails) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	return "", 0, errors.New("injected: no scheduler on the host")
}

func (armFails) Cancel(context.Context, api.Transport, uuid.UUID) error { return nil }

// errUnconfirmedArm is an arm error that leaves unknown whether a timer
// was set, as a lost reply from the host does.
type errUnconfirmedArm struct{}

func (errUnconfirmedArm) Error() string            { return "injected: the arm reply was lost" }
func (errUnconfirmedArm) UnconfirmedDeadman() bool { return true }

// armUnconfirmed is a deadman armer whose Arm may have set a timer.
type armUnconfirmed struct{}

func (armUnconfirmed) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	return "", 0, errUnconfirmedArm{}
}

func (armUnconfirmed) Cancel(context.Context, api.Transport, uuid.UUID) error { return nil }

// signFails is a signer that cannot sign, which demotes a committed run to
// errored after its steps were applied.
type signFails struct{}

func (signFails) Sign(*api.EvidenceEnvelope) ([]byte, string, error) {
	return nil, "", errors.New("injected: no signing key")
}

func (signFails) Verify(*api.EvidenceEnvelope) (*api.VerifyResult, error) {
	return nil, errors.New("injected: no signing key")
}

// refuses is a fake handler whose apply refuses before any change.
func refuses(name string, capturable bool) *engine.FakeHandler {
	return &engine.FakeHandler{HandlerName: name, IsCapturable: capturable, ApplyErr: fmt.Errorf("%s: injected: %w", name, api.ErrRefused)}
}

// validateFails fails a run's post-check, which drives its own rollback.
var validateFails = []engine.Option{engine.WithForceValidateFail()}

// engineMember runs one non-transactional transaction through the engine,
// on host and into the store at dbPath, with one step per fake handler and
// the extra engine options, and returns its result.
func engineMember(t *testing.T, dbPath, host string, extra []engine.Option, steps ...*engine.FakeHandler) *api.TransactionResult {
	t.Helper()
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	reg := handler.NewRegistry()
	txn := &api.Transaction{ID: uuid.New(), HostID: host, StartedAt: time.Now().UTC()}
	var names []string
	for i, h := range steps {
		reg.Register(h)
		txn.Steps = append(txn.Steps, api.Step{Index: i, Mechanism: h.HandlerName})
		names = append(names, h.HandlerName)
	}
	txn.RuleID = "rule-" + strings.Join(names, "+")
	opts := append([]engine.Option{engine.WithStore(s), engine.WithRegistry(reg)}, extra...)
	res, err := engine.New(opts...).Run(ctx, engine.NewFakeTransport(), txn, false)
	if err != nil || res == nil {
		t.Fatalf("the engine did not record %v: %+v, %v", names, res, err)
	}
	return res
}

// sessionWith records a remediate session on host whose members are older,
// recorded first, then the transactions of rules, run through the local
// stand-in host. It returns the session id.
func sessionWith(t *testing.T, dbPath, host string, older []*api.TransactionResult, rules ...*api.Rule) string {
	t.Helper()
	ctx := context.Background()
	out := &api.RemediationResult{}
	if len(rules) > 0 {
		svc, err := kensa.Default(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		out, err = svc.Remediate(ctx, api.HostConfig{Hostname: host}, rules)
		_ = svc.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	var all []api.TransactionResult
	for _, r := range older {
		all = append(all, *r)
	}
	out.Transactions = append(all, out.Transactions...)
	svc, err := kensa.Default(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Close() }()
	sid, err := svc.RecordRemediateSession(ctx, host, out)
	if err != nil {
		t.Fatal(err)
	}
	return sid.String()
}

// A member of the session --start does not roll back, since its status is
// not committed or staged, may have changed the host while nothing records it
// restored. --start names what its record shows on a "not restored:" line and
// in its JSON warning, counts it partial (not attempted), exits non-zero and
// leaves its status. It still rolls back the members in its plan. An errored
// member that records no step stopped before any step ran, as its run
// records, and is not named. A refused member declined before changing
// anything and is not named either, whether Kensa captures its step or not.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestRollback_AMemberOutsideThePlanWithAStepNoRollbackRestoresIsNamed(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	t.Run("engine-transaction/AC-62", func(t *testing.T) {})
	const host = "fixture.invalid"
	ctx := context.Background()
	fail := func(name string) *engine.FakeHandler {
		return &engine.FakeHandler{HandlerName: name, IsCapturable: true, ApplyResult: &api.StepResult{Mechanism: name, Capturable: true, Success: false, Detail: "injected: the unit failed to start"}}
	}
	for _, tc := range []struct {
		name string
		// member builds the member outside the plan; it returns the member's
		// result, the status it must keep and the line --start must print
		// ("" when it must not name the member).
		member  func(t *testing.T, dbPath string) (*api.TransactionResult, string, string)
		capture bool
		// absent is a step --start must not name: its run restored it.
		absent string
		// also is a second line --start must print for the member.
		also string
		// unfinishedOnly is set when the member is named only for its
		// unfinished run: the exit message says so, not that it may have
		// changed the host.
		unfinishedOnly bool
	}{
		{"partially_applied: a command_exec whose post-check failed", func(t *testing.T, dbPath string) (*api.TransactionResult, string, string) {
			return engineMember(t, dbPath, host, validateFails, &engine.FakeHandler{HandlerName: "command_exec"}), "partially_applied",
				"step 0 (command_exec) was not restored: no rollback restores it"
		}, true, "may have run before its run stopped", "", false},
		{"partially_applied: a command_exec beside a step its run restored", func(t *testing.T, dbPath string) (*api.TransactionResult, string, string) {
			return engineMember(t, dbPath, host, validateFails, &engine.FakeHandler{HandlerName: "command_exec"}, &engine.FakeHandler{HandlerName: "file_permissions", IsCapturable: true}), "partially_applied",
				"step 0 (command_exec) was not restored: no rollback restores it"
		}, true, "step 1 (file_permissions)", "", false},
		{"rolled_back: a step its run restored: not named", func(t *testing.T, dbPath string) (*api.TransactionResult, string, string) {
			return engineMember(t, dbPath, host, validateFails, &engine.FakeHandler{HandlerName: "file_permissions", IsCapturable: true}), "rolled_back", ""
		}, true, "", "", false},
		{"rollback_failed: a command_exec that ran before a step failed", func(t *testing.T, dbPath string) (*api.TransactionResult, string, string) {
			return engineMember(t, dbPath, host, nil, &engine.FakeHandler{HandlerName: "command_exec"}, fail("service_enabled")), "rollback_failed",
				"step 0 (command_exec) was not restored: no rollback restores it; step 1 (service_enabled) failed and may have written; not known to be restored"
		}, true, "", "", false},
		{"errored after its steps were applied: its record could not be signed", func(t *testing.T, dbPath string) (*api.TransactionResult, string, string) {
			return engineMember(t, dbPath, host, []engine.Option{engine.WithSigner(signFails{})}, &engine.FakeHandler{HandlerName: "file_permissions", IsCapturable: true}), "errored",
				"step 0 (file_permissions) was applied and is not known to be restored"
		}, true, "", "", false},
		{"rollback_failed: a command_exec whose apply failed", func(t *testing.T, dbPath string) (*api.TransactionResult, string, string) {
			return engineMember(t, dbPath, host, nil, &engine.FakeHandler{HandlerName: "command_exec", ApplyResult: &api.StepResult{Mechanism: "command_exec", Success: false, Detail: "injected: exit 1"}}), "rollback_failed",
				"step 0 (command_exec) failed and may have changed the host; no rollback restores it"
		}, true, "", "", false},
		{"errored after a capturable step failed: its record could not be signed", func(t *testing.T, dbPath string) (*api.TransactionResult, string, string) {
			return engineMember(t, dbPath, host, []engine.Option{engine.WithSigner(signFails{})}, fail("file_permissions")), "errored",
				"step 0 (file_permissions) failed and may have written; not known to be restored"
		}, true, "", "", false},
		{"errored after a command_exec ran: its record could not be signed", func(t *testing.T, dbPath string) (*api.TransactionResult, string, string) {
			return engineMember(t, dbPath, host, []engine.Option{engine.WithSigner(signFails{})}, &engine.FakeHandler{HandlerName: "command_exec"}), "errored",
				"step 0 (command_exec) was not restored: no rollback restores it"
		}, true, "", "", false},
		{"errored before any step ran, its deadman arm not confirmed, alone", func(t *testing.T, dbPath string) (*api.TransactionResult, string, string) {
			return engineMember(t, dbPath, host, []engine.Option{engine.WithDeadman(armUnconfirmed{})}, &engine.FakeHandler{HandlerName: "command_exec"}), "errored",
				"--acknowledge-quiescence"
		}, false, "step 0 (command_exec)", "its run is unfinished: ", true},
		{"rollback_failed: a service_enabled step whose apply failed", func(t *testing.T, dbPath string) (*api.TransactionResult, string, string) {
			return engineMember(t, dbPath, host, nil, fail("service_enabled")), "rollback_failed",
				"step 0 (service_enabled) failed and may have written; not known to be restored"
		}, true, "", "", false},
		{"rollback_failed: an applied step its run's rollback could not restore", func(t *testing.T, dbPath string) (*api.TransactionResult, string, string) {
			// Its run's own rollback left the step pending, which keeps new
			// work off the host: the session holds no member to roll back.
			return engineMember(t, dbPath, host, validateFails, &engine.FakeHandler{HandlerName: "file_permissions", IsCapturable: true, RollbackErr: errors.New("injected")}), "rollback_failed",
				"step 0 (file_permissions) was applied and is not known to be restored"
		}, false, "", "its run is unfinished: transaction ", false},
		{"rollback_failed: a failed apply, alone in its session", func(t *testing.T, dbPath string) (*api.TransactionResult, string, string) {
			return engineMember(t, dbPath, host, nil, fail("service_enabled")), "rollback_failed",
				"step 0 (service_enabled) failed and may have written; not known to be restored"
		}, false, "", "", false},
		{"refused: a step refused before any change: not named", func(t *testing.T, dbPath string) (*api.TransactionResult, string, string) {
			return engineMember(t, dbPath, host, nil, refuses("file_permissions", true)), "refused", ""
		}, true, "", "", false},
		{"refused: a grub step Kensa cannot capture, refused before any change: not named", func(t *testing.T, dbPath string) (*api.TransactionResult, string, string) {
			return engineMember(t, dbPath, host, nil, refuses("grub_parameter_set", false)), "refused", ""
		}, true, "", "", false},
		{"errored after its pre-states were recorded, before any step ran: not named", func(t *testing.T, dbPath string) (*api.TransactionResult, string, string) {
			return engineMember(t, dbPath, host, []engine.Option{engine.WithDeadman(armFails{})}, &engine.FakeHandler{HandlerName: "command_exec"}), "errored", ""
		}, true, "", "", false},
		{"its completion unknown: the command that finishes it", func(t *testing.T, dbPath string) (*api.TransactionResult, string, string) {
			res := engineMember(t, dbPath, host, nil, fail("service_enabled"))
			s, err := store.OpenSQLite(ctx, dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			if err := s.MarkQuiescenceUnknown(ctx, res.TransactionID, store.Resolution{QuiescenceUnknown: true, Pending: []int{}}); err != nil {
				t.Fatal(err)
			}
			return res, "rollback_failed", "--acknowledge-quiescence"
		}, false, "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			localSSH(t)
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "issue")
			if err := os.WriteFile(path, []byte("original\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			dbPath := filepath.Join(t.TempDir(), "store.db")
			member, status, line := tc.member(t, dbPath)
			if string(member.Status) != status {
				t.Fatalf("the engine recorded the member %s, want %s", member.Status, status)
			}
			var rules []*api.Rule
			if tc.capture {
				rules = append(rules, writeRule("write-a", path, "A"))
			}
			sid := sessionWith(t, dbPath, host, []*api.TransactionResult{member}, rules...)
			ce := member.TransactionID.String()
			if status == "errored" && line == "" && !hasMarker(t, dbPath, ce) {
				t.Fatal("the errored member records no command_exec pre-state marker, so this case tests nothing")
			}

			code, out, stderr := runCLICapture(t, "--db="+dbPath, "rollback", "--start", sid, "--host="+host)
			t.Logf("text: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, stderr)
			succeeded := "0"
			if tc.capture {
				succeeded = "1"
				if b, _ := os.ReadFile(path); string(b) != "original\n" {
					t.Fatalf("--start did not roll back the committed member: the file holds %q", b)
				}
			}
			if line == "" {
				if code != 0 || strings.Contains(out, "not restored:") || !strings.Contains(out, "  succeeded:  1\n") {
					t.Fatalf("--start names an errored member that changed nothing, or is not a success: exit %d", code)
				}
				return
			}
			summary := "1 member(s) not rolled back may have changed the host and are not known to be restored"
			if tc.unfinishedOnly {
				summary = "1 member(s) not rolled back have a run unfinished on the host"
			}
			if tc.also != "" && !strings.Contains(out, "not restored: "+member.Envelope.RuleID+" "+ce+": "+tc.also) {
				t.Fatalf("--start does not print %q for the member", tc.also)
			}
			if tc.absent != "" && strings.Contains(out, tc.absent) {
				t.Fatalf("--start names %s, which the member's run restored", tc.absent)
			}
			if code == 0 || !strings.Contains(out, "  succeeded:  "+succeeded+"\n") || !strings.Contains(out, "  partial:    1 (not fully reverted, 1 of them not rolled back by --start") ||
				!strings.Contains(out, "not restored: "+member.Envelope.RuleID+" "+ce+": ") || !strings.Contains(out, line) || !strings.Contains(stderr, summary) || (tc.unfinishedOnly && strings.Contains(stderr, "may have changed the host")) {
				t.Fatalf("--start does not name the %s member (%q), count it partial and exit non-zero: exit %d", status, line, code)
			}
			if got := storedStatus(t, dbPath, ce); got != status {
				t.Fatalf("the member's stored status is %s, want %s", got, status)
			}

			// JSON, after the first run: the plan members are rolled back,
			// and the member outside it is named again, counted partial and
			// not attempted.
			jcode, jout, jerr := runCLICapture(t, "--db="+dbPath, "rollback", "--start", sid, "--host="+host, "--format=json")
			t.Logf("json: exit %d\nstdout:\n%s\nstderr:\n%s", jcode, jout, jerr)
			var res rollbackStartResult
			if err := json.Unmarshal([]byte(jout), &res); err != nil {
				t.Fatalf("decode --start JSON %q: %v", jout, err)
			}
			var entry *rollbackStartTxnEntry
			for i := range res.PerTxn {
				if res.PerTxn[i].RuleID == member.Envelope.RuleID {
					entry = &res.PerTxn[i]
				}
			}
			if jcode == 0 || res.Attempted != 0 || res.Succeeded != 0 || res.Partial != 1 || entry == nil || entry.Success || !entry.Partial || !strings.Contains(entry.Warning, line) {
				t.Fatalf("JSON: the %s member is not a partial, not attempted, naming %q: exit %d, %+v", status, line, jcode, res)
			}
		})
	}
	// An errored member whose deadman arm was not confirmed, newer than a
	// committed member: its unfinished run refuses the committed member's
	// rollback, which fails, and --start names the errored member with the
	// command that finishes its run, not under failures.
	t.Run("errored before any step ran, its deadman arm not confirmed, beside an older committed member", func(t *testing.T) {
		localSSH(t)
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "issue")
		if err := os.WriteFile(path, []byte("original\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		dbPath := filepath.Join(t.TempDir(), "store.db")
		svc, err := kensa.Default(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		out, err := svc.Remediate(ctx, api.HostConfig{Hostname: host}, []*api.Rule{writeRule("write-a", path, "A")})
		_ = svc.Close()
		if err != nil {
			t.Fatal(err)
		}
		member := engineMember(t, dbPath, host, []engine.Option{engine.WithDeadman(armUnconfirmed{})}, &engine.FakeHandler{HandlerName: "command_exec"})
		if member.Status != api.StatusErrored || len(member.Steps) != 0 {
			t.Fatalf("the engine recorded the member %s with %d steps, want errored with none", member.Status, len(member.Steps))
		}
		out.Transactions = append(out.Transactions, *member)
		svc, err = kensa.Default(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		sid, err := svc.RecordRemediateSession(ctx, host, out)
		_ = svc.Close()
		if err != nil {
			t.Fatal(err)
		}
		ce := member.TransactionID.String()
		// Its marker holds the older member (C-13): refused, nothing changed.
		code, text, stderr := runCLICapture(t, "--db="+dbPath, "rollback", "--start", sid.String(), "--host="+host)
		t.Logf("exit %d\nstdout:\n%s\nstderr:\n%s", code, text, stderr)
		if code == 0 || !strings.Contains(stderr, "nothing was changed") || !strings.Contains(stderr, "--accept-unrestorable="+ce) {
			t.Fatalf("--start is not refused naming the errored member: exit %d", code)
		}
		if b, _ := os.ReadFile(path); string(b) != "A\n" {
			t.Fatalf("the refused --start changed the file: %q", b)
		}
		// Accepted, the older rollback is refused by the unfinished run.
		code, text, stderr = runCLICapture(t, "--db="+dbPath, "rollback", "--start", sid.String(), "--host="+host, "--accept-unrestorable="+ce)
		t.Logf("accepted: exit %d\nstdout:\n%s\nstderr:\n%s", code, text, stderr)
		failures := ""
		if i := strings.Index(text, "  failures:\n"); i >= 0 {
			failures = text[i:]
			if j := strings.Index(failures, "\n\n"); j >= 0 {
				failures = failures[:j]
			}
		}
		if code == 0 || !strings.Contains(text, "  failed:     1\n") || !strings.Contains(failures, "write-a: ") ||
			strings.Contains(failures, member.Envelope.RuleID) ||
			!strings.Contains(text, "not restored: "+member.Envelope.RuleID+" "+ce+": its run is unfinished: ") || !strings.Contains(text, "--acknowledge-quiescence") {
			t.Fatalf("--start does not fail the refused rollback and name the unfinished errored member outside failures: exit %d", code)
		}
		if b, _ := os.ReadFile(path); string(b) != "A\n" {
			t.Fatalf("the refused rollback changed the file: %q", b)
		}
	})
	// A rollback_failed member with no step rows and no marker: only a
	// legacy or edited store holds one.
	t.Run("rollback_failed, no step rows (a legacy or edited store)", func(t *testing.T) {
		localSSH(t)
		dbPath := filepath.Join(t.TempDir(), "store.db")
		res := engineMember(t, dbPath, host, nil, fail("service_enabled"))
		sid := sessionWith(t, dbPath, host, []*api.TransactionResult{res})
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`DELETE FROM steps WHERE transaction_id = ?`, res.TransactionID.String()); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		code, out, stderr := runCLICapture(t, "--db="+dbPath, "rollback", "--start", sid, "--host="+host)
		t.Logf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, stderr)
		if code == 0 || !strings.Contains(out, "not restored: rule-service_enabled "+res.TransactionID.String()+": its run's rollback did not complete (status rollback_failed); what it changed is not known to be restored") {
			t.Fatalf("--start does not name a rollback_failed member with no step rows: exit %d", code)
		}
	})
	// A rollback_failed member with no step rows whose run is unfinished:
	// constructed in the store (no step rows, and a safety record whose
	// completion is unknown); no engine run is known to record it. Its own
	// rollback failed, so the exit message counts it as one that may have
	// changed the host, not as one with only an unfinished run.
	t.Run("rollback_failed, no step rows, its run unfinished (constructed)", func(t *testing.T) {
		localSSH(t)
		dbPath := filepath.Join(t.TempDir(), "store.db")
		res := engineMember(t, dbPath, host, nil, fail("service_enabled"))
		sid := sessionWith(t, dbPath, host, []*api.TransactionResult{res})
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		txn := res.TransactionID.String()
		for _, q := range []string{
			`DELETE FROM steps WHERE transaction_id = ?`,
			`INSERT INTO transaction_resolution (txn_id) VALUES (?) ON CONFLICT(txn_id) DO NOTHING`,
			`UPDATE transaction_resolution SET resolved = 0, quiescence_unknown = 1 WHERE txn_id = ?`,
		} {
			if _, err := db.Exec(q, txn); err != nil {
				t.Fatal(err)
			}
		}
		_ = db.Close()
		code, out, stderr := runCLICapture(t, "--db="+dbPath, "rollback", "--start", sid, "--host="+host)
		t.Logf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, stderr)
		if code == 0 || !strings.Contains(out, "not restored: rule-service_enabled "+txn+": its run is unfinished: ") ||
			!strings.Contains(stderr, "1 member(s) not rolled back may have changed the host and are not known to be restored") ||
			strings.Contains(stderr, "have a run unfinished on the host") {
			t.Fatalf("--start counts a rollback_failed member with only its unfinished line as unfinished only: exit %d", code)
		}
	})
	// A member with a step line whose run is unfinished: constructed in the
	// store (a safety record whose completion is unknown). Its step line
	// says it may have changed the host, so the exit message counts it so,
	// not as one with only an unfinished run.
	t.Run("partially_applied, a command_exec, its run unfinished (constructed)", func(t *testing.T) {
		localSSH(t)
		dbPath := filepath.Join(t.TempDir(), "store.db")
		res := engineMember(t, dbPath, host, validateFails, &engine.FakeHandler{HandlerName: "command_exec"})
		sid := sessionWith(t, dbPath, host, []*api.TransactionResult{res})
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		txn := res.TransactionID.String()
		for _, q := range []string{
			`INSERT INTO transaction_resolution (txn_id) VALUES (?) ON CONFLICT(txn_id) DO NOTHING`,
			`UPDATE transaction_resolution SET resolved = 0, quiescence_unknown = 1 WHERE txn_id = ?`,
		} {
			if _, err := db.Exec(q, txn); err != nil {
				t.Fatal(err)
			}
		}
		_ = db.Close()
		code, out, stderr := runCLICapture(t, "--db="+dbPath, "rollback", "--start", sid, "--host="+host)
		t.Logf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, stderr)
		if code == 0 || !strings.Contains(out, "step 0 (command_exec) was not restored: no rollback restores it") || !strings.Contains(out, "its run is unfinished: ") ||
			!strings.Contains(stderr, "1 member(s) not rolled back may have changed the host and are not known to be restored") ||
			strings.Contains(stderr, "have a run unfinished on the host") {
			t.Fatalf("--start counts a member with a step line and an unfinished run as unfinished only: exit %d", code)
		}
	})
	// An acceptance naming a transaction that holds nothing this --start
	// could write over is refused before any change, as everywhere else.
	t.Run("a stale acceptance with no holder is refused before any change", func(t *testing.T) {
		localSSH(t)
		dbPath := filepath.Join(t.TempDir(), "store.db")
		res := engineMember(t, dbPath, host, nil, &engine.FakeHandler{HandlerName: "file_permissions", IsCapturable: true})
		sid := sessionWith(t, dbPath, host, []*api.TransactionResult{res})
		code, out, stderr := runCLICapture(t, "--db="+dbPath, "rollback", "--start", sid, "--host="+host, "--accept-unrestorable="+uuid.New().String())
		t.Logf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, stderr)
		if code == 0 || !strings.Contains(stderr, "is not rolled back and nothing was changed: --accept-unrestorable names transactions that do not hold a change") {
			t.Fatalf("--start does not refuse a stale acceptance with no holder: exit %d", code)
		}
		if got := storedStatus(t, dbPath, res.TransactionID.String()); got != "committed" {
			t.Fatalf("the refused --start changed the member's status to %s", got)
		}
	})
	// A recovered member with only its pre-state marker: kensa recover does
	// not record a session, so only a legacy or edited store holds one.
	t.Run("recovered, its pre-state marker only (a legacy or edited store)", func(t *testing.T) {
		localSSH(t)
		dbPath := filepath.Join(t.TempDir(), "store.db")
		sid, ce := commandExecSession(t, dbPath, host, true)
		setRecord(t, dbPath, ce, "recovered", true)
		code, out, stderr := runCLICapture(t, "--db="+dbPath, "rollback", "--start", sid, "--host="+host)
		t.Logf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, stderr)
		if code == 0 || !strings.Contains(out, "not restored: ssh-host-key-permissions "+ce+": step 0 (command_exec) may have run before its run stopped; no rollback restores it") {
			t.Fatalf("--start does not name the marker of a recovered member: exit %d", code)
		}
	})
}

// hasMarker reports whether txn records a command_exec pre-state marker.
func hasMarker(t *testing.T, dbPath, txn string) bool {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pre_states WHERE transaction_id = ? AND mechanism = 'command_exec' AND capturable = 0`, txn).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// setRecord sets the stored status of txn and, when stepless is set, removes
// its step rows, keeping its pre-state markers: a legacy or edited store.
func setRecord(t *testing.T, dbPath, txn, status string, stepless bool) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, `UPDATE transactions SET status = ? WHERE id = ?`, status, txn); err != nil {
		t.Fatal(err)
	}
	if !stepless {
		return
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM steps WHERE transaction_id = ?`, txn); err != nil {
		t.Fatal(err)
	}
	if !hasMarker(t, dbPath, txn) {
		t.Fatal("the fixture records no command_exec pre-state marker")
	}
}

// The text output's failures block lists the rollbacks that failed, not a
// member --start did not roll back: that member is counted in partial and
// listed on its "not restored:" lines.
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestRollbackStartText_FailuresListOnlyFailedRollbacks(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	r := &rollbackStartResult{SessionID: "s", Attempted: 1, Failed: 1}
	r.PerTxn = append(r.PerTxn, rollbackStartTxnEntry{RuleID: "write-a", Success: false, Error: "manual rollback refused"})
	addOutsideMembers(r, []kensa.MemberNotRestored{{Ref: store.TxnRef{TxnID: uuid.New(), RuleID: "outside-rule"}, Status: "rollback_failed",
		Lines: []string{"step 0 (file_content) failed and may have written; not known to be restored"}}})
	var b strings.Builder
	writeRollbackStartText(&b, r)
	text := b.String()
	i := strings.Index(text, "  failures:\n")
	if i < 0 {
		t.Fatalf("no failures block:\n%s", text)
	}
	failures := text[i:]
	if j := strings.Index(failures, "\n\n"); j >= 0 {
		failures = failures[:j]
	}
	if !strings.Contains(failures, "write-a: manual rollback refused") || strings.Contains(failures, "outside-rule") || !strings.Contains(text, "not restored: outside-rule ") {
		t.Fatalf("the failures block lists the member --start did not roll back, or misses the failed rollback:\n%s", text)
	}
}
