package ssh

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/check"
	"github.com/Hanalyx/kensa/internal/progress"
	"github.com/Hanalyx/kensa/internal/scan"
	"github.com/Hanalyx/kensa/internal/targetenv"
)

type progressFunc func(progress.Update)

func (f progressFunc) Update(u progress.Update) { f(u) }

// lostEngine stands in for the engine in remediate: it records each rule it
// is asked to run and reports the transaction errored.
type lostEngine struct{ ran []string }

func (e *lostEngine) Run(_ context.Context, _ api.Transport, txn *api.Transaction, _ bool) (*api.TransactionResult, error) {
	e.ran = append(e.ran, txn.RuleID)
	return &api.TransactionResult{TransactionID: txn.ID, Status: api.StatusErrored, Error: ErrConnectionLost, HostUnchanged: true}, nil
}
func (e *lostEngine) RollbackTransaction(context.Context, api.Transport, *api.TransactionRecord) (*api.RollbackResult, error) {
	return nil, errors.New("not used")
}
func (e *lostEngine) PlanTransaction(context.Context, api.Transport, *api.Rule) (*api.Plan, error) {
	return nil, errors.New("not used")
}
func (e *lostEngine) ExecutePlan(context.Context, api.Transport, *api.Plan) (*api.TransactionResult, error) {
	return nil, errors.New("not used")
}
func (e *lostEngine) Connect(context.Context, api.HostConfig) (api.Transport, error) {
	return nil, errors.New("not used")
}

// lostMasterFixture is a real Transport whose stand-in ssh answers as a live
// master while the socket file exists (a disabled, inactive unit whose unit
// directories are all readable), and hands every call to the real ssh
// once it is removed; the returned sink removes it after the first rule is
// checked. The rules after the first pass their check on a nonzero exit (a
// service that should be disabled and inactive, a package that should be
// absent) or fail on one.
func lostMasterFixture(t *testing.T) (*Transport, []*api.Rule, progress.Sink, func() int32) {
	t.Helper()
	realSSH, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh not installed")
	}
	short, err := os.MkdirTemp("", "kn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	sock := filepath.Join(short, "m")
	if err := os.WriteFile(sock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	stand := `#!/bin/sh
sock=; for a do case "$a" in ControlPath=*) sock=${a#ControlPath=};; esac; last=$a; done
if [ -e "$sock" ]; then
  case "$last" in
    *KENSA_OSRELEASE_ABSENT*) echo KENSA_OSRELEASE_ABSENT; exit 0;;
    *"systemd-analyze unit-paths"*) echo present; exit 0;;
    *is-enabled*) echo disabled; exit 1;;
    *is-active*) echo inactive; exit 3;;
  esac
  exit 1
fi
exec ` + realSSH + ` "$@"
`
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(stand), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	port, accepted := countingListener(t)
	tr := &Transport{cfg: Config{Host: "127.0.0.1", Port: port, User: "kensa"}, socketPath: sock}
	rule := func(id string, chk api.Check) *api.Rule {
		return &api.Rule{ID: id, Severity: "medium", Implementations: []api.Implementation{{Default: true, Check: chk,
			Remediation: api.Remediation{Mechanism: "file_content", Params: api.Params{"path": "/etc/kensa-fixture", "content": "x"}}}}}
	}
	disabled := func(unit string) api.Check {
		return api.Check{Method: "service_state", Params: api.Params{"name": unit, "enabled": false, "active": false}}
	}
	rules := []*api.Rule{
		rule("before-loss", disabled("tftp.socket")),
		rule("service-disabled", disabled("rsh.socket")),
		rule("dpkg-absent", api.Check{Method: "dpkg_absent", Params: api.Params{"name": "telnet"}}),
		rule("package-absent", api.Check{Method: "package_absent", Params: api.Params{"name": "telnet"}}),
		rule("kernel-module-disabled", api.Check{Method: "kernel_module_state", Params: api.Params{"name": "cramfs", "state": "disabled"}}),
		rule("file-absent", api.Check{Method: "file_absent", Params: api.Params{"path": "/etc/hosts.equiv"}}),
		rule("service-enabled", api.Check{Method: "service_state", Params: api.Params{"name": "auditd", "enabled": true}}),
		// Before, systemd_target ignored the exit code, so the empty output
		// of a lost command passed a not_expected check.
		rule("systemd-target-not-graphical", api.Check{Method: "systemd_target", Params: api.Params{"not_expected": "graphical.target"}}),
	}
	lose := progressFunc(func(u progress.Update) {
		if u.Kind == progress.RuleChecked && u.RuleID == "before-loss" {
			_ = os.Remove(sock)
		}
	})
	return tr, rules, lose, accepted.Load
}

// A ControlMaster lost in the middle of a scan leaves every later command
// exiting 255. No check may read that as the host's answer: each rule after
// the loss reports ERROR, never PASS or FAIL, and no connection is opened.
//
// @spec ssh-connection
// @ac AC-05
func TestScanReportsErrorAfterTheMasterIsLost(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-05")
	tr, rules, lose, accepted := lostMasterFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := scan.New(nil, scan.WithProgress(lose)).Scan(ctx, tr, rules)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Outcomes) != len(rules) {
		t.Fatalf("outcomes: %+v", res.Outcomes)
	}
	if o := res.Outcomes[0]; o.Status != api.CompliancePass {
		t.Fatalf("the rule checked over the live master: %s %q", o.Status, o.Detail)
	}
	for _, o := range res.Outcomes[1:] {
		if o.Status != api.ComplianceError || !errors.Is(o.Err, ErrConnectionLost) {
			t.Errorf("%s after the master was lost: status=%s err=%v detail=%q", o.RuleID, o.Status, o.Err, o.Detail)
		}
		// The evidence records the lost command as having no result.
		for _, ev := range o.Evidence {
			if ev.ExitCode != check.NoResultExitCode || !strings.Contains(ev.Stderr, "exited 255") {
				t.Errorf("%s evidence reads as an answer: %+v", o.RuleID, ev)
			}
		}
		if len(o.Evidence) == 0 {
			t.Errorf("%s has no evidence of the lost command", o.RuleID)
		}
	}
	if n := accepted(); n != 0 {
		t.Fatalf("ssh opened %d direct connection(s)", n)
	}
}

// In remediate the same loss must not record any later rule as already
// compliant, nor hand it to the engine: its pre-check got no answer, so its
// state was never read and nothing may be applied.
//
// @spec ssh-connection
// @ac AC-05
func TestRemediateNeverSkipsAsCompliantAfterTheMasterIsLost(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-05")
	tr, rules, lose, accepted := lostMasterFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	eng := &lostEngine{}
	var updates []progress.Update
	sink := progressFunc(func(u progress.Update) {
		lose.Update(u)
		if u.Kind == progress.RuleChecked {
			updates = append(updates, u)
		}
	})
	res, err := scan.New(eng, scan.WithProgress(sink)).Remediate(ctx, tr, rules)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Transactions) != len(rules) || !res.Transactions[0].AlreadyCompliant {
		t.Fatalf("transactions: %+v", res.Transactions)
	}
	for i, txr := range res.Transactions[1:] {
		if txr.AlreadyCompliant || txr.Status != api.StatusErrored || !txr.HostUnchanged || !errors.Is(txr.Error, ErrConnectionLost) {
			t.Errorf("%s after the master was lost: %+v", rules[i+1].ID, txr)
		}
	}
	if len(eng.ran) != 0 {
		t.Errorf("engine ran %v; no rule whose pre-check got no answer may reach it", eng.ran)
	}
	// The streamed table shows each of them as ERROR, not FAIL: its state
	// was never read.
	if len(updates) != len(rules) || !updates[0].OK {
		t.Fatalf("progress: %+v", updates)
	}
	for _, u := range updates[1:] {
		if !u.Errored || u.OK {
			t.Errorf("%s after the master was lost renders as FAIL: %+v", u.RuleID, u)
		}
	}
	if n := accepted(); n != 0 {
		t.Fatalf("ssh opened %d direct connection(s)", n)
	}
}
