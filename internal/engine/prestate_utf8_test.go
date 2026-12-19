package engine_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/aptabsent"
	"github.com/Hanalyx/kensa/internal/handlers/aptpresent"
	"github.com/Hanalyx/kensa/internal/handlers/auditruleset"
	"github.com/Hanalyx/kensa/internal/handlers/authselectfeatureenable"
	"github.com/Hanalyx/kensa/internal/handlers/configappend"
	"github.com/Hanalyx/kensa/internal/handlers/configset"
	"github.com/Hanalyx/kensa/internal/handlers/configsetdropin"
	"github.com/Hanalyx/kensa/internal/handlers/cronjob"
	"github.com/Hanalyx/kensa/internal/handlers/dconfset"
	"github.com/Hanalyx/kensa/internal/handlers/fileabsent"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/handlers/filepermissions"
	"github.com/Hanalyx/kensa/internal/handlers/kernelmoduledisable"
	"github.com/Hanalyx/kensa/internal/handlers/mountoptionset"
	"github.com/Hanalyx/kensa/internal/handlers/pammodulearg"
	"github.com/Hanalyx/kensa/internal/handlers/pammoduleconfigure"
	"github.com/Hanalyx/kensa/internal/handlers/sysctlset"
	"github.com/Hanalyx/kensa/internal/pkgstate/pkgstatetest"
	"github.com/Hanalyx/kensa/internal/prestatecheck"
	"github.com/Hanalyx/kensa/internal/store"
)

// latin1 is "café" in ISO-8859-1: the last byte is not valid UTF-8, and
// encoding/json writes it as U+FFFD (the bytes ef bf bd).
const latin1 = "caf\xe0"

// guardedShell is a real local shell restricted to the test's own files. It
// exposes only api.Transport, so every handler takes its shell path, and it
// refuses, without running, any command that could reach the workstation's
// services, kernel or schedulers. It runs each command under locale (LC_ALL),
// and rewrite replaces a fixed host path or a host query in the command with
// the test's own file, so the handler's real command text runs on it.
type guardedShell struct {
	tr      *local.Transport
	locale  string
	rewrite map[string]string
	mu      sync.Mutex
	denied  []string
}

// utf8Locale is a UTF-8 locale every glibc provides; in it, grep treats a
// file holding bytes that are not valid UTF-8 as binary.
const utf8Locale = "C.UTF-8"

var deniedWords = []string{"systemctl", "systemd-run", "sysctl -w", "sysctl -p", "sysctl --system", "auditctl", "augenrules", "dconf ", "authselect", "modprobe", "rmmod", "mount ", "crontab", "atrm", "atq", "restorecon", "chcon", "setsebool", "update-crypto-policies", "/var/lib/kensa"}

// atCommand matches an at(1) invocation, not the word "at" in a comment.
var atCommand = regexp.MustCompile(`(^|[;&|(\s])at\s+(-[a-zA-Z]|now\b|[0-9])`)

func (g *guardedShell) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	// These refusals come before the identity probe; a probe here fails the
	// test binary.
	if !realShellMayRun(cmd) {
		g.mu.Lock()
		g.denied = append(g.denied, cmd)
		g.mu.Unlock()
		return &api.CommandResult{ExitCode: 97, Stderr: "refused by the real-shell guard"}, nil
	}
	for _, w := range deniedWords {
		if strings.Contains(cmd, w) || atCommand.MatchString(cmd) {
			g.mu.Lock()
			g.denied = append(g.denied, cmd)
			g.mu.Unlock()
			return &api.CommandResult{ExitCode: 1, Stderr: "denied by test guard"}, nil
		}
	}
	for from, to := range g.rewrite {
		cmd = strings.ReplaceAll(cmd, from, to)
	}
	if g.locale != "" {
		cmd = "LC_ALL=" + g.locale + "; export LC_ALL; " + cmd
	}
	return g.tr.Run(ctx, cmd)
}
func (g *guardedShell) Put(ctx context.Context, l, r string, m fs.FileMode) error {
	return g.tr.Put(ctx, l, r, m)
}
func (g *guardedShell) Get(ctx context.Context, r, l string) error { return g.tr.Get(ctx, r, l) }
func (g *guardedShell) ControlChannelSensitive() bool              { return false }
func (g *guardedShell) Close() error                               { return nil }

// fixtureShell answers a handler's capture reads for files the test cannot
// place (fixed host paths) with latin1, as a shell would print them.
type fixtureShell struct{ engine.FakeTransport }

func (f *fixtureShell) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	f.Runs = append(f.Runs, cmd)
	switch {
	case strings.Contains(cmd, "base64"):
		return &api.CommandResult{Stdout: base64.StdEncoding.EncodeToString([]byte(latin1 + "\n"))}, nil
	case strings.Contains(cmd, "authselect current"):
		return &api.CommandResult{Stdout: "sssd with-" + latin1}, nil
	case strings.Contains(cmd, "/etc/fstab"):
		return &api.CommandResult{Stdout: "/dev/sda2 /tmp xfs defaults," + latin1 + " 0 0"}, nil
	}
	return &api.CommandResult{}, nil
}

// probe is the real handler with a counted Apply. When real is false its
// Apply changes nothing (for handlers whose Apply would reach host services)
// and its Rollback is not available.
type probe struct {
	h       api.Handler
	real    bool
	applies int
}

func (p *probe) Name() string     { return p.h.Name() }
func (p *probe) Capturable() bool { return p.h.Capturable() }
func (p *probe) Capture(ctx context.Context, tr api.Transport, params api.Params) (*api.PreState, error) {
	return p.h.(api.CaptureHandler).Capture(ctx, tr, params)
}
func (p *probe) Apply(ctx context.Context, tr api.Transport, params api.Params, pre *api.PreState) (*api.StepResult, error) {
	p.applies++
	if p.real {
		return p.h.Apply(ctx, tr, params, pre)
	}
	return &api.StepResult{Success: true, Detail: "probe: no change"}, nil
}
func (p *probe) Rollback(ctx context.Context, tr api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	if !p.real {
		return nil, errors.New("probe: rollback not run")
	}
	return p.h.(api.RollbackHandler).Rollback(ctx, tr, pre)
}

type utf8Case struct {
	name string
	h    api.Handler
	// real runs the handler's own Apply and Rollback on the test's files.
	real bool
	// fixture uses fixtureShell instead of a real shell.
	fixture bool
	// locale is the real shell's LC_ALL; empty means utf8Locale.
	locale string
	// rewrite maps a fixed host path in the handler's commands to a file
	// under dir.
	rewrite func(dir string) map[string]string
	// handlerRefuses marks a handler whose own Capture refuses such text
	// first; the engine check is then a second barrier.
	handlerRefuses bool
	// setup writes the target and returns the params, the file whose bytes
	// must not change (empty for fixture cases) and the expected Data path.
	setup func(t *testing.T, dir string) (api.Params, string, string)
}

func writeTarget(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func utf8Cases() []utf8Case {
	return []utf8Case{
		{name: "file_content", h: filecontent.New(), real: true, setup: func(t *testing.T, dir string) (api.Params, string, string) {
			p := filepath.Join(dir, "target")
			writeTarget(t, p, latin1)
			return api.Params{"path": p, "content": "after\n"}, p, "content"
		}},
		{name: "file_absent", h: fileabsent.New(), real: true, setup: func(t *testing.T, dir string) (api.Params, string, string) {
			p := filepath.Join(dir, "target")
			writeTarget(t, p, latin1)
			return api.Params{"path": p}, p, "content"
		}},
		{name: "config_set_dropin", h: configsetdropin.New(), real: true, setup: func(t *testing.T, dir string) (api.Params, string, string) {
			p := filepath.Join(dir, "kensa.conf")
			writeTarget(t, p, latin1+"\n")
			return api.Params{"dir": dir, "file": "kensa.conf", "key": "Key", "value": "1"}, p, "prior_content"
		}},
		{name: "cron_job", h: cronjob.New(), real: true, setup: func(t *testing.T, dir string) (api.Params, string, string) {
			p := filepath.Join(dir, "cronfile")
			writeTarget(t, p, "# "+latin1+"\n")
			return api.Params{"schedule": "0 2 * * *", "user": "root", "command": "/bin/true", "file": p}, p, "prior_content"
		}},
		{name: "config_append", h: configappend.New(), real: true, setup: func(t *testing.T, dir string) (api.Params, string, string) {
			p := filepath.Join(dir, "conf")
			writeTarget(t, p, latin1+"\n")
			return api.Params{"path": p, "line": "added"}, p, "prior_content"
		}},
		// In a UTF-8 locale grep without -a treats the file as binary and
		// prints no line; in the C locale it prints the bytes.
		{name: "config_set UTF-8 locale", h: configset.New(), real: true, setup: func(t *testing.T, dir string) (api.Params, string, string) {
			p := filepath.Join(dir, "conf")
			writeTarget(t, p, "Key "+latin1+"\n")
			return api.Params{"path": p, "key": "Key", "value": "v", "separator": " "}, p, "prior_line"
		}},
		{name: "config_set C locale", h: configset.New(), real: true, locale: "C", setup: func(t *testing.T, dir string) (api.Params, string, string) {
			p := filepath.Join(dir, "conf")
			writeTarget(t, p, "Key "+latin1+"\n")
			return api.Params{"path": p, "key": "Key", "value": "v", "separator": " "}, p, "prior_line"
		}},
		{name: "pam_module_arg", h: pammodulearg.New(), real: true, setup: func(t *testing.T, dir string) (api.Params, string, string) {
			p := filepath.Join(dir, "system-auth")
			writeTarget(t, p, "password sufficient pam_unix.so "+latin1+"\n")
			return api.Params{"action": "ensure", "module": "pam_unix.so", "arg": "sha512", "type": "password", "files": []string{p}}, p, fmt.Sprintf("files_content[%q]", p)
		}},
		{name: "audit_rule_set", h: auditruleset.New(), setup: func(t *testing.T, dir string) (api.Params, string, string) {
			p := filepath.Join(dir, "kensa.rules")
			writeTarget(t, p, "# "+latin1+"\n")
			return api.Params{"persist_file": p, "rule": "-w /etc/passwd -p wa -k identity"}, p, "prior_content"
		}},
		{name: "sysctl_set", h: sysctlset.New(), setup: func(t *testing.T, dir string) (api.Params, string, string) {
			// The real Capture reads the runtime value with sysctl, which a
			// minimal image (the root-test container) does not install.
			if _, err := exec.LookPath("sysctl"); err != nil {
				t.Skip("sysctl is not installed")
			}
			p := filepath.Join(dir, "99-kensa.conf")
			writeTarget(t, p, "# "+latin1+"\n")
			return api.Params{"key": "kernel.ostype", "value": "Linux", "persist_file": p}, p, "persist_file_content"
		}},
		// The handler's find-based capture refuses such a name itself.
		{name: "file_permissions_find", h: filepermissions.New(), handlerRefuses: true, setup: func(t *testing.T, dir string) (api.Params, string, string) {
			sub := filepath.Join(dir, "tree")
			if err := os.Mkdir(sub, 0o700); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(sub, latin1)
			writeTarget(t, p, "x")
			return api.Params{"find_paths": []string{sub}, "find_type": "f", "mode": "0600"}, p, "files[0].path"
		}},
		{name: "pam_module_configure", h: pammoduleconfigure.New(), fixture: true, setup: func(*testing.T, string) (api.Params, string, string) {
			return api.Params{"service": "sshd", "type": "auth", "control": "required", "module": "pam_faillock.so"}, "", "prior_content"
		}},
		{name: "dconf_set", h: dconfset.New(), fixture: true, setup: func(*testing.T, string) (api.Params, string, string) {
			return api.Params{"schema": "org/gnome/login-screen", "key": "banner-message-enable", "value": "true", "file": "00-security-settings", "lock": true}, "", "lock_content"
		}},
		{name: "kernel_module_disable", h: kernelmoduledisable.New(), fixture: true, setup: func(*testing.T, string) (api.Params, string, string) {
			return api.Params{"name": "usb-storage"}, "", "prior_content"
		}},
		// A byte before the mount point: in a UTF-8 locale the pattern's .
		// cannot match it, so without the C locale the line was skipped, and
		// with a duplicate entry the valid second line was captured instead.
		{name: "mount_option_set byte before mount point", h: mountoptionset.New(),
			rewrite: func(dir string) map[string]string {
				return map[string]string{"/etc/fstab": filepath.Join(dir, "fstab")}
			},
			setup: func(t *testing.T, dir string) (api.Params, string, string) {
				p := filepath.Join(dir, "fstab")
				writeTarget(t, p, "LABEL="+latin1+" /tmp xfs defaults 0 0\n")
				return api.Params{"mount_point": "/tmp", "options": []string{"nodev"}}, p, "prior_line"
			}},
		{name: "mount_option_set byte before mount point duplicate entry", h: mountoptionset.New(),
			rewrite: func(dir string) map[string]string {
				return map[string]string{"/etc/fstab": filepath.Join(dir, "fstab")}
			},
			setup: func(t *testing.T, dir string) (api.Params, string, string) {
				p := filepath.Join(dir, "fstab")
				writeTarget(t, p, "LABEL="+latin1+" /tmp xfs defaults 0 0\n/dev/sdb1 /tmp xfs defaults 0 0\n")
				return api.Params{"mount_point": "/tmp", "options": []string{"nodev"}}, p, "prior_line"
			}},
		// The handler's own fstab grep runs on a copy under dir.
		{name: "mount_option_set", h: mountoptionset.New(),
			rewrite: func(dir string) map[string]string {
				return map[string]string{"/etc/fstab": filepath.Join(dir, "fstab")}
			},
			setup: func(t *testing.T, dir string) (api.Params, string, string) {
				p := filepath.Join(dir, "fstab")
				writeTarget(t, p, "# table\n/dev/sda2 /tmp xfs defaults,"+latin1+" 0 0\n")
				return api.Params{"mount_point": "/tmp", "options": []string{"nodev"}}, p, "prior_line"
			}},
		{name: "authselect_feature_enable", h: authselectfeatureenable.New(), fixture: true, setup: func(*testing.T, string) (api.Params, string, string) {
			return api.Params{"feature": "with-faillock"}, "", "prior_output"
		}},
	}
}

// A handler's real Capture of a target holding text that is not valid UTF-8
// refuses the transaction before any change: no Apply, no stored pre-state,
// the target byte-identical, and an error naming the step, the mechanism and
// the Data key path but not the bytes. Without the refusal the log keeps
// U+FFFD in place of the byte, and a rollback from the log writes it back
// while reporting success.
//
// @spec engine-transaction
// @ac AC-53
func TestATargetThatIsNotUTF8IsRefusedBeforeAnyChange(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-53")
	for _, c := range utf8Cases() {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			params, target, path := c.setup(t, dir)
			before := []byte(nil)
			if target != "" {
				var err error
				if before, err = os.ReadFile(target); err != nil {
					t.Fatal(err)
				}
			}
			st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			p := &probe{h: c.h, real: c.real}
			reg := handler.NewRegistry()
			reg.Register(p)
			e := engine.New(engine.WithStore(st), engine.WithRegistry(reg))
			var tr api.Transport
			shell := &guardedShell{tr: local.New(), locale: c.locale}
			if shell.locale == "" {
				shell.locale = utf8Locale
			}
			if c.rewrite != nil {
				shell.rewrite = c.rewrite(dir)
			}
			if c.fixture {
				tr = &fixtureShell{}
			} else {
				tr = shell
			}
			txn := &api.Transaction{ID: uuid.New(), RuleID: "not-utf8", HostID: "fixture", Transactional: true, StartedAt: time.Now().UTC(),
				Steps: []api.Step{{Index: 0, Mechanism: c.h.Name(), Params: params}}}
			result, err := e.Run(ctx, tr, txn, false)
			if err != nil || result == nil {
				t.Fatalf("Run: %+v %v", result, err)
			}
			if result.Status != api.StatusErrored || p.applies != 0 {
				msg := fmt.Sprintf("not refused: status=%s applies=%d error=%v", result.Status, p.applies, result.Error)
				if c.real && result.Status == api.StatusCommitted {
					// Show what a rollback from the log writes back.
					record, gerr := st.Get(ctx, txn.ID)
					if gerr == nil {
						rb, rerr := e.RollbackTransaction(ctx, tr, record)
						got, _ := os.ReadFile(target)
						msg += fmt.Sprintf("; rollback from the log: success=%v err=%v wrote %q, want %q", rb != nil && rb.Success, rerr, got, before)
					}
				}
				t.Fatal(msg)
			}
			if !result.HostUnchanged || result.Error == nil {
				t.Fatalf("refusal not reported as an unchanged host: %+v", result)
			}
			text := result.Error.Error()
			wants := []string{"refused before any change", "step 0", "(" + c.h.Name() + ")", "at " + path, "not valid UTF-8"}
			if c.handlerRefuses {
				// The handler's own refusal names the member path, not a Data
				// key path: Go-escaped as stat printed it, or holding U+FFFD
				// where the host's stat (uutils coreutils) already replaced the
				// byte. No other form is accepted.
				wants = []string{"step 0", "(" + c.h.Name() + ")", `member "`, "is not valid UTF-8"}
				if !strings.Contains(text, `/tree/caf\xe0"`) && !strings.Contains(text, "/tree/caf\uFFFD\"") {
					t.Fatalf("refusal %q names the member neither Go-escaped (%q) nor with U+FFFD", text, `/tree/caf\xe0"`)
				}
			}
			for _, want := range wants {
				if !strings.Contains(text, want) {
					t.Fatalf("refusal %q does not name %q", text, want)
				}
			}
			if strings.ContainsRune(text, 0xe0) || strings.Contains(text, "\xe0") || strings.Contains(text, latin1) {
				t.Fatalf("refusal carries the target's bytes: %q", text)
			}
			if !c.handlerRefuses && !errors.Is(result.Error, prestatecheck.ErrNotUTF8) {
				t.Fatalf("refusal does not wrap ErrNotUTF8: %v", result.Error)
			}
			if pre, err := st.LoadPreStates(ctx, txn.ID); err != nil || len(pre) != 0 {
				t.Fatalf("a pre-state was stored: %+v %v", pre, err)
			}
			if target != "" {
				after, err := os.ReadFile(target)
				if err != nil || !bytes.Equal(after, before) {
					t.Fatalf("target changed: %q -> %q (%v)", before, after, err)
				}
			}
			if len(shell.denied) > 0 && c.real {
				t.Fatalf("a real handler reached a guarded command: %q", shell.denied)
			}
		})
	}
}

// ExecutePlan checks the live capture itself: a plan whose pre-state went
// through JSON (and so holds U+FFFD) matches the host by JSON comparison, but
// the host's text cannot be stored, so the run is refused before any change.
//
// @spec engine-transaction
// @ac AC-55
func TestExecutePlanRefusesALiveCaptureThatIsNotUTF8(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-55")
	ctx := context.Background()
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	writeTarget(t, target, latin1)
	st, err := store.OpenSQLite(ctx, filepath.Join(dir, "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p := &probe{h: filecontent.New(), real: true}
	reg := handler.NewRegistry()
	reg.Register(p)
	e := engine.New(engine.WithStore(st), engine.WithRegistry(reg))
	tr := &guardedShell{tr: local.New()}
	rule := &api.Rule{ID: "not-utf8", Transactional: true, Implementations: []api.Implementation{{Default: true,
		Remediation: api.Remediation{Mechanism: "file_content", Params: api.Params{"path": target, "content": "after\n"}}}}}
	plan, err := e.PlanTransaction(ctx, tr, rule)
	if err != nil {
		t.Fatal(err)
	}
	plan.HostID = "fixture"
	// A caller that kept the plan as JSON.
	b, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	var stored api.Plan
	if err := json.Unmarshal(b, &stored); err != nil {
		t.Fatal(err)
	}
	result, err := e.ExecutePlan(ctx, tr, &stored)
	if err != nil {
		t.Fatalf("ExecutePlan: %v", err)
	}
	if result.Status != api.StatusErrored || p.applies != 0 || !result.HostUnchanged || !errors.Is(result.Error, prestatecheck.ErrNotUTF8) {
		got, _ := os.ReadFile(target)
		t.Fatalf("not refused: status=%s applies=%d error=%v target=%q", result.Status, p.applies, result.Error, got)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != latin1 {
		t.Fatalf("target changed: %q %v", got, err)
	}
	if pre, err := st.LoadPreStates(ctx, result.TransactionID); err != nil || len(pre) != 0 {
		t.Fatalf("a pre-state was stored: %+v %v", pre, err)
	}
}

// refusingPreStateStore refuses every pre-state write, as the SQLite store
// refuses a bundle that is not valid UTF-8.
type refusingPreStateStore struct{ *store.SQLite }

func (s refusingPreStateStore) PersistPreStates(context.Context, uuid.UUID, []api.PreState) error {
	return errors.New("store: refuse pre-state: injected")
}

// A store that refuses the pre-state write stops the transaction before
// any Apply (C-02): the store check is a second barrier behind the engine's.
//
// @spec engine-transaction
// @ac AC-54
func TestAStoreThatRefusesThePreStateStopsTheTransactionBeforeApply(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-54")
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// Only the plain Store methods, so the engine takes the PersistPreStates
	// path rather than PREPARE.
	plain := struct{ engine.Store }{refusingPreStateStore{st}}
	h := &engine.FakeHandler{HandlerName: "fake_cap", IsCapturable: true,
		CapturePreState: &api.PreState{Data: map[string]interface{}{"content": "valid"}}}
	reg := handler.NewRegistry()
	reg.Register(h)
	e := engine.New(engine.WithStore(plain), engine.WithRegistry(reg))
	txn := &api.Transaction{ID: uuid.New(), RuleID: "store-refuses", HostID: "fixture", Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: "fake_cap"}}}
	result, err := e.Run(ctx, engine.NewFakeTransport(), txn, false)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != api.StatusErrored || h.ApplyCalls != 0 || !result.HostUnchanged || !strings.Contains(result.Error.Error(), "injected") {
		t.Fatalf("a refused pre-state write did not stop the transaction: %+v applies=%d", result, h.ApplyCalls)
	}
}

// A package description holding bytes that are not valid UTF-8 does not
// change what apt Capture records. An earlier capture piped a dpkg -l
// listing through grep, which in a UTF-8 locale treats such a line as
// binary and prints nothing, so apt_present and apt_absent recorded an
// installed package as not installed. The current query does not read the
// description; this test keeps it that way. The handler's own command runs
// through the agent's local transport, for a caller in a UTF-8 locale,
// with stand-in dpkg tools first on PATH whose entry for the package has
// such a description and prints it to any query that asks for it.
//
// @spec engine-transaction
// @ac AC-57
func TestAptCaptureKeepsALineThatIsNotUTF8(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-57")
	for _, h := range []api.CaptureHandler{aptpresent.New(), aptabsent.New()} {
		t.Run(h.(api.Handler).Name(), func(t *testing.T) {
			shell := pkgstatetest.New(t, pkgstatetest.Host{NoRPM: true, Locale: utf8Locale, Debs: []pkgstatetest.Deb{
				{Abbrev: "ii ", Package: "dpkg", Version: "1.22.6ubuntu6"},
				{Abbrev: "ii ", Package: "kensa-pkg", Version: "1.0-1", Summary: "caf" + "\xe0" + " description"},
			}})
			shell.UseInProcess(t)
			pre, err := h.Capture(context.Background(), shell.Through(local.New()), api.Params{"name": "kensa-pkg"})
			if err != nil {
				t.Fatal(err)
			}
			if pre.Data["pkg_installed"] != true || pre.Data["prior_version"] != "1.0-1" {
				t.Fatalf("installed package captured as %+v", pre.Data)
			}
		})
	}
}

// A pre-state the log cannot keep is refused before the target-identity
// probe, so the refusal sends no probe, writes no instance marker and does
// not say that one may have been written. A refusal inside PREPARE, after
// the probe, says that the marker may have been created.
//
// @spec target-identity
// @ac AC-28
func TestAnUnstorablePreStateIsRefusedBeforeTheIdentityProbe(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-28")
	ctx := context.Background()
	newEngine := func(t *testing.T, st engine.Store, content string) (*engine.Engine, *engine.FakeHandler) {
		h := &engine.FakeHandler{HandlerName: "fake_cap", IsCapturable: true,
			CapturePreState: &api.PreState{Data: map[string]interface{}{"content": content}}}
		reg := handler.NewRegistry()
		reg.Register(h)
		return engine.New(engine.WithStore(st), engine.WithRegistry(reg)), h
	}
	openStore := func(t *testing.T) *store.SQLite {
		st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "store.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return st
	}
	txn := func() *api.Transaction {
		return &api.Transaction{ID: uuid.New(), RuleID: "order", HostID: "fixture", Transactional: true, StartedAt: time.Now().UTC(),
			Steps: []api.Step{{Index: 0, Mechanism: "fake_cap"}}}
	}

	t.Run("Run", func(t *testing.T) {
		e, h := newEngine(t, openStore(t), latin1)
		tr := engine.NewFakeTransport()
		result, err := e.Run(ctx, tr, txn(), false)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != api.StatusErrored || h.ApplyCalls != 0 || !errors.Is(result.Error, prestatecheck.ErrNotUTF8) {
			t.Fatalf("not refused: %+v", result)
		}
		if len(tr.ProbeRuns) != 0 || strings.Contains(result.Error.Error(), "instance marker") {
			t.Fatalf("the identity probe ran before the refusal (%d probes): %v", len(tr.ProbeRuns), result.Error)
		}
	})
	t.Run("ExecutePlan", func(t *testing.T) {
		st := openStore(t)
		e, h := newEngine(t, st, "valid")
		tr := engine.NewFakeTransport()
		rule := &api.Rule{ID: "order", Transactional: true, Implementations: []api.Implementation{{Default: true,
			Remediation: api.Remediation{Mechanism: "fake_cap"}}}}
		plan, err := e.PlanTransaction(ctx, tr, rule)
		if err != nil {
			t.Fatal(err)
		}
		plan.HostID = "fixture"
		h.CapturePreState = &api.PreState{Data: map[string]interface{}{"content": latin1}}
		result, err := e.ExecutePlan(ctx, tr, plan)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != api.StatusErrored || h.ApplyCalls != 0 || !errors.Is(result.Error, prestatecheck.ErrNotUTF8) {
			t.Fatalf("not refused: %+v", result)
		}
		if len(tr.ProbeRuns) != 0 || strings.Contains(result.Error.Error(), "instance marker") {
			t.Fatalf("the identity probe ran before the refusal (%d probes): %v", len(tr.ProbeRuns), result.Error)
		}
	})
	// A caller-built plan can carry a non-capturable pre-state with data.
	// The stale check skips it, so the fresh capture does not stand for it:
	// every planned pre-state is checked before the probe.
	t.Run("ExecutePlan, non-capturable planned pre-state", func(t *testing.T) {
		st := openStore(t)
		e, h := newEngine(t, st, "valid")
		tr := engine.NewFakeTransport()
		rule := &api.Rule{ID: "order", Transactional: true, Implementations: []api.Implementation{{Default: true,
			Remediation: api.Remediation{Mechanism: "fake_cap"}}}}
		plan, err := e.PlanTransaction(ctx, tr, rule)
		if err != nil {
			t.Fatal(err)
		}
		plan.HostID = "fixture"
		if len(plan.PreStates) != 1 {
			t.Fatalf("want one planned pre-state, got %+v", plan.PreStates)
		}
		plan.PreStates[0].Capturable = false
		plan.PreStates[0].Data = map[string]interface{}{"content": latin1}
		result, err := e.ExecutePlan(ctx, tr, plan)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != api.StatusErrored || h.ApplyCalls != 0 || !errors.Is(result.Error, prestatecheck.ErrNotUTF8) {
			t.Fatalf("not refused: %+v", result)
		}
		if len(tr.ProbeRuns) != 0 || strings.Contains(result.Error.Error(), "instance marker") {
			t.Fatalf("the identity probe ran before the refusal (%d probes): %v", len(tr.ProbeRuns), result.Error)
		}
	})
	t.Run("store refusal after the probe", func(t *testing.T) {
		e, h := newEngine(t, struct{ engine.Store }{refusingPreStateStore{openStore(t)}}, "valid")
		tr := engine.NewFakeTransport()
		result, err := e.Run(ctx, tr, txn(), false)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != api.StatusErrored || h.ApplyCalls != 0 || len(tr.ProbeRuns) != 1 ||
			!strings.Contains(result.Error.Error(), "injected") ||
			!strings.Contains(result.Error.Error(), "only Kensa's instance marker (/var/lib/kensa/instance-id) may have been created") {
			t.Fatalf("a refusal after the probe does not name the marker (%d probes): %v", len(tr.ProbeRuns), result.Error)
		}
	})
}
