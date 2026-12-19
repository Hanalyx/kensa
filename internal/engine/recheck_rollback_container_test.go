package engine_test

// Container tests for the post-apply re-check FAIL path.
//
// Each case remediates a real rule through the shipped runner, engine,
// SQLite store and deadman armer, with a check that the remediation does not
// satisfy, so the post-apply re-check returns a clean FAIL. The test then
// reads the host to show where that path leaves it: the transaction's final
// status, the bytes and metadata of every file the remediation touched, any
// deadman timer or retained record, and whether the host still answers.
//
// They change files under /etc and schedule real at(1) jobs, so they run only
// as root inside a disposable container, and only when
// KENSA_RECHECK_ROLLBACK_CONTAINER=1 says the run is one. `make
// test-recheck-rollback` runs them in such a container, with atd running, in
// both transports: the agent (bin/kensa agent --stdio, Kensa's default for
// remediate) and the shell path (KENSA_NO_AGENT=1), modeled by the local
// transport offering the SSH transport's method set and its completion
// reporting; see recordingShell.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/client"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/engine/deadman"
	"github.com/Hanalyx/kensa/internal/evidence"
	"github.com/Hanalyx/kensa/internal/rule"
	"github.com/Hanalyx/kensa/internal/scan"
	"github.com/Hanalyx/kensa/internal/store"

	// Register every shipped handler, as the CLI and library do.
	_ "github.com/Hanalyx/kensa/pkg/kensa/handlers"
)

const recheckContainerEnv = "KENSA_RECHECK_ROLLBACK_CONTAINER"

// recheckObsDir holds what each check saw of the target files, one line per
// check run, so a test can show the apply changed them before the rollback.
const recheckObsDir = "/run/kensa-recheck-obs"

// recheckCase is one rule whose remediation the re-check rejects.
type recheckCase struct {
	name string
	// armed: the mechanism is control-channel sensitive, so a deadman timer
	// is armed before apply.
	armed bool
	// setup writes the pre-remediation fixture.
	setup func(t *testing.T)
	// paths are every file the remediation can change.
	paths []string
	// ruleYAML is the rule; %[1]s is the observation file.
	ruleYAML string
	// want is the expected final status.
	want api.TransactionStatus
	// restored: the files must be byte-identical afterwards. False for a
	// rule the engine cannot reverse (non-capturable).
	restored bool
}

func recheckCases() []recheckCase {
	// observe logs what a check saw of the given paths, before the check's
	// own test, so each check run leaves one line.
	observe := func(paths ...string) string {
		return fmt.Sprintf(`for f in %s; do if [ -e "$f" ]; then printf '%%%%s ' "$(stat -c '%%%%a:%%%%u:%%%%g' "$f")"; sha256sum "$f"; else echo "absent $f"; fi; done | tr '\n' ' ' >> %%[1]s; echo >> %%[1]s`, strings.Join(paths, " "))
	}
	return []recheckCase{
		{
			// The sudo shape: a 00- drop-in that a later file overrides.
			// The drop-in does not exist before; rollback must remove it.
			name: "file_content/new-dropin-overridden",
			setup: func(t *testing.T) {
				mustWrite(t, "/etc/kensa-recheck/sudoers.d/99-local", "Defaults timestamp_timeout=15\n", 0o440)
			},
			paths: []string{"/etc/kensa-recheck/sudoers.d/00-kensa-timestamp", "/etc/kensa-recheck/sudoers.d/99-local"},
			ruleYAML: `
id: recheck-file-content-new
title: Sudo timestamp timeout drop-in overridden by a later file
severity: medium
transactional: true
category: access-control
implementations:
  - default: true
    check:
      method: command
      run: |
        ` + observe("/etc/kensa-recheck/sudoers.d/00-kensa-timestamp", "/etc/kensa-recheck/sudoers.d/99-local") + `
        v=$(cat /etc/kensa-recheck/sudoers.d/* 2>/dev/null | sed -n 's/^Defaults timestamp_timeout=//p' | tail -n 1)
        [ "$v" = 0 ]
      expected_exit: 0
    remediation:
      mechanism: file_content
      path: "/etc/kensa-recheck/sudoers.d/00-kensa-timestamp"
      content: "Defaults timestamp_timeout=0\n"
      owner: "root"
      group: "root"
      mode: "0440"
`,
			want:     api.StatusRolledBack,
			restored: true,
		},
		{
			name: "file_content/existing-file-rewritten",
			setup: func(t *testing.T) {
				mustWrite(t, "/etc/kensa-recheck/sudoers.d/00-kensa-timestamp", "Defaults timestamp_timeout=5\n# kept\n", 0o640)
				mustWrite(t, "/etc/kensa-recheck/sudoers.d/99-local", "Defaults timestamp_timeout=15\n", 0o440)
			},
			paths: []string{"/etc/kensa-recheck/sudoers.d/00-kensa-timestamp", "/etc/kensa-recheck/sudoers.d/99-local"},
			ruleYAML: `
id: recheck-file-content-existing
title: Sudo timestamp timeout file rewritten but overridden
severity: medium
transactional: true
category: access-control
implementations:
  - default: true
    check:
      method: command
      run: |
        ` + observe("/etc/kensa-recheck/sudoers.d/00-kensa-timestamp") + `
        v=$(cat /etc/kensa-recheck/sudoers.d/* 2>/dev/null | sed -n 's/^Defaults timestamp_timeout=//p' | tail -n 1)
        [ "$v" = 0 ]
      expected_exit: 0
    remediation:
      mechanism: file_content
      path: "/etc/kensa-recheck/sudoers.d/00-kensa-timestamp"
      content: "Defaults timestamp_timeout=0\n"
      owner: "root"
      group: "root"
      mode: "0440"
`,
			want:     api.StatusRolledBack,
			restored: true,
		},
		{
			// The rsyslog shape: a directive written to a file whose effective
			// value comes from somewhere the remediation did not touch.
			name: "config_set/overridden-by-include",
			setup: func(t *testing.T) {
				mustWrite(t, "/etc/kensa-recheck/rsyslog.conf", "# main\n$FileCreateMode 0644\n$IncludeConfig /etc/kensa-recheck/rsyslog.d/*.conf\n", 0o644)
				mustWrite(t, "/etc/kensa-recheck/rsyslog.d/50-local.conf", "$FileCreateMode 0644\n", 0o644)
			},
			paths: []string{"/etc/kensa-recheck/rsyslog.conf", "/etc/kensa-recheck/rsyslog.d/50-local.conf"},
			ruleYAML: `
id: recheck-config-set
title: rsyslog FileCreateMode set where an include overrides it
severity: medium
transactional: true
category: audit
implementations:
  - default: true
    check:
      method: command
      run: |
        ` + observe("/etc/kensa-recheck/rsyslog.conf") + `
        v=$(cat /etc/kensa-recheck/rsyslog.conf /etc/kensa-recheck/rsyslog.d/*.conf | sed -n 's/^\$FileCreateMode //p' | tail -n 1)
        [ "$v" = 0640 ]
      expected_exit: 0
    remediation:
      mechanism: config_set
      path: "/etc/kensa-recheck/rsyslog.conf"
      key: "$FileCreateMode"
      value: "0640"
      separator: " "
`,
			want:     api.StatusRolledBack,
			restored: true,
		},
		{
			// The chrony.d shape: a drop-in the effective configuration never
			// reads, or a later drop-in overrides.
			name: "config_set_dropin/overridden-by-later-dropin",
			setup: func(t *testing.T) {
				mustWrite(t, "/etc/kensa-recheck/chrony.d/99-site.conf", "maxpoll 17\n", 0o644)
			},
			paths: []string{"/etc/kensa-recheck/chrony.d/00-kensa-maxpoll.conf", "/etc/kensa-recheck/chrony.d/99-site.conf"},
			ruleYAML: `
id: recheck-config-set-dropin
title: chrony maxpoll drop-in overridden by a later drop-in
severity: medium
transactional: true
category: services
implementations:
  - default: true
    check:
      method: command
      run: |
        ` + observe("/etc/kensa-recheck/chrony.d/00-kensa-maxpoll.conf") + `
        v=$(cat /etc/kensa-recheck/chrony.d/*.conf | sed -n 's/^maxpoll //p' | tail -n 1)
        [ "$v" = 10 ]
      expected_exit: 0
    remediation:
      mechanism: config_set_dropin
      dir: "/etc/kensa-recheck/chrony.d"
      file: "00-kensa-maxpoll.conf"
      key: "maxpoll"
      value: "10"
      separator: " "
`,
			want:     api.StatusRolledBack,
			restored: true,
		},
		{
			name: "config_append/line-not-effective",
			setup: func(t *testing.T) {
				mustWrite(t, "/etc/kensa-recheck/audit.rules", "-D\n-b 8192\n", 0o600)
			},
			paths: []string{"/etc/kensa-recheck/audit.rules"},
			ruleYAML: `
id: recheck-config-append
title: Line appended but the check reads it as not in effect
severity: medium
transactional: true
category: audit
implementations:
  - default: true
    check:
      method: command
      run: |
        ` + observe("/etc/kensa-recheck/audit.rules") + `
        [ "$(tail -n 1 /etc/kensa-recheck/audit.rules)" = "-e 2" ] && [ "$(head -n 1 /etc/kensa-recheck/audit.rules)" = "-e 2" ]
      expected_exit: 0
    remediation:
      mechanism: config_append
      path: "/etc/kensa-recheck/audit.rules"
      line: "-e 2"
`,
			want:     api.StatusRolledBack,
			restored: true,
		},
		{
			name: "file_permissions/mode-not-sufficient",
			setup: func(t *testing.T) {
				mustWrite(t, "/etc/kensa-recheck/perm.conf", "x=1\n", 0o664)
			},
			paths: []string{"/etc/kensa-recheck/perm.conf"},
			ruleYAML: `
id: recheck-file-permissions
title: Mode tightened but the check wants it tighter
severity: medium
transactional: true
category: system
implementations:
  - default: true
    check:
      method: command
      run: |
        ` + observe("/etc/kensa-recheck/perm.conf") + `
        [ "$(stat -c %%a /etc/kensa-recheck/perm.conf)" = 600 ]
      expected_exit: 0
    remediation:
      mechanism: file_permissions
      path: "/etc/kensa-recheck/perm.conf"
      mode: "0640"
`,
			want:     api.StatusRolledBack,
			restored: true,
		},
		{
			// The Ubuntu faillock shape: a PAM line written where the stack
			// that matters never loads it. pam_module_configure is control
			// channel sensitive, so a deadman is armed.
			name:  "pam_module_configure/module-not-loaded",
			armed: true,
			setup: func(t *testing.T) {
				mustWrite(t, "/etc/pam.d/kensa-recheck", "auth       required     pam_env.so\nauth       sufficient   pam_unix.so\naccount    required     pam_unix.so\n", 0o644)
			},
			paths: []string{"/etc/pam.d/kensa-recheck"},
			ruleYAML: `
id: recheck-pam-configure
title: faillock line written to a stack that is not loaded
severity: medium
transactional: true
category: access-control
implementations:
  - default: true
    check:
      method: command
      run: |
        ` + observe("/etc/pam.d/kensa-recheck") + `
        grep -qE '^auth[[:space:]]+required[[:space:]]+pam_faillock.so' /etc/pam.d/kensa-recheck-common-auth 2>/dev/null
      expected_exit: 0
    remediation:
      mechanism: pam_module_configure
      service: kensa-recheck
      module: pam_faillock.so
      type: auth
      control: required
      args: "preauth silent"
`,
			want:     api.StatusRolledBack,
			restored: true,
		},
		{
			// No kensa-recheck.bak exists before, and none may exist after.
			name:  "pam_module_arg/arg-not-effective",
			armed: true,
			setup: func(t *testing.T) {
				mustWrite(t, "/etc/pam.d/kensa-recheck", "auth       sufficient   pam_unix.so try_first_pass nullok\npassword   sufficient   pam_unix.so sha512 shadow nullok remember=5 use_authtok\n", 0o644)
			},
			paths: []string{"/etc/pam.d/kensa-recheck", "/etc/pam.d/kensa-recheck.bak"},
			ruleYAML: `
id: recheck-pam-arg
title: remember removed from one line, still present on another
severity: medium
transactional: true
category: access-control
implementations:
  - default: true
    check:
      method: command
      run: |
        ` + observe("/etc/pam.d/kensa-recheck") + `
        ! grep -q nullok /etc/pam.d/kensa-recheck
      expected_exit: 0
    remediation:
      mechanism: pam_module_arg
      action: remove
      module: pam_unix.so
      arg: "remember=[0-9]*"
      arg_regex: true
      files:
        - /etc/pam.d/kensa-recheck
`,
			want:     api.StatusRolledBack,
			restored: true,
		},
		{
			// The same rule on a host that already keeps an operator's
			// kensa-recheck.bak beside the PAM file.
			name:  "pam_module_arg/existing-bak-beside-file",
			armed: true,
			setup: func(t *testing.T) {
				mustWrite(t, "/etc/pam.d/kensa-recheck", "auth       sufficient   pam_unix.so try_first_pass nullok\npassword   sufficient   pam_unix.so sha512 shadow nullok remember=5 use_authtok\n", 0o644)
				mustWrite(t, "/etc/pam.d/kensa-recheck.bak", "# operator's own backup, not Kensa's\n", 0o600)
			},
			paths: []string{"/etc/pam.d/kensa-recheck", "/etc/pam.d/kensa-recheck.bak"},
			ruleYAML: `
id: recheck-pam-arg-bak
title: remember removed from one line, still present on another
severity: medium
transactional: true
category: access-control
implementations:
  - default: true
    check:
      method: command
      run: |
        ` + observe("/etc/pam.d/kensa-recheck") + `
        ! grep -q nullok /etc/pam.d/kensa-recheck
      expected_exit: 0
    remediation:
      mechanism: pam_module_arg
      action: remove
      module: pam_unix.so
      arg: "remember=[0-9]*"
      arg_regex: true
      files:
        - /etc/pam.d/kensa-recheck
`,
			want:     api.StatusRolledBack,
			restored: true,
		},
		{
			// A PAM file with a non-default mode and group, and an operator's
			// .bak, under an ensure that appends an arg the check does not want.
			name:  "pam_module_arg/ensure-mode-owner-kept",
			armed: true,
			setup: func(t *testing.T) {
				mustWrite(t, "/etc/pam.d/kensa-recheck", "auth       required     pam_faillock.so preauth\npassword   sufficient   pam_unix.so shadow\n", 0o640)
				mustChown(t, "/etc/pam.d/kensa-recheck", 0, 4321)
				mustWrite(t, "/etc/pam.d/kensa-recheck.bak", "# operator's own backup, not Kensa's\n", 0o600)
				mustChown(t, "/etc/pam.d/kensa-recheck.bak", 1234, 4321)
			},
			paths: []string{"/etc/pam.d/kensa-recheck", "/etc/pam.d/kensa-recheck.bak"},
			ruleYAML: `
id: recheck-pam-arg-ensure
title: sha512 appended, but the check wants yescrypt
severity: medium
transactional: true
category: access-control
implementations:
  - default: true
    check:
      method: command
      run: |
        ` + observe("/etc/pam.d/kensa-recheck") + `
        grep -q yescrypt /etc/pam.d/kensa-recheck
      expected_exit: 0
    remediation:
      mechanism: pam_module_arg
      action: ensure
      module: pam_unix.so
      arg: sha512
      type: password
      files:
        - /etc/pam.d/kensa-recheck
`,
			want:     api.StatusRolledBack,
			restored: true,
		},
		{
			// cron.deny removal where cron still reads another deny list.
			// The removed file has a non-default mode and owner.
			name: "file_absent/removed-file-restored",
			setup: func(t *testing.T) {
				mustWrite(t, "/etc/kensa-recheck/cron.deny", "baduser\n", 0o600)
				mustChown(t, "/etc/kensa-recheck/cron.deny", 1234, 4321)
				mustWrite(t, "/etc/kensa-recheck/cron.deny.d/site", "baduser\n", 0o644)
			},
			paths: []string{"/etc/kensa-recheck/cron.deny"},
			ruleYAML: `
id: recheck-file-absent
title: cron.deny removed but another deny list still applies
severity: medium
transactional: true
category: access-control
implementations:
  - default: true
    check:
      method: command
      run: |
        ` + observe("/etc/kensa-recheck/cron.deny") + `
        ! cat /etc/kensa-recheck/cron.deny /etc/kensa-recheck/cron.deny.d/* 2>/dev/null | grep -q .
      expected_exit: 0
    remediation:
      mechanism: file_absent
      path: /etc/kensa-recheck/cron.deny
`,
			want:     api.StatusRolledBack,
			restored: true,
		},
		{
			// A new /etc/cron.d job where the check wants it in the
			// system crontab.
			name: "cron_job/new-file",
			setup: func(t *testing.T) {
				mustMkdir(t, "/etc/cron.d", 0o755)
			},
			paths: []string{"/etc/cron.d/kensa-recheck"},
			ruleYAML: `
id: recheck-cron-job-new
title: AIDE cron job written where the check does not read it
severity: medium
transactional: true
category: audit
implementations:
  - default: true
    check:
      method: command
      run: |
        ` + observe("/etc/cron.d/kensa-recheck") + `
        grep -q 'aide --check' /etc/kensa-recheck/crontab 2>/dev/null
      expected_exit: 0
    remediation:
      mechanism: cron_job
      schedule: 0 5 * * *
      command: /usr/sbin/aide --check
      user: root
      file: /etc/cron.d/kensa-recheck
`,
			want:     api.StatusRolledBack,
			restored: true,
		},
		{
			name: "cron_job/existing-file-rewritten",
			setup: func(t *testing.T) {
				mustMkdir(t, "/etc/cron.d", 0o755)
				mustWrite(t, "/etc/cron.d/kensa-recheck", "# site job\n30 1 * * * root /usr/local/bin/site-check\n", 0o600)
				mustChown(t, "/etc/cron.d/kensa-recheck", 0, 4321)
			},
			paths: []string{"/etc/cron.d/kensa-recheck"},
			ruleYAML: `
id: recheck-cron-job-existing
title: Existing cron file rewritten where the check does not read it
severity: medium
transactional: true
category: audit
implementations:
  - default: true
    check:
      method: command
      run: |
        ` + observe("/etc/cron.d/kensa-recheck") + `
        grep -q 'aide --check' /etc/kensa-recheck/crontab 2>/dev/null
      expected_exit: 0
    remediation:
      mechanism: cron_job
      schedule: 0 5 * * *
      command: /usr/sbin/aide --check
      user: root
      file: /etc/cron.d/kensa-recheck
`,
			want:     api.StatusRolledBack,
			restored: true,
		},
		{
			// command_exec is non-capturable, so its rules are
			// transactional:false. It is control channel sensitive, so the
			// engine arms, and the arm is inert: there is nothing to restore.
			name:  "command_exec/non-capturable",
			armed: true,
			setup: func(t *testing.T) {
				mustWrite(t, "/etc/kensa-recheck/cmd.conf", "radio=on\n", 0o644)
			},
			paths: []string{"/etc/kensa-recheck/cmd.conf"},
			ruleYAML: `
id: recheck-command-exec
title: command run, check still fails
severity: medium
transactional: false
category: network
implementations:
  - default: true
    check:
      method: command
      run: |
        ` + observe("/etc/kensa-recheck/cmd.conf") + `
        grep -qx 'radio=off' /etc/kensa-recheck/cmd.conf && grep -qx 'wifi=off' /etc/kensa-recheck/cmd.conf
      expected_exit: 0
    remediation:
      mechanism: command_exec
      run: "printf 'radio=off\\n' > /etc/kensa-recheck/cmd.conf"
`,
			want:     api.StatusPartiallyApplied,
			restored: false,
		},
	}
}

// TestRecheckFailRollsBackInContainer drives a clean post-apply re-check
// FAIL for one rule of each mechanism class a container can exercise, over
// the agent and the shell transport, and reads where the host ends. It
// exercises acceptance criterion 19 of the engine transaction spec in a
// container. It carries no coverage annotation, because it skips outside
// that container and a skipped annotated test counts as no pass.
func TestRecheckFailRollsBackInContainer(t *testing.T) {
	if os.Getenv(recheckContainerEnv) != "1" {
		t.Skipf("set %s=1 inside a disposable container (make test-recheck-rollback); these tests change /etc", recheckContainerEnv)
	}
	if os.Geteuid() != 0 {
		t.Fatalf("%s=1 but not root: the container run must be root", recheckContainerEnv)
	}
	for _, mode := range []string{"agent", "shell"} {
		for _, c := range recheckCases() {
			c := c
			t.Run(mode+"/"+c.name, func(t *testing.T) {
				runRecheckCase(t, mode, c)
			})
		}
	}
}

func runRecheckCase(t *testing.T, mode string, c recheckCase) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	resetFixture(t)
	c.setup(t)
	obs := filepath.Join(recheckObsDir, strings.ReplaceAll(c.name, "/", "_")+"."+mode)
	if err := os.MkdirAll(recheckObsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(obs)

	r, err := rule.Parse(strings.NewReader(fmt.Sprintf(c.ruleYAML, obs)))
	if err != nil {
		t.Fatalf("parse rule: %v", err)
	}
	before := snapshot(t, c.paths)

	host := "recheck-" + mode
	dbPath := filepath.Join(t.TempDir(), "kensa.db")
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	signer, err := evidence.Generate()
	if err != nil {
		t.Fatal(err)
	}
	tr := &recordingShell{inner: local.New(), host: host}
	opts := []engine.Option{
		engine.WithStore(s),
		engine.WithRecoverLock(store.RecoverLockPath(dbPath)),
		engine.WithStorePath(dbPath),
		engine.WithDeadman(deadman.New(0, nil)),
		engine.WithSigner(signer),
	}
	var agent *countingAgent
	if mode == "agent" {
		agent = startAgent(ctx, t)
		opts = append(opts, engine.WithAgentClient(agent))
	}
	eng := engine.New(opts...)
	res, err := scan.New(eng, scan.WithHostID(host)).RemediateForTarget(ctx, tr, api.RemediationTarget{HostID: host}, []*api.Rule{r})
	if err != nil {
		t.Fatalf("remediate: %v", err)
	}
	if len(res.Transactions) != 1 {
		t.Fatalf("want one transaction, got %d (outcomes %+v)", len(res.Transactions), res.Outcomes)
	}
	txr := res.Transactions[0]
	t.Logf("status=%s host_unchanged=%v error=%v", txr.Status, txr.HostUnchanged, txr.Error)
	for _, st := range txr.Steps {
		t.Logf("step %d %s success=%v capturable=%v stranded=%v: %s", st.StepIndex, st.Mechanism, st.Success, st.Capturable, st.Stranded, st.Detail)
	}
	for _, rb := range txr.RollbackResults {
		t.Logf("rollback %d %s success=%v partial=%v source=%s: %s", rb.StepIndex, rb.Mechanism, rb.Success, rb.PartialRestore, rb.Source, rb.Detail)
	}

	// 1. The re-check ran, cleanly failed, and the apply had changed the
	//    host before it: a check run saw bytes other than the baseline.
	var recheck *api.ValidatorResult
	if txr.Envelope != nil {
		for i := range txr.Envelope.ValidatorResults {
			if txr.Envelope.ValidatorResults[i].Name == evidence.RecheckValidatorName {
				recheck = &txr.Envelope.ValidatorResults[i]
			}
		}
	}
	if recheck == nil || recheck.Passed {
		t.Errorf("want a failing %s validator, got %+v", evidence.RecheckValidatorName, recheck)
	}
	if len(txr.Steps) == 0 || !txr.Steps[0].Success {
		t.Fatalf("apply did not succeed, so this is not the re-check path: %+v", txr.Steps)
	}
	if !observedChange(t, obs) {
		t.Errorf("no check run saw a change to %v, so the apply was not shown to mutate before rollback", c.paths)
	}

	// 2. Final status.
	if txr.Status != c.want {
		t.Errorf("status = %s, want %s", txr.Status, c.want)
	}

	// 3. Restored state, byte for byte, with metadata.
	after := snapshot(t, c.paths)
	if c.restored {
		if diff := diffSnapshots(before, after); diff != "" {
			t.Errorf("host not restored:\n%s", diff)
		}
		if !txr.HostUnchanged {
			t.Errorf("HostUnchanged = false on a clean rollback")
		}
	} else {
		if diffSnapshots(before, after) == "" {
			t.Errorf("non-capturable change was expected to stay applied, but the files match the baseline")
		}
		if txr.HostUnchanged {
			t.Errorf("HostUnchanged = true while the change stays applied")
		}
		for _, st := range txr.Steps {
			if st.Success && !st.Capturable && !st.Stranded {
				t.Errorf("step %d left applied but not marked Stranded", st.StepIndex)
			}
		}
	}

	// 4. No deadman left: no scheduled job, no script, no agent arm, no
	//    retained record, and the host is not held for new work.
	if c.armed {
		armedProof(t, mode, tr, agent, txr.TransactionID)
		wantArm(t, mode, tr, agent, c)
	}
	noDeadmanLeft(ctx, t, mode, tr, agent, s, host, txr.TransactionID, c.restored)

	// 5. The host still answers over the transaction's transports.
	if r, err := tr.Run(ctx, "true"); err != nil || r == nil || r.ExitCode != 0 {
		t.Errorf("transport does not answer after the run: %+v %v", r, err)
	}
	if agent != nil {
		if err := agent.Heartbeat(ctx, 0x5eed); err != nil {
			t.Errorf("agent does not answer after the run: %v", err)
		}
	}
}

// armedProof shows the deadman was really armed, so the cleanup checks below
// speak about a timer that existed.
func armedProof(t *testing.T, mode string, tr *recordingShell, agent *countingAgent, id uuid.UUID) {
	t.Helper()
	if mode == "agent" {
		arms, rbCmds := agent.arms()
		t.Logf("agent ArmDeadman calls=%d rollback commands=%d", arms, rbCmds)
		if arms == 0 && rbCmds == 0 {
			t.Logf("deadman arm was inert (no rollback commands): nothing scheduled in the agent")
		}
		return
	}
	scheduled := tr.matching("| at now + ")
	t.Logf("at(1) submissions: %d", len(scheduled))
}

// wantArm checks the arm proof against what the case expects: a capturable
// control-channel rule schedules a real timer; a non-capturable one arms
// inert, with nothing scheduled.
func wantArm(t *testing.T, mode string, tr *recordingShell, agent *countingAgent, c recheckCase) {
	t.Helper()
	var n int
	if mode == "agent" {
		// The rollback commands the arm carries: an inert arm sends none.
		_, n = agent.arms()
	} else {
		n = len(tr.matching("| at now + "))
	}
	if c.restored && n == 0 {
		t.Errorf("control-channel rule armed no timer with rollback commands")
	}
	if !c.restored && n != 0 {
		t.Errorf("non-capturable rule scheduled %d timers, want an inert arm", n)
	}
}

func noDeadmanLeft(ctx context.Context, t *testing.T, mode string, tr *recordingShell, agent *countingAgent, s *store.SQLite, host string, id uuid.UUID, restored bool) {
	t.Helper()
	keys := store.HostKeys{Names: []string{host}}
	if legs, err := s.RetainedDeadmen(ctx, keys, uuid.Nil); err != nil || len(legs) != 0 {
		t.Errorf("retained deadman records left: %+v err=%v", legs, err)
	}
	if un, err := s.UnfinishedOn(ctx, keys, uuid.Nil); err != nil || len(un) != 0 {
		t.Errorf("host held by unfinished work: %+v err=%v", un, err)
	}
	res, err := s.LoadResolution(ctx, id)
	switch {
	case err != nil:
		t.Errorf("load resolution: %v", err)
	case restored && res != nil && (!res.Resolved || res.QuiescenceUnknown || len(res.Pending) > 0 || len(res.DeadmanLegs) > 0):
		t.Errorf("transaction left unresolved: %+v", res)
	case !restored && (res == nil || res.Resolved || !res.Unrestorable || res.QuiescenceUnknown || len(res.Pending) > 0 || len(res.DeadmanLegs) > 0):
		// A change Kensa cannot reverse stays recorded as unrestorable, for
		// acknowledgment, with no timer and no pending restoration.
		t.Errorf("want an unrestorable record with no timer, got %+v", res)
	case res != nil:
		t.Logf("resolution: %+v", res)
	}
	if out, err := exec.Command("atq").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Errorf("at(1) queue not empty: %q err=%v", out, err)
	}
	if m, _ := filepath.Glob("/var/lib/kensa/deadman/kensa-rollback-*.sh"); len(m) != 0 {
		t.Errorf("deadman scripts left: %v", m)
	}
	if mode == "agent" {
		active, began, err := agent.CancelDeadmanState(ctx, id.String())
		if err != nil || active || began {
			t.Errorf("agent still held a deadman for %s: active=%v began=%v err=%v", id, active, began, err)
		}
	}
}

// recordingShell models the SSH transport over the local one. It offers the
// SSH transport's methods (Run, Put, Get, HostID, BeginTransactionCall) and
// none of the local transport's native helpers, so handlers take the shell
// code they take over SSH, and it reports each call's completion as the SSH
// transport does: acknowledged on an answer, unknown on an error, no result,
// or exit 255 or below zero. It records each command.
type recordingShell struct {
	inner *local.Transport
	// host is the name the SSH transport would report: its configured host.
	host string
	mu   sync.Mutex
	cmds []string
}

func (r *recordingShell) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	r.mu.Lock()
	r.cmds = append(r.cmds, cmd)
	r.mu.Unlock()
	res, err := r.inner.Run(ctx, cmd)
	switch {
	case err != nil:
		completion.Unknown(ctx, err)
	case res == nil || res.ExitCode < 0 || res.ExitCode == 255:
		completion.Unknown(ctx, fmt.Errorf("remote completion not established: result=%v", res))
	default:
		completion.Acknowledge(ctx)
	}
	return res, err
}
func (r *recordingShell) Put(ctx context.Context, l, rp string, m os.FileMode) error {
	err := r.inner.Put(ctx, l, rp, m)
	ackOrUnknown(ctx, err)
	return err
}
func (r *recordingShell) Get(ctx context.Context, rp, l string) error {
	err := r.inner.Get(ctx, rp, l)
	ackOrUnknown(ctx, err)
	return err
}
func (r *recordingShell) HostID() string { return r.host }
func (r *recordingShell) BeginTransactionCall(ctx context.Context) (context.Context, func() (bool, error)) {
	return completion.Begin(ctx)
}

func ackOrUnknown(ctx context.Context, err error) {
	if err != nil {
		completion.Unknown(ctx, err)
		return
	}
	completion.Acknowledge(ctx)
}
func (r *recordingShell) Close() error                  { return nil }
func (r *recordingShell) ControlChannelSensitive() bool { return false }

func (r *recordingShell) matching(sub string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, c := range r.cmds {
		if strings.Contains(c, sub) {
			out = append(out, c)
		}
	}
	return out
}

// countingAgent is the real agent client, counting deadman arms.
type countingAgent struct {
	*client.Client
	mu     sync.Mutex
	n      int
	rbCmds int
}

func (a *countingAgent) ArmDeadman(ctx context.Context, txnID string, windowSeconds int64, cmds []string) (int64, error) {
	a.mu.Lock()
	a.n++
	a.rbCmds += len(cmds)
	a.mu.Unlock()
	return a.Client.ArmDeadman(ctx, txnID, windowSeconds, cmds)
}

func (a *countingAgent) arms() (int, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.n, a.rbCmds
}

// startAgent runs the real agent binary over stdio, as the SSH dispatcher
// does, and returns a client on its pipes.
func startAgent(ctx context.Context, t *testing.T) *countingAgent {
	t.Helper()
	bin := os.Getenv("KENSA_RECHECK_AGENT_BIN")
	if bin == "" {
		_, file, _, _ := runtime.Caller(0)
		bin = filepath.Join(filepath.Dir(file), "..", "..", "bin", "kensa")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("agent binary %s: %v (run make build)", bin, err)
	}
	cmd := exec.CommandContext(ctx, bin, "agent", "--stdio")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c, err := client.Open(stdin, stdout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c.Close()
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	})
	return &countingAgent{Client: c}
}

// resetFixture removes everything the cases create.
func resetFixture(t *testing.T) {
	t.Helper()
	// A timer a previous case leaked must not fire into, or fail, this one.
	if out, err := exec.Command("sh", "-c", "for j in $(atq | cut -f1); do atrm \"$j\" || exit 1; done; [ -z \"$(atq)\" ]").CombinedOutput(); err != nil {
		t.Fatalf("drain at(1) queue: %v %s", err, out)
	}
	for _, pat := range []string{"/var/lib/kensa/deadman/kensa-rollback-*", "/run/kensa/deadman/kensa-rollback-*"} {
		m, _ := filepath.Glob(pat)
		for _, p := range m {
			if err := os.RemoveAll(p); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, p := range []string{"/etc/kensa-recheck", "/etc/pam.d/kensa-recheck", "/etc/pam.d/kensa-recheck-common-auth", "/etc/cron.d/kensa-recheck"} {
		if err := os.RemoveAll(p); err != nil {
			t.Fatal(err)
		}
	}
	// Remediation backups some handlers write next to the file.
	if m, _ := filepath.Glob("/etc/pam.d/kensa-recheck*"); len(m) != 0 {
		for _, p := range m {
			_ = os.Remove(p)
		}
	}
}

func mustWrite(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func mustMkdir(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, mode); err != nil {
		t.Fatal(err)
	}
}

func mustChown(t *testing.T, path string, uid, gid int) {
	t.Helper()
	if err := os.Chown(path, uid, gid); err != nil {
		t.Fatal(err)
	}
}

// snapshot records, for each path and for every entry in each path's
// directory, the sha256, mode, owner and group, or "absent", and the mode,
// owner and group of each directory itself. Reading the directory catches a
// file the remediation created beside the target, such as a backup.
func snapshot(t *testing.T, paths []string) map[string]string {
	t.Helper()
	out := map[string]string{}
	dirs := map[string]bool{}
	for _, p := range paths {
		out[p] = describe(p)
		dirs[filepath.Dir(p)] = true
	}
	for d := range dirs {
		out[d+"/ (directory)"] = describeDir(d)
		entries, err := os.ReadDir(d)
		if err != nil {
			out[d+"/"] = "unreadable: " + err.Error()
			continue
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if d == "/etc/pam.d" && !strings.HasPrefix(e.Name(), "kensa-recheck") {
				continue
			}
			names = append(names, e.Name())
			out[filepath.Join(d, e.Name())] = describe(filepath.Join(d, e.Name()))
		}
		sort.Strings(names)
		out[d+"/"] = strings.Join(names, ",")
	}
	return out
}

func describeDir(p string) string {
	fi, err := os.Lstat(p)
	if os.IsNotExist(err) {
		return "absent"
	}
	if err != nil {
		return "error: " + err.Error()
	}
	st := fi.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("mode=%v uid=%d gid=%d", fi.Mode(), st.Uid, st.Gid)
}

func describe(p string) string {
	fi, err := os.Lstat(p)
	if os.IsNotExist(err) {
		return "absent"
	}
	if err != nil {
		return "error: " + err.Error()
	}
	st := fi.Sys().(*syscall.Stat_t)
	b, err := os.ReadFile(p)
	if err != nil {
		return fmt.Sprintf("mode=%v uid=%d gid=%d unreadable", fi.Mode(), st.Uid, st.Gid)
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("sha256=%s mode=%v uid=%d gid=%d", hex.EncodeToString(sum[:]), fi.Mode(), st.Uid, st.Gid)
}

func diffSnapshots(a, b map[string]string) string {
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	var ks []string
	for k := range keys {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	var d strings.Builder
	for _, k := range ks {
		va, vb := a[k], b[k]
		if va == "" {
			va = "absent"
		}
		if vb == "" {
			vb = "absent"
		}
		if va != vb {
			fmt.Fprintf(&d, "  %s\n    before: %s\n    after:  %s\n", k, va, vb)
		}
	}
	return d.String()
}

// observedChange reports whether the check runs saw more than one state of
// the target files: the pre-check saw the baseline, the re-check the
// applied change.
func observedChange(t *testing.T, obs string) bool {
	t.Helper()
	b, err := os.ReadFile(obs)
	if err != nil {
		t.Logf("observations: %v", err)
		return false
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	t.Logf("check observations:\n%s", strings.Join(lines, "\n"))
	seen := map[string]bool{}
	for _, l := range lines {
		seen[strings.TrimSpace(l)] = true
	}
	return len(seen) > 1
}

// lostCancelShell is the shell path with the connection dropping on the
// deadman's atrm: the command never reaches the host, and the transport
// reports what Kensa's SSH transport reports for ssh exit 255.
type lostCancelShell struct{ *recordingShell }

func (l lostCancelShell) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if strings.HasPrefix(cmd, "atrm ") {
		l.mu.Lock()
		l.cmds = append(l.cmds, "LOST: "+cmd)
		l.mu.Unlock()
		err := fmt.Errorf("ssh: exit status 255: %w", completion.ErrConnectionLost)
		completion.Unknown(ctx, err)
		return nil, err
	}
	return l.recordingShell.Run(ctx, cmd)
}

// TestRecheckFailWithLostTimerCancel follows the re-check FAIL path when
// the deadman cancel after a clean inline rollback gets no answer (ssh exit
// 255). It records where that leaves the host: the timer stays queued, the
// host is held for new work, and the result does not claim the host
// unchanged. When the kept timer fires it writes the pre-state again, which
// the inline rollback already restored, so the files do not change. It
// exercises acceptance criterion 50 of the engine transaction spec in a
// container, unannotated for the same reason as the test above.
func TestRecheckFailWithLostTimerCancel(t *testing.T) {
	if os.Getenv(recheckContainerEnv) != "1" {
		t.Skipf("set %s=1 inside a disposable container (make test-recheck-rollback); these tests change /etc", recheckContainerEnv)
	}
	t.Run("shell/pam_module_configure/cancel-lost", func(t *testing.T) {
		var c recheckCase
		for _, rc := range recheckCases() {
			if rc.name == "pam_module_configure/module-not-loaded" {
				c = rc
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		resetFixture(t)
		c.setup(t)
		obs := filepath.Join(recheckObsDir, "cancel-lost")
		_ = os.MkdirAll(recheckObsDir, 0o755)
		_ = os.Remove(obs)
		r, err := rule.Parse(strings.NewReader(fmt.Sprintf(c.ruleYAML, obs)))
		if err != nil {
			t.Fatal(err)
		}
		before := snapshot(t, c.paths)
		host := "recheck-cancel-lost"
		dbPath := filepath.Join(t.TempDir(), "kensa.db")
		s, err := store.OpenSQLite(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		rs := &recordingShell{inner: local.New(), host: host}
		tr := lostCancelShell{rs}
		eng := engine.New(engine.WithStore(s), engine.WithRecoverLock(store.RecoverLockPath(dbPath)),
			engine.WithStorePath(dbPath), engine.WithDeadman(deadman.New(0, nil)))
		res, err := scan.New(eng, scan.WithHostID(host)).RemediateForTarget(ctx, tr, api.RemediationTarget{HostID: host}, []*api.Rule{r})
		if err != nil || len(res.Transactions) != 1 {
			t.Fatalf("remediate: %v %+v", err, res)
		}
		txr := res.Transactions[0]
		defer func() {
			// Leave the container clean for later cases.
			_ = exec.Command("sh", "-c", "for j in $(atq | cut -f1); do atrm $j; done; rm -f /var/lib/kensa/deadman/kensa-rollback-*.sh").Run()
		}()
		t.Logf("status=%s host_unchanged=%v error=%v", txr.Status, txr.HostUnchanged, txr.Error)
		t.Logf("lost commands: %v", rs.matching("LOST: "))

		if diff := diffSnapshots(before, snapshot(t, c.paths)); diff != "" {
			t.Errorf("inline rollback did not restore:\n%s", diff)
		}
		// The inline rollback was clean, but an unconfirmed timer leaves
		// quiescence unknown, which the engine reports as rollback_failed
		// (C-23: an unconfirmed timer is unsafe and unresolved).
		if txr.Status != api.StatusRollbackFailed {
			t.Errorf("status = %s, want rollback_failed", txr.Status)
		}
		if txr.HostUnchanged {
			t.Errorf("HostUnchanged = true while a timer may still fire (C-23)")
		}
		if txr.Error == nil {
			t.Errorf("no error reported for the unconfirmed cancel")
		}
		out, _ := exec.Command("atq").CombinedOutput()
		t.Logf("atq after run: %q", out)
		if strings.TrimSpace(string(out)) == "" {
			t.Errorf("want the unconfirmed timer kept queued, atq is empty")
		}
		keys := store.HostKeys{Names: []string{host}}
		un, err := s.UnfinishedOn(ctx, keys, uuid.Nil)
		t.Logf("unfinished on host: %+v err=%v", un, err)
		if err != nil || len(un) == 0 {
			t.Errorf("want the host held while the timer may fire, got %+v err=%v", un, err)
		}
		res2, err := s.LoadResolution(ctx, txr.TransactionID)
		t.Logf("resolution: %+v err=%v", res2, err)
		if err != nil || res2 == nil || res2.Resolved || !res2.QuiescenceUnknown || len(res2.Pending) != 1 || res2.Pending[0] != 0 || len(res2.DeadmanLegs) == 0 {
			t.Errorf("want an unresolved record, quiescence unknown, step 0 pending and the timer's leg, got %+v err=%v", res2, err)
		}
		// Positive control for the query noDeadmanLeft relies on: it sees
		// a kept timer.
		legs, err := s.RetainedDeadmen(ctx, keys, uuid.Nil)
		t.Logf("retained deadmen: %+v err=%v", legs, err)
		if err != nil || len(legs) == 0 {
			t.Errorf("want the kept timer in RetainedDeadmen, got %+v err=%v", legs, err)
		}

		// The kept timer fires: run its script as atd would.
		scripts, _ := filepath.Glob("/var/lib/kensa/deadman/kensa-rollback-" + txr.TransactionID.String() + ".sh")
		if len(scripts) != 1 {
			t.Fatalf("want the kept rollback script, found %v", scripts)
		}
		body, _ := os.ReadFile(scripts[0])
		t.Logf("kept rollback script:\n%s", body)
		if out, err := exec.Command("sh", scripts[0]).CombinedOutput(); err != nil {
			t.Errorf("kept script failed: %v %s", err, out)
		}
		if diff := diffSnapshots(before, snapshot(t, c.paths)); diff != "" {
			t.Errorf("the kept timer firing changed the restored host:\n%s", diff)
		}
	})
}
