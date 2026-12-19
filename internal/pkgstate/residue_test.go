package pkgstate_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/aptabsent"
	"github.com/Hanalyx/kensa/internal/handlers/aptpresent"
	"github.com/Hanalyx/kensa/internal/handlers/packageabsent"
	"github.com/Hanalyx/kensa/internal/handlers/packagepresent"
	"github.com/Hanalyx/kensa/internal/pkgstate"
	"github.com/Hanalyx/kensa/internal/pkgstate/pkgstatetest"
	"github.com/Hanalyx/kensa/internal/store"
)

// recording is a Model that keeps every answer it gave.
type recording struct {
	*pkgstatetest.Model
	mu  sync.Mutex
	out []string
}

func (r *recording) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	res, err := r.Model.Run(ctx, cmd)
	if res != nil {
		r.mu.Lock()
		r.out = append(r.out, res.Stdout, res.Stderr)
		r.mu.Unlock()
	}
	return res, err
}

type pkgRun struct {
	e     *engine.Engine
	s     *store.SQLite
	txn   *api.Transaction
	res   *api.TransactionResult
	model *recording
}

// runPackageStep runs one package step through the engine with validation
// forced to fail, so it rolls back.
func runPackageStep(t *testing.T, rpm, present bool, name string, installed map[string]string, setup func(m *pkgstatetest.Model)) *pkgRun {
	t.Helper()
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	var mech string
	var h api.Handler
	switch {
	case present && rpm:
		mech, h = "package_present", packagepresent.New()
	case present:
		mech, h = "apt_present", aptpresent.New()
	case rpm:
		mech, h = "package_absent", packageabsent.New()
	default:
		mech, h = "apt_absent", aptabsent.New()
	}
	reg := handler.NewRegistry()
	reg.Register(h)
	m := pkgstatetest.NewModel(t, rpm, installed)
	m.Requires, m.Recommends = map[string][]string{}, map[string][]string{}
	setup(m)
	r := &recording{Model: m}
	e := engine.New(engine.WithStore(s), engine.WithRegistry(reg), engine.WithForceValidateFail())
	txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: "pkg-" + mech, Transactional: true, StartedAt: time.Now().UTC(),
		Steps: []api.Step{{Index: 0, Mechanism: mech, Params: api.Params{"name": name}}}}
	res, err := e.Run(ctx, r, txn, false)
	if err != nil {
		t.Fatal(err)
	}
	return &pkgRun{e: e, s: s, txn: txn, res: res, model: r}
}

// rollbackAgain runs the manual rollback of the run's transaction.
func (p *pkgRun) rollbackAgain(t *testing.T) *api.RollbackResult {
	t.Helper()
	ctx := context.Background()
	rec, err := p.s.Get(ctx, p.txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.e.RollbackTransaction(ctx, p.model, rec)
	if err != nil {
		t.Fatalf("manual rollback: %v", err)
	}
	return res
}

func (p *pkgRun) rollbackDetail(t *testing.T) string {
	t.Helper()
	if len(p.res.RollbackResults) != 1 {
		t.Fatalf("rollbacks %+v; steps %+v", p.res.RollbackResults, p.res.Steps)
	}
	return p.res.RollbackResults[0].Detail
}

// aideAccounts is what aide's scripts are made to do here: add the user
// and group aide, make aide a member of the existing group mail, and give
// it a subordinate ID range.
func aideAccounts(etc map[string]string) {
	etc["passwd"] += "aide:x:990:985:AIDE:/var/lib/aide:/sbin/nologin\n"
	etc["group"] = strings.Replace(etc["group"], "mail:x:12:\n", "mail:x:12:aide\n", 1) + "aide:x:985:\n"
	etc["shadow"] += "aide:!!:19000::::::\n"
	etc["gshadow"] = strings.Replace(etc["gshadow"], "mail:::\n", "mail:::aide\n", 1) + "aide:!::\n"
	etc["subuid"] += "aide:100000:65536\n"
}

func wantInOrder(t *testing.T, detail string, parts ...string) {
	t.Helper()
	at := 0
	for _, p := range parts {
		i := strings.Index(detail[at:], p)
		if i < 0 {
			t.Fatalf("detail lacks %q after offset %d:\n%s", p, at, detail)
		}
		at += i + len(p)
	}
}

// An install whose scripts add accounts is not restored by removing its
// packages: the rollback fails, naming the accounts with the commands that
// clear them and the rollback to run after; once they are cleared, that
// rollback finds the host as captured.
//
// @spec handler-package-present
// @ac AC-16
func TestPresentRollbackNamesTheAccountsItsScriptsLeft(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-16")
	for _, rpm := range []bool{true, false} {
		kind := "rpm"
		adds := []string{inAide, libdep}
		if !rpm {
			kind, adds = "apt", []string{aideDpk, depDpk}
		}
		t.Run("handler-package-present/AC-16/"+kind+": the scripts add a user, a group and a membership", func(t *testing.T) {
			run := runPackageStep(t, rpm, true, "aide", nil, func(m *pkgstatetest.Model) {
				m.Adds["aide"] = adds
				m.Scripts = map[string]func(map[string]string){"aide": aideAccounts}
				m.Files = map[string][]string{"aide": {"/usr/sbin/aide"}}
			})
			if run.res.Status != api.StatusRollbackFailed || run.res.HostUnchanged {
				t.Fatalf("status %s unchanged %v; rollbacks %+v", run.res.Status, run.res.HostUnchanged, run.res.RollbackResults)
			}
			d := run.rollbackDetail(t)
			if run.res.RollbackResults[0].Success {
				t.Fatalf("the rollback succeeded: %s", d)
			}
			wantInOrder(t, d, "removed 2 package(s) the install added", "group aide", "member aide of group mail", "user aide",
				"gpasswd -d 'aide' 'mail'", "userdel 'aide'", "if getent group 'aide' >/dev/null; then groupdel 'aide'; fi",
				"kensa rollback --host web1 --txn "+run.txn.ID.String())
			if strings.Contains(d, handler.RollbackAgain) {
				t.Fatalf("the token was not replaced: %s", d)
			}
			// Another program may have made any account change since the
			// remediation: every command follows the advice to check.
			wantInOrder(t, d, "Accounts added or changed since the remediation: ",
				"The package's scripts may or may not have made them: check each before you run anything.",
				"For each one the install added, these remove it, as root: gpasswd -d")
			if strings.Contains(d, "To clear it") || strings.Index(d, "userdel") < strings.Index(d, "check each before you run anything") {
				t.Fatalf("a command is given as a bare instruction: %s", d)
			}
			for _, k := range []string{"aide:amd64", "libdep:amd64", inAide, libdep} {
				if v, ok := run.model.Snapshot()[k]; ok && (rpm || v[1] != 'c') {
					t.Errorf("%s still installed (%s)", k, v)
				}
			}

			run.model.Etc = pkgstatetest.DefaultEtc()
			marker := len(run.model.Runs())
			again := run.rollbackAgain(t)
			if !again.Success {
				t.Fatalf("the rollback after clearing failed: %+v", again)
			}
			for _, cmd := range run.model.Runs()[marker:] {
				if strings.Contains(cmd, "rpm -e") || strings.Contains(cmd, "remove -y") || strings.Contains(cmd, "dpkg --purge") {
					t.Errorf("the rollback after clearing sent %q", cmd)
				}
			}
		})
	}
}

// A path the removed packages owned that is still on disk, owned by no
// package, fails the rollback; a listing that fails does too; a rollback
// run again lists the paths from the archives.
//
// @spec handler-package-present
// @ac AC-17
func TestPresentRollbackNamesThePathsLeft(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-17")
	for _, rpm := range []bool{true, false} {
		kind := "rpm"
		adds := []string{inAide}
		archive := "dnf -q repoquery -l '" + inAide + "'"
		if !rpm {
			kind, adds, archive = "apt", []string{aideDpk}, "apt-get -qq download 'aide=0.18.6-2build2'"
		}
		files := func(m *pkgstatetest.Model) {
			m.Adds["aide"] = adds
			m.Files = map[string][]string{"aide": {"/etc/aide.conf", "/var/lib/aide"}}
			m.Leaves = map[string]pkgstatetest.Leftover{"/var/lib/aide": {Dir: true, Contents: []string{"/var/lib/aide/aide.db.gz"}}}
		}
		t.Run("handler-package-present/AC-17/"+kind+": a directory is left", func(t *testing.T) {
			run := runPackageStep(t, rpm, true, "aide", nil, files)
			d := run.rollbackDetail(t)
			if run.res.Status != api.StatusRollbackFailed || run.res.RollbackResults[0].Success {
				t.Fatalf("status %s: %s", run.res.Status, d)
			}
			wantInOrder(t, d, "/var/lib/aide (holding /var/lib/aide/aide.db.gz)", "rmdir -- '/var/lib/aide'", "kensa rollback --host web1 --txn ")
			if strings.Contains(d, "/etc/aide.conf") {
				t.Errorf("a removed file is named: %s", d)
			}
			marker := len(run.model.Runs())
			again := run.rollbackAgain(t)
			if again.Success || !strings.Contains(again.Detail, "/var/lib/aide (holding") {
				t.Errorf("the rollback run again: %+v", again)
			}
			listed := false
			for _, cmd := range run.model.Runs()[marker:] {
				listed = listed || strings.Contains(cmd, archive)
			}
			if !listed {
				t.Errorf("the rollback run again did not list the archive with %q: %q", archive, run.model.Runs()[marker:])
			}
		})
		t.Run("handler-package-present/AC-17/"+kind+": an edited configuration file is saved by the removal", func(t *testing.T) {
			saved := ".rpmsave"
			if !rpm {
				saved = ".dpkg-old"
			}
			run := runPackageStep(t, rpm, true, "aide", nil, func(m *pkgstatetest.Model) {
				m.Adds["aide"] = adds
				m.Files = map[string][]string{"aide": {"/etc/aide.conf", "/usr/sbin/aide"}}
				m.Saves = map[string]string{"/etc/aide.conf": saved}
			})
			d := run.rollbackDetail(t)
			if run.res.Status != api.StatusRollbackFailed || run.res.RollbackResults[0].Success {
				t.Fatalf("status %s: %s", run.res.Status, d)
			}
			wantInOrder(t, d, "The removal saved configuration files that differed from the package: /etc/aide.conf"+saved+".",
				"keep what you need, then remove them.", "Then run kensa rollback --host web1 --txn ")
			if strings.Contains(d, "Paths the removed packages owned") {
				t.Errorf("a removed file is named as left: %s", d)
			}
		})
		t.Run("handler-package-present/AC-17/"+kind+": a directory left inside another", func(t *testing.T) {
			run := runPackageStep(t, rpm, true, "aide", nil, func(m *pkgstatetest.Model) {
				m.Adds["aide"] = adds
				m.Files = map[string][]string{"aide": {"/etc/aide", "/etc/aide/rules.d"}}
				m.Leaves = map[string]pkgstatetest.Leftover{
					"/etc/aide":         {Dir: true, Contents: []string{"/etc/aide/rules.d"}},
					"/etc/aide/rules.d": {Dir: true},
				}
			})
			d := run.rollbackDetail(t)
			if strings.Contains(d, "(holding") || strings.Contains(d, "first remove") {
				t.Errorf("a directory left inside another is named as its contents: %s", d)
			}
			wantInOrder(t, d, "/etc/aide; /etc/aide/rules.d.", "rmdir -- '/etc/aide/rules.d'; rmdir -- '/etc/aide'.")
		})
		t.Run("handler-package-present/AC-17/"+kind+": a package owning thousands of paths", func(t *testing.T) {
			var many []string
			for i := 0; i < 4000; i++ {
				many = append(many, fmt.Sprintf("/usr/share/aide/a-rather-long-directory-name/file-%05d.txt", i))
			}
			run := runPackageStep(t, rpm, true, "aide", nil, func(m *pkgstatetest.Model) {
				m.Adds["aide"] = adds
				m.Files = map[string][]string{"aide": append(many, "/var/lib/aide")}
				m.Leaves = map[string]pkgstatetest.Leftover{"/var/lib/aide": {Dir: true}}
			})
			d := run.rollbackDetail(t)
			if !strings.Contains(d, "rmdir -- '/var/lib/aide'") {
				t.Fatalf("the path in the last batch is not named: %.600s", d)
			}
			checks := 0
			for _, cmd := range run.model.Runs() {
				if strings.Contains(cmd, "kensa-left-exit") {
					checks++
					if len(cmd) > 64<<10 {
						t.Errorf("one check is %d bytes", len(cmd))
					}
				}
			}
			if checks < 2 {
				t.Errorf("%d checks for 4000 paths", checks)
			}
		})
		for _, c := range []struct {
			name       string
			breakModel func(m *pkgstatetest.Model)
			want       string
		}{
			{"no repository offers the build any more", func(m *pkgstatetest.Model) { m.Unoffered = map[string]bool{"aide": true} }, "the repositories no longer offer"},
			{"the archives list no file", func(m *pkgstatetest.Model) { m.ArchiveNoFiles = true }, "the packages' archives listed no files"},
		} {
			t.Run("handler-package-present/AC-17/"+kind+": run again when "+c.name, func(t *testing.T) {
				run := runPackageStep(t, rpm, true, "aide", nil, files)
				if run.res.Status != api.StatusRollbackFailed {
					t.Fatalf("status %s", run.res.Status)
				}
				c.breakModel(run.model.Model)
				again := run.rollbackAgain(t)
				if again.Success {
					t.Fatalf("the rollback run again succeeded with /var/lib/aide still on disk: %+v", again)
				}
				if !strings.Contains(again.Detail, c.want) {
					t.Errorf("the rollback does not say %q: %s", c.want, again.Detail)
				}
			})
		}
		t.Run("handler-package-present/AC-17/"+kind+": the listing fails", func(t *testing.T) {
			run := runPackageStep(t, rpm, true, "aide", nil, func(m *pkgstatetest.Model) {
				files(m)
				m.ListFail = true
			})
			d := run.rollbackDetail(t)
			if run.res.Status != api.StatusRollbackFailed || run.res.RollbackResults[0].Success ||
				!strings.Contains(d, "could not be listed") || !strings.Contains(d, "removed 1 package(s) the install added") {
				t.Fatalf("status %s: %s", run.res.Status, d)
			}
		})
	}
}

// A removal whose reinstall's scripts add an account is not restored.
//
// @spec handler-package-absent
// @ac AC-13
func TestAbsentRollbackNamesTheAccountsTheReinstallAdded(t *testing.T) {
	t.Log("// @spec handler-package-absent\n// @ac AC-13")
	const bind = "bind-32:9.16.50-12.el9_9.1.x86_64"
	named := func(etc map[string]string) {
		etc["group"] += "named:x:25:\n"
		etc["gshadow"] += "named:!::\n"
	}
	for _, rpm := range []bool{true, false} {
		kind, name, installed := "rpm", "bind", map[string]string{bind: "1700000001"}
		if !rpm {
			kind, name, installed = "apt", "avahi-daemon", map[string]string{"avahi-daemon:amd64": "ii " + avahiV}
		}
		t.Run("handler-package-absent/AC-13/"+kind+": the reinstall adds a group", func(t *testing.T) {
			run := runPackageStep(t, rpm, false, name, installed, func(m *pkgstatetest.Model) {
				m.Scripts = map[string]func(map[string]string){name: named}
			})
			d := run.rollbackDetail(t)
			if run.res.Status != api.StatusRollbackFailed || run.res.HostUnchanged || run.res.RollbackResults[0].Success {
				t.Fatalf("status %s unchanged %v: %s", run.res.Status, run.res.HostUnchanged, d)
			}
			wantInOrder(t, d, "reinstalled", "group named", "if getent group 'named' >/dev/null; then groupdel 'named'; fi",
				"kensa rollback --host web1 --txn "+run.txn.ID.String())
		})
		t.Run("handler-package-absent/AC-13/"+kind+": no script", func(t *testing.T) {
			run := runPackageStep(t, rpm, false, name, installed, func(*pkgstatetest.Model) {})
			if run.res.Status != api.StatusRolledBack || !run.res.HostUnchanged {
				t.Fatalf("status %s: %+v", run.res.Status, run.res.RollbackResults)
			}
		})
	}
}

// markedEtc holds a field value no account record may carry, in every field
// Kensa must not take off the host.
func markedEtc() map[string]string {
	return map[string]string{
		"passwd":  "root:x:0:0:root:/root:/bin/bash\nsvc:x:54321:54322:GECOSMARK:/home/HOMEMARK:/bin/SHELLMARK\n",
		"group":   "root:x:0:\nsvcgrp:GPWMARK:54323:svc\n",
		"shadow":  "root:$6$SALTMARK$HASHMARK:19000:0:99999:7:::\nsvc:!!SHADOWMARK:19001:0:99999:7:::\n",
		"gshadow": "root:::\nsvcgrp:GSHADOWMARK:ADMINMARK:svc\n",
		"subuid":  "svc:200000:65536\n",
	}
}

var marks = []string{"54321", "54322", "54323", "GECOSMARK", "HOMEMARK", "SHELLMARK", "GPWMARK", "SALTMARK", "HASHMARK", "SHADOWMARK", "GSHADOWMARK", "ADMINMARK"}

func noMarks(t *testing.T, what, s string) {
	t.Helper()
	for _, m := range marks {
		if strings.Contains(s, m) {
			t.Errorf("%s carries %q:\n%.400s", what, m, s)
		}
	}
}

// The account query reads names and hashes only, and is read fail-closed.
//
// @spec handler-package-present
// @ac AC-18
func TestTheAccountQueryCarriesNoFieldValue(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-18")
	ctx := context.Background()
	t.Run("handler-package-present/AC-18/the query over marked files", func(t *testing.T) {
		sh := pkgstatetest.New(t, pkgstatetest.Host{Etc: markedEtc()})
		res, err := sh.Run(ctx, pkgstate.AccountsQuery)
		if err != nil {
			t.Fatal(err)
		}
		noMarks(t, "the query's output", res.Stdout+res.Stderr)
		got, err := pkgstate.ParseAccounts(res)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]string{"file:passwd": "present", "file:subgid": "missing", "member:svcgrp:svc": "present",
			"shadow:svc": "present", "gshadow:svcgrp": "present", "subuid:svc:200000:65536": "present"} {
			if got[k] != v {
				t.Errorf("%s = %q, want %q (all %v)", k, got[k], v, got)
			}
		}
		for _, k := range []string{"passwd:root", "passwd:svc", "group:root", "group:svcgrp"} {
			if len(got[k]) != 64 {
				t.Errorf("%s = %q, want a SHA-256", k, got[k])
			}
		}
		b, _ := json.Marshal(got)
		noMarks(t, "the parsed accounts", string(b))
		if !strings.Contains(pkgstate.AccountsQuery, "p=/etc/$f") {
			t.Error("the query does not read /etc")
		}
	})
	t.Run("handler-package-present/AC-18/a field change changes the hash, a gecos change does not", func(t *testing.T) {
		read := func(etc map[string]string) map[string]string {
			res, err := pkgstatetest.New(t, pkgstatetest.Host{Etc: etc}).Run(ctx, pkgstate.AccountsQuery)
			if err != nil {
				t.Fatal(err)
			}
			got, err := pkgstate.ParseAccounts(res)
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		base := read(markedEtc())
		shell := markedEtc()
		shell["passwd"] = strings.Replace(shell["passwd"], "/bin/SHELLMARK", "/bin/sh", 1)
		gecos := markedEtc()
		gecos["passwd"] = strings.Replace(gecos["passwd"], "GECOSMARK", "other", 1)
		if read(shell)["passwd:svc"] == base["passwd:svc"] || read(gecos)["passwd:svc"] != base["passwd:svc"] {
			t.Error("the passwd hash does not cover exactly uid:gid:home:shell")
		}
	})
	t.Run("handler-package-present/AC-18/incomplete answers", func(t *testing.T) {
		h := strings.Repeat("a", 64)
		for _, out := range []string{
			"kensa-acct passwd root " + h,
			"kensa-acct passwd root " + h + "\nkensa-acct-exit 1",
			"kensa-acct-exit 1",
			"stray\nkensa-acct-exit 0",
			"kensa-acct passwd root abc\nkensa-acct-exit 0",
			"kensa-acct passwd ro:ot " + h + "\nkensa-acct-exit 0",
			"kensa-acct group root " + h + " a,,b\nkensa-acct-exit 0",
			"kensa-acct subuid root:1\nkensa-acct-exit 0",
			"kensa-acct motd x\nkensa-acct-exit 0",
			"kensa-acct-missing motd\nkensa-acct-exit 0",
		} {
			if _, err := pkgstate.ParseAccounts(&api.CommandResult{Stdout: out}); !errors.Is(err, api.ErrCaptureIncomplete) {
				t.Errorf("%q: err %v, want api.ErrCaptureIncomplete", out, err)
			}
		}
	})
	t.Run("handler-package-present/AC-18/through the engine", func(t *testing.T) {
		etc := markedEtc()
		run := runPackageStep(t, true, true, "aide", nil, func(m *pkgstatetest.Model) {
			m.Etc = etc
			m.Adds["aide"] = []string{inAide}
			m.Scripts = map[string]func(map[string]string){"aide": func(e map[string]string) {
				aideAccounts(e)
				e["passwd"] = strings.Replace(e["passwd"], "/bin/SHELLMARK", "/bin/sh", 1)
				e["shadow"] = strings.Replace(e["shadow"], "SHADOWMARK", "x", 1)
			}}
		})
		d := run.rollbackDetail(t)
		if !strings.Contains(d, "changed user svc (restore by hand)") {
			t.Errorf("the changed user is not named: %s", d)
		}
		noMarks(t, "the rollback detail", d)
		b, _ := json.Marshal(run.res)
		noMarks(t, "the result", string(b))
		rec, err := run.s.Get(context.Background(), run.txn.ID)
		if err != nil {
			t.Fatal(err)
		}
		b, _ = json.Marshal(rec)
		noMarks(t, "the record", string(b))
		pres, err := run.s.LoadPreStates(context.Background(), run.txn.ID)
		if err != nil {
			t.Fatal(err)
		}
		b, _ = json.Marshal(pres)
		noMarks(t, "the pre-states", string(b))
		if !strings.Contains(string(b), `"accounts"`) {
			t.Error("the pre-state holds no accounts")
		}
		noMarks(t, "the transport output", strings.Join(run.model.out, "\n"))
	})
}

// A pre-state captured before accounts were recorded is restored as before.
//
// @spec handler-package-present
// @ac AC-19
func TestAPreStateWithoutAccountsIsComparedAsBefore(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-19")
	pre := &api.PreState{Data: map[string]interface{}{
		"name": "aide", "pkg_installed": false, "prior_version": "",
		"installed_set": []interface{}{"rpm-0:4.16.1.3-39.el9.x86_64"},
		"install_plan":  []interface{}{inAide},
	}}
	m := pkgstatetest.NewModel(t, true, map[string]string{inAide: "1800000001"})
	m.Scripts = map[string]func(map[string]string){"aide": aideAccounts}
	res, err := packagepresent.New().Rollback(context.Background(), m, pre)
	if err != nil || !res.Success {
		t.Fatalf("rollback: %v %+v", err, res)
	}
	for _, cmd := range m.Runs() {
		if strings.Contains(cmd, "kensa-acct") {
			t.Errorf("the rollback read the account files: %q", cmd)
		}
	}
}

// The package read-back leaves accounts out only for a pre-state without
// them, and the engine names the transaction in place of the token.
//
// @spec engine-transaction
// @ac AC-78
func TestPackageReadBackAndRollbackAgain(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-78")
	t.Run("engine-transaction/AC-78/the equivalences", func(t *testing.T) {
		acct := map[string]interface{}{"passwd:root": "h1"}
		changed := map[string]interface{}{"passwd:root": "h1", "passwd:aide": "h2"}
		for _, eq := range []handler.RestorationEquivalence{pkgstate.ComparableInstall, pkgstate.ComparableRemoval} {
			old := map[string]interface{}{"installed_set": []interface{}{"a"}, "install_plan": []interface{}{"x"}, "reinstall_plan": []interface{}{"y"}}
			post := map[string]interface{}{"installed_set": []interface{}{"a"}, "install_plan": []interface{}{"z"}, "accounts": changed}
			p, q := eq(old, post, "")
			pj, _ := json.Marshal(p)
			qj, _ := json.Marshal(q)
			if string(pj) != string(qj) {
				t.Errorf("a pre-state without accounts: %s != %s", pj, qj)
			}
			withAcct := map[string]interface{}{"installed_set": []interface{}{"a"}, "accounts": acct}
			p, q = eq(withAcct, post, "")
			pj, _ = json.Marshal(p)
			qj, _ = json.Marshal(q)
			if string(pj) == string(qj) {
				t.Errorf("a changed account compared equal: %s", pj)
			}
		}
	})
	t.Run("engine-transaction/AC-78/inline and manual", func(t *testing.T) {
		run := runPackageStep(t, true, true, "aide", nil, func(m *pkgstatetest.Model) {
			m.Adds["aide"] = []string{inAide}
			m.Scripts = map[string]func(map[string]string){"aide": aideAccounts}
		})
		want := "kensa rollback --host web1 --txn " + run.txn.ID.String() + ", with the --user, --key and --sudo flags you use to reach it"
		if d := run.rollbackDetail(t); !strings.Contains(d, want) || strings.Contains(d, handler.RollbackAgain) {
			t.Errorf("inline: %s", d)
		}
		again := run.rollbackAgain(t)
		rec, err := run.s.Get(context.Background(), run.txn.ID)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(append([]any{again}, rec))
		if !strings.Contains(string(b), "--txn "+run.txn.ID.String()) || strings.Contains(string(b), "kensa-rollback-again") {
			t.Errorf("manual: %s", b)
		}
	})
}
