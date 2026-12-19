package pkgstate_test

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/aptpresent"
	"github.com/Hanalyx/kensa/internal/handlers/packagepresent"
	"github.com/Hanalyx/kensa/internal/pkgstate"
	"github.com/Hanalyx/kensa/internal/pkgstate/pkgstatetest"
	"github.com/Hanalyx/kensa/internal/store"
)

// Answers measured on Rocky 8.10 (dnf 4.7.0), Rocky 10.2 (dnf 4.20.0) and
// Ubuntu 24.04, cut to the lines that matter.
const (
	el8HttpdPlan = "kensa-plan-install apr-0:1.6.3-12.el8.x86_64\n" +
		"kensa-plan-install apr-util-0:1.6.1-9.el8_10.1.x86_64\n" +
		"kensa-plan-install httpd-0:2.4.37-65.module+el8.10.0+40532+8cc3a30c.14.x86_64\n" +
		"kensa-plan-exit 0"
	el10VimPlan = "kensa-plan-install vim-common-2:9.1.083-26.el10_3.x86_64\n" +
		"kensa-plan-install vim-enhanced-2:9.1.083-26.el10_3.x86_64\n" +
		"kensa-plan-install vim-minimal-2:9.1.083-26.el10_3.x86_64\n" +
		"kensa-plan-remove vim-minimal-2:9.1.083-9.el10_2.2.x86_64\n" +
		"kensa-plan-exit 0"
	el8NoMatch = "kensa-plan-error PackageNotFoundError: No match for argument: nosuchpkg\nkensa-plan-exit 3"
	u24Nginx   = "Reading package lists...\nBuilding dependency tree...\nReading state information...\n" +
		"The following NEW packages will be installed:\n  nginx nginx-common\n" +
		"0 upgraded, 2 newly installed, 0 to remove and 225 not upgraded.\n" +
		"Inst nginx-common (1.24.0-2ubuntu7.23 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [all])\n" +
		"Inst nginx (1.24.0-2ubuntu7.23 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n" +
		"Conf nginx-common (1.24.0-2ubuntu7.23 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [all])\n" +
		"Conf nginx (1.24.0-2ubuntu7.23 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n" +
		"kensa-plan-exit 0"
)

// The install plan, and the package lists around it, are read fail-closed:
// only a complete, well-formed answer is a plan, and an install that would
// also remove, replace or upgrade an installed package has none.
//
// @spec handler-package-present
// @ac AC-13
func TestTheInstallPlanIsReadFailClosed(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-13")
	rpmCases := []struct {
		name, name2, out string
		want             []string
		reason           string
	}{
		{"httpd with its dependencies", "httpd", el8HttpdPlan, []string{"apr-0:1.6.3-12.el8.x86_64", "apr-util-0:1.6.1-9.el8_10.1.x86_64", "httpd-0:2.4.37-65.module+el8.10.0+40532+8cc3a30c.14.x86_64"}, ""},
		{"an upgrade of an installed package", "vim-enhanced", el10VimPlan, nil, "would also remove or replace installed packages: vim-minimal-2:9.1.083-9.el10_2.2.x86_64"},
		{"no such package", "nosuchpkg", el8NoMatch, nil, "failed (exit 3): kensa-plan-error PackageNotFoundError"},
		{"python missing", "httpd", "kensa-plan-exit 127", nil, "failed (exit 127)"},
		{"no exit marker", "httpd", "kensa-plan-install httpd-0:1-1.x86_64", nil, "did not complete"},
		{"a stray line", "httpd", "Last metadata expiration check\n" + el8HttpdPlan, nil, "printed"},
		{"a malformed identity", "httpd", "kensa-plan-install httpd-1-1.x86_64\nkensa-plan-exit 0", nil, "printed"},
		{"the target missing", "zsh", el8HttpdPlan, nil, "does not install zsh"},
		{"nothing to install", "httpd", "kensa-plan-exit 0", nil, "does not install httpd"},
	}
	for _, c := range rpmCases {
		t.Run("handler-package-present/AC-13/rpm "+c.name, func(t *testing.T) {
			plan, reason := pkgstate.ParseRPMInstallPlan(c.name2, &api.CommandResult{Stdout: c.out})
			if c.reason == "" && (reason != "" || !reflect.DeepEqual([]string(plan), c.want)) {
				t.Fatalf("plan %q reason %q, want %q", plan, reason, c.want)
			}
			if c.reason != "" && (plan != nil || !strings.Contains(reason, c.reason)) {
				t.Fatalf("plan %q reason %q, want a reason containing %q", plan, reason, c.reason)
			}
		})
	}
	aptCases := []struct {
		name, name2, out, stderr string
		want                     []string
		reason                   string
	}{
		{"nginx with nginx-common", "nginx", u24Nginx, "", []string{"nginx-common:all 1.24.0-2ubuntu7.23", "nginx:amd64 1.24.0-2ubuntu7.23"}, ""},
		{"no such package", "nosuchpkg", "Reading package lists...\nkensa-plan-exit 100", "E: Unable to locate package nosuchpkg", nil, "exit 100): E: Unable to locate package"},
		{"an upgrade", "nginx", strings.Replace(u24Nginx, "Inst nginx-common (", "Inst nginx-common [1.24.0-2ubuntu7.5] (", 1), "", nil, "upgrades nginx-common"},
		{"a removal", "nginx", strings.Replace(u24Nginx, "kensa-plan-exit 0", "Remv apache2-bin [2.4.58]\nkensa-plan-exit 0", 1), "", nil, "removes apache2-bin"},
		{"an install not configured", "nginx", strings.Replace(u24Nginx, "Conf nginx-common", "Conf nginx-commonx", 1), "", nil, "does not configure"},
		{"a malformed Inst line", "nginx", strings.Replace(u24Nginx, " [all])\nInst nginx (", ")\nInst nginx (", 1), "", nil, "printed"},
		{"the target missing", "tree", u24Nginx, "", nil, "does not install tree"},
		{"no exit marker", "nginx", strings.TrimSuffix(u24Nginx, "\nkensa-plan-exit 0"), "", nil, "could not plan"},
	}
	for _, c := range aptCases {
		t.Run("handler-package-present/AC-13/apt "+c.name, func(t *testing.T) {
			plan, reason := pkgstate.ParseDpkgInstallPlan(c.name2, &api.CommandResult{Stdout: c.out, Stderr: c.stderr})
			if c.reason == "" && (reason != "" || !reflect.DeepEqual([]string(plan), c.want)) {
				t.Fatalf("plan %q reason %q, want %q", plan, reason, c.want)
			}
			if c.reason != "" && (plan != nil || !strings.Contains(reason, c.reason)) {
				t.Fatalf("plan %q reason %q, want a reason containing %q", plan, reason, c.reason)
			}
		})
	}
	t.Run("handler-package-present/AC-13/package lists", func(t *testing.T) {
		for _, out := range []string{"", "kensa-set-exit 0", "1797656241 apr-0:1.6.3-12.el8.x86_64\nkensa-set-exit 1", "1797656241 apr-1.6.3-12.el8.x86_64\nkensa-set-exit 0",
			"1 a-0:1-1.x\n1 a-0:1-1.x\nkensa-set-exit 0", "1797656241 apr-0:1.6.3-12.el8.x86_64\nkensa-set-exit 0\nmore"} {
			if _, err := pkgstate.ParseRPMSet(&api.CommandResult{Stdout: out}); err == nil {
				t.Errorf("rpm list %q read as complete", out)
			}
		}
		if s, err := pkgstate.ParseRPMSet(&api.CommandResult{Stdout: "1797656241 gpg-pubkey-0:6d745a60-60287f36.(none)\n1716905272 zlib-0:1.2.11-26.el8.x86_64\nkensa-set-exit 0"}); err != nil || len(s.Entries) != 2 {
			t.Errorf("measured rpm list: %+v %v", s, err)
		}
		for _, out := range []string{"kensa-set-exit 0", "ii |adduser:all|3.137ubuntu1\nkensa-set-exit 2", "ii |adduser|3.137ubuntu1\nkensa-set-exit 0", "un |gone:amd64|\nkensa-set-exit 0"} {
			if _, err := pkgstate.ParseDpkgSet(&api.CommandResult{Stdout: out}); err == nil {
				t.Errorf("dpkg list %q read as complete", out)
			}
		}
		s, err := pkgstate.ParseDpkgSet(&api.CommandResult{Stdout: "ii |adduser:all|3.137ubuntu1\nrc |nginx-common:all|1.24.0-2ubuntu7.23\nun |gone:amd64|\nkensa-set-exit 0"})
		if err != nil || !reflect.DeepEqual(s.Entries, map[string]string{"adduser:all": "ii 3.137ubuntu1", "nginx-common:all": "rc 1.24.0-2ubuntu7.23"}) {
			t.Errorf("measured dpkg list: %+v %v", s, err)
		}
	})
}

// The dnf plan resolves and never runs a transaction or downloads.
//
// @spec handler-package-present
// @ac AC-13
func TestTheInstallPlanOnlyResolves(t *testing.T) {
	t.Run("handler-package-present/AC-13/the dnf plan runs no transaction", func(t *testing.T) {
		cmd, err := pkgstate.RPMInstallPlan("httpd")
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range []string{"do_transaction", "download", "remove(", "upgrade", "history"} {
			if strings.Contains(cmd, w) {
				t.Errorf("the plan command holds %q", w)
			}
		}
		if _, err := pkgstate.RPMInstallPlan("http'd"); err == nil {
			t.Error("a quote in the name was accepted")
		}
		if _, err := pkgstate.DpkgInstallPlan("-o"); err == nil {
			t.Error("an option as the name was accepted")
		}
	})
}

const (
	inAide  = "aide-0:0.16-14.el9.x86_64"
	libdep  = "libdep-0:1.0-1.el9.x86_64"
	libpre  = "libpre-0:2.0-1.el9.x86_64"
	gpgKey  = "gpg-pubkey-0:6d745a60-60287f36.(none)"
	stray   = "stray-0:1.0-1.el9.x86_64"
	aideDpk = "aide:amd64 0.18.6-2build2"
	depDpk  = "libdep:amd64 1.0-1"
	preDpk  = "libpre:all 2.0-1"
)

// Through the engine, a package_present or apt_present step on a host
// without the package installs it with its dependencies, and its rollback
// removes exactly what the install added: a dependency installed before
// stays, a dependency the install added goes, and the read-back of the
// whole package database must match. An install that cannot be planned,
// or would replace an installed package, is refused before any change.
// A rollback that leaves an added package behind ends rollback_failed. An
// install whose package database changed between capture and apply is
// refused before installing; the engine's confirming read-back sees the
// change, so it reports rollback_failed with the host changed. An
// install that added more than its plan fails its step, naming the
// difference; the engine does not roll back a failed step of a handler
// without the failed-Apply qualification, so it ends rollback_failed with
// the host held.
//
// @spec handler-package-present
// @ac AC-12
func TestPresentRollbackRemovesExactlyWhatItsInstallAdded(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-12")
	type outcome struct {
		status    api.TransactionStatus
		unchanged bool
	}
	rolledBack := outcome{api.StatusRolledBack, true}
	failed := outcome{api.StatusRollbackFailed, false}
	refused := outcome{api.StatusRefused, true}
	// changedSinceCapture is a refusal whose confirming read-back finds the
	// change another program made: the engine reports the host changed.
	changedSinceCapture := outcome{api.StatusRollbackFailed, false}
	cases := []struct {
		name  string
		rpm   bool
		setup func(m *pkgstatetest.Model)
		want  outcome
		// gone lists packages that must not be installed after; kept, ones
		// that must be.
		gone, kept []string
	}{
		{"rpm: the install adds a dependency", true, func(m *pkgstatetest.Model) {
			m.Adds["aide"] = []string{inAide, libdep}
		}, rolledBack, []string{inAide, libdep}, nil},
		{"rpm: a dependency installed before stays", true, func(m *pkgstatetest.Model) {
			m.Installed[libpre] = "1600000000"
			m.Adds["aide"] = []string{inAide, libdep, libpre}
		}, rolledBack, []string{inAide, libdep}, []string{libpre}},
		{"rpm: a signing key imported with the install goes", true, func(m *pkgstatetest.Model) {
			m.Adds["aide"] = []string{inAide, libdep}
			m.Keys = []string{gpgKey}
		}, rolledBack, []string{inAide, libdep, gpgKey}, nil},
		{"rpm: a signing key rpm 4.14 imported seconds before the install goes", true, func(m *pkgstatetest.Model) {
			m.Adds["aide"] = []string{inAide, libdep}
			m.Keys = []string{gpgKey}
			m.KeysEarlier = 3
		}, rolledBack, []string{inAide, libdep, gpgKey}, nil},
		{"rpm: a new key no added package was signed by stays", true, func(m *pkgstatetest.Model) {
			m.Adds["aide"] = []string{inAide, libdep}
			m.Keys = []string{gpgKey}
			m.Signer[inAide], m.Signer[libdep] = "702d426d350d275d", "702d426d350d275d"
		}, failed, nil, []string{gpgKey, inAide, libdep}},
		{"rpm: an added package's signature cannot be read", true, func(m *pkgstatetest.Model) {
			m.Adds["aide"] = []string{inAide, libdep}
			m.Keys = []string{gpgKey}
			m.Unsigned[libdep] = true
		}, failed, nil, []string{gpgKey, inAide, libdep}},
		{"rpm: the database changed between capture and apply", true, func(m *pkgstatetest.Model) {
			m.Adds["aide"] = []string{inAide}
			m.AfterPlan = func(m *pkgstatetest.Model) { m.Installed[gpgKey] = "1700000005" }
		}, changedSinceCapture, []string{inAide}, []string{gpgKey}},
		{"rpm: the plan cannot be made", true, func(m *pkgstatetest.Model) {
			m.Adds["aide"] = []string{inAide}
			m.PlanError = "RepoError: Failed to download metadata for repo"
		}, refused, []string{inAide}, nil},
		{"rpm: the install would replace an installed package", true, func(m *pkgstatetest.Model) {
			m.Adds["aide"] = []string{inAide}
			m.Replaces = []string{libpre}
		}, refused, []string{inAide}, nil},
		{"rpm: the rollback leaves a dependency", true, func(m *pkgstatetest.Model) {
			m.Adds["aide"] = []string{inAide, libdep}
			m.Stuck[libdep] = true
		}, failed, []string{inAide}, []string{libdep}},
		{"rpm: the install adds more than its plan", true, func(m *pkgstatetest.Model) {
			m.Adds["aide"] = []string{inAide}
			m.Drift = []string{stray}
		}, failed, nil, []string{inAide, stray}},
		{"apt: the install adds a dependency", false, func(m *pkgstatetest.Model) {
			m.Adds["aide"] = []string{aideDpk, depDpk}
		}, rolledBack, []string{"aide:amd64", "libdep:amd64"}, nil},
		{"apt: a dependency installed before stays", false, func(m *pkgstatetest.Model) {
			m.Installed["libpre:all"] = "ii 2.0-1"
			m.Adds["aide"] = []string{aideDpk, depDpk, preDpk}
		}, rolledBack, []string{"aide:amd64", "libdep:amd64"}, []string{"libpre:all"}},
		{"apt: a dependency with configuration files left is removed, not purged", false, func(m *pkgstatetest.Model) {
			m.Installed["libdep:amd64"] = "rc 1.0-1"
			m.Adds["aide"] = []string{aideDpk, depDpk}
		}, rolledBack, []string{"aide:amd64"}, nil},
		{"apt: the plan cannot be made", false, func(m *pkgstatetest.Model) {
			m.Adds["aide"] = []string{aideDpk}
			m.PlanError = "Unable to locate package aide"
		}, refused, []string{"aide:amd64"}, nil},
		{"apt: the install would upgrade an installed package", false, func(m *pkgstatetest.Model) {
			m.Adds["aide"] = []string{aideDpk}
			m.Replaces = []string{"libpre"}
		}, refused, []string{"aide:amd64"}, nil},
		{"apt: the database changed between capture and apply", false, func(m *pkgstatetest.Model) {
			m.Adds["aide"] = []string{aideDpk}
			m.AfterPlan = func(m *pkgstatetest.Model) { m.Installed["libpre:all"] = "ii 2.0-1" }
		}, changedSinceCapture, []string{"aide:amd64"}, []string{"libpre:all"}},
		{"apt: the rollback leaves a dependency", false, func(m *pkgstatetest.Model) {
			m.Adds["aide"] = []string{aideDpk, depDpk}
			m.Stuck["libdep:amd64"] = true
		}, failed, nil, []string{"libdep:amd64"}},
	}
	for _, c := range cases {
		t.Run("handler-package-present/AC-12/"+c.name, func(t *testing.T) {
			ctx := context.Background()
			s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			mech, h := "package_present", api.Handler(packagepresent.New())
			if !c.rpm {
				mech, h = "apt_present", aptpresent.New()
			}
			reg := handler.NewRegistry()
			reg.Register(h)
			m := pkgstatetest.NewModel(t, c.rpm, nil)
			c.setup(m)
			before := m.Snapshot()
			e := engine.New(engine.WithStore(s), engine.WithRegistry(reg), engine.WithForceValidateFail())
			txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: "pkg-" + mech, Transactional: true, StartedAt: time.Now().UTC(),
				Steps: []api.Step{{Index: 0, Mechanism: mech, Params: api.Params{"name": "aide"}}}}
			res, err := e.Run(ctx, m, txn, false)
			if err != nil {
				t.Fatal(err)
			}
			if res.Status != c.want.status || res.HostUnchanged != c.want.unchanged {
				t.Fatalf("status %s unchanged %v, want %s %v; steps %+v rollbacks %+v; runs %q", res.Status, res.HostUnchanged, c.want.status, c.want.unchanged, res.Steps, res.RollbackResults, m.Runs())
			}
			after := m.Snapshot()
			for _, g := range c.gone {
				if v, ok := after[g]; ok && (c.rpm || v[1] != 'c') {
					t.Errorf("%s is installed after (%s)", g, v)
				}
			}
			for _, k := range c.kept {
				if _, ok := after[k]; !ok {
					t.Errorf("%s is gone after", k)
				}
			}
			if strings.Contains(c.name, "changed between capture and apply") {
				if !strings.Contains(res.Steps[0].Detail, "the package database changed since capture (new: ") || len(res.RollbackResults) != 0 {
					t.Errorf("detail %q rollbacks %+v", res.Steps[0].Detail, res.RollbackResults)
				}
				for _, cmd := range m.Runs() {
					if strings.Contains(cmd, "install -y") {
						t.Errorf("a refused step sent %q", cmd)
					}
				}
			}
			if c.want == refused {
				for _, cmd := range m.Runs() {
					if strings.Contains(cmd, "install -y") || strings.Contains(cmd, "rpm -e") || strings.Contains(cmd, "remove -y") {
						t.Errorf("a refused step sent %q", cmd)
					}
				}
				if !strings.Contains(res.Steps[0].Detail, "so a rollback could not restore it") {
					t.Errorf("refusal detail %q", res.Steps[0].Detail)
				}
			}
			if strings.Contains(c.name, "no added package was signed by") && !strings.Contains(res.Steps[0].Detail, "outside its plan: "+gpgKey) {
				t.Errorf("unattributed key detail %q", res.Steps[0].Detail)
			}
			if strings.Contains(c.name, "signature cannot be read") && !strings.Contains(res.Steps[0].Detail, "a key was imported, but the signature of "+libdep+" could not be read") {
				t.Errorf("unreadable signature detail %q", res.Steps[0].Detail)
			}
			if strings.Contains(c.name, "more than its plan") && !strings.Contains(res.Steps[0].Detail, "did not match its plan: added or changed packages outside its plan: "+stray) {
				t.Errorf("drift detail %q", res.Steps[0].Detail)
			}
			if c.want == rolledBack && !reflect.DeepEqual(before, after) {
				t.Errorf("the package database after the rollback differs:\nbefore %v\nafter  %v", before, after)
			}
		})
	}
}

// A plan that names a package the capture listed as installed, as a damaged
// or stale pre-state could, never makes the rollback remove that package.
//
// @spec handler-package-present
// @ac AC-12
func TestRollbackNeverRemovesACapturedPackage(t *testing.T) {
	t.Run("handler-package-present/AC-12/a captured package in the plan stays", func(t *testing.T) {
		rpmBefore := pkgstate.Set{RPM: true, Entries: map[string]string{libpre: ""}}
		rpmNow := pkgstate.Set{RPM: true, Entries: map[string]string{libpre: "1600000000", inAide: "1800000001"}}
		if got := pkgstate.RPMRollbackTargets(pkgstate.Plan{inAide, libpre}, rpmBefore, rpmNow, nil); !reflect.DeepEqual(got, []string{inAide}) {
			t.Errorf("rpm targets %q, want only %s", got, inAide)
		}
		debBefore := pkgstate.Set{Entries: map[string]string{"libpre:all": "ii 2.0-1", "libdep:amd64": "rc 1.0-1"}}
		debNow := pkgstate.Set{Entries: map[string]string{"libpre:all": "ii 2.0-1", "libdep:amd64": "ii 1.0-1", "aide:amd64": "ii 0.18.6-2build2"}}
		remove, purge := pkgstate.DpkgRollbackTargets(pkgstate.Plan{aideDpk, depDpk, preDpk}, debBefore, debNow)
		if !reflect.DeepEqual(remove, []string{"aide", "libdep"}) || !reflect.DeepEqual(purge, []string{"aide"}) {
			t.Errorf("apt remove %q purge %q, want remove aide and libdep, purge aide", remove, purge)
		}
	})
}

// The rollback removes a key new since capture only when a package the
// install added was signed by it, and attributes no key when a signature
// cannot be read: then it fails without a command.
//
// @spec handler-package-present
// @ac AC-14
func TestARollbackRemovesOnlyTheSignerKey(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-14")
	pre := &api.PreState{Data: map[string]interface{}{
		"name": "aide", "pkg_installed": false, "prior_version": "",
		"installed_set": []interface{}{"rpm-0:4.16.1.3-39.el9.x86_64"},
		"install_plan":  []interface{}{inAide, libdep},
	}}
	cases := []struct {
		name     string
		setup    func(m *pkgstatetest.Model)
		success  bool
		erase    string
		keyStays bool
	}{
		{"the signer's key goes", func(*pkgstatetest.Model) {}, true, "rpm -e 'aide-0.16-14.el9.x86_64' 'gpg-pubkey-6d745a60-60287f36' 'libdep-1.0-1.el9.x86_64'", false},
		{"a key that signed nothing the install added stays", func(m *pkgstatetest.Model) {
			m.Signer[inAide], m.Signer[libdep] = "702d426d350d275d", "702d426d350d275d"
		}, true, "rpm -e 'aide-0.16-14.el9.x86_64' 'libdep-1.0-1.el9.x86_64'", true},
		{"one signature unreadable: nothing removed", func(m *pkgstatetest.Model) { m.Unsigned[inAide] = true }, false, "", true},
		{"the signer's key imported after the install stays", func(m *pkgstatetest.Model) { m.Installed[gpgKey] = "1800000005" }, true, "rpm -e 'aide-0.16-14.el9.x86_64' 'libdep-1.0-1.el9.x86_64'", true},
	}
	for _, c := range cases {
		t.Run("handler-package-present/AC-14/"+c.name, func(t *testing.T) {
			m := pkgstatetest.NewModel(t, true, map[string]string{inAide: "1800000001", libdep: "1800000001", gpgKey: "1799999998"})
			c.setup(m)
			res, err := packagepresent.New().Rollback(context.Background(), m, pre)
			if err != nil || res.Success != c.success {
				t.Fatalf("Rollback: %+v %v", res, err)
			}
			var erased string
			for _, cmd := range m.Runs() {
				if strings.Contains(cmd, "rpm -e") {
					erased = strings.TrimPrefix(cmd, "LC_ALL=C; export LC_ALL; ")
				}
			}
			if erased != c.erase {
				t.Errorf("removal %q, want %q", erased, c.erase)
			}
			if _, ok := m.Snapshot()[gpgKey]; ok != c.keyStays {
				t.Errorf("key installed after: %v, want %v", ok, c.keyStays)
			}
			if !c.success && !strings.Contains(res.Detail, "the signature of "+inAide+" could not be read, so no key is attributed") {
				t.Errorf("detail %q", res.Detail)
			}
		})
	}
	t.Run("handler-package-present/AC-14/signature answers measured on Rocky 8.10, 9.8 and 10.2", func(t *testing.T) {
		ids := []string{"zsh-0:5.5.1-10.el8.x86_64"}
		ok := func(sig string) *api.CommandResult {
			return &api.CommandResult{Stdout: "kensa-sig zsh-0:5.5.1-10.el8.x86_64 " + sig + "\nkensa-sig-exit 0"}
		}
		for sig, want := range map[string]string{
			"|RSA/SHA256, Sun 02 Oct 2022 02:18:01 PM UTC, Key ID 15af5dac6d745a60 |- |RSA/SHA256, Sun 02 Oct 2022 02:18:01 PM UTC, Key ID 15af5dac6d745a60 |-": "6d745a60",
			"|RSA/SHA256, Sun 15 May 2022 12:08:30 AM UTC, Key ID 702d426d350d275d |- |- |-":                                                                    "350d275d",
			"|RSA/SHA256, Thu 22 May 2025 02:58:56 PM UTC, Key ID 5b106c736fedfc85 |- |- |-":                                                                    "6fedfc85",
		} {
			got, reason := pkgstate.ParseRPMSigners(ids, ok(sig))
			if reason != "" || got[ids[0]] != want {
				t.Errorf("%q: signer %v reason %q, want %s", sig, got, reason, want)
			}
		}
		for _, res := range []*api.CommandResult{
			ok("|- |- |- |-"),
			ok("|RSA/SHA256, Key ID 15af5dac |- |- |-"),
			{Stdout: "kensa-sig-exit 0"},
			{Stdout: "kensa-sig zsh-0:5.5.1-10.el8.x86_64 |RSA/SHA256, Key ID 15af5dac6d745a60 |- |- |-\nkensa-sig-exit 1"},
			{Stdout: "error: unexpected\nkensa-sig-exit 0"},
			{Stdout: "kensa-sig zsh-0:5.5.1-10.el8.x86_64 |RSA/SHA256, Key ID 15af5dac6d745a60 |- |- |-"},
			// A package it was not asked for: only the requested
			// identities are read.
			{Stdout: "kensa-sig zsh-0:5.5.1-10.el8.x86_64 |RSA/SHA256, Key ID 15af5dac6d745a60 |- |- |-\n" +
				"kensa-sig other-0:1-1.el8.x86_64 |RSA/SHA256, Key ID 702d426d350d275d |- |- |-\nkensa-sig-exit 0"},
		} {
			if got, reason := pkgstate.ParseRPMSigners(ids, res); reason == "" {
				t.Errorf("%q read as signers %v", res.Stdout, got)
			}
		}
	})
}
