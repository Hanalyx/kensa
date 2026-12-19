package pkgstate_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/aptabsent"
	"github.com/Hanalyx/kensa/internal/handlers/packageabsent"
	"github.com/Hanalyx/kensa/internal/pkgstate"
	"github.com/Hanalyx/kensa/internal/pkgstate/pkgstatetest"
	"github.com/Hanalyx/kensa/internal/store"
)

// Reinstall plan answers measured on AlmaLinux 9 and Ubuntu 24.04 with
// the exact commands RPMReinstallPlan and DpkgReinstallPlan build.
const (
	el9BindExact = "kensa-plan-captured bind-32:9.16.50-12.el9_9.1.x86_64\n" +
		"kensa-plan-reinstall bind-32:9.16.50-12.el9_9.1.x86_64\nkensa-plan-exit 0\n"
	el9BindLibsGone = "kensa-plan-captured bind-32:9.16.50-12.el9_9.1.x86_64\n" +
		"kensa-plan-install bind-libs-32:9.16.50-12.el9_9.1.x86_64\n" +
		"kensa-plan-reinstall bind-32:9.16.50-12.el9_9.1.x86_64\nkensa-plan-exit 0\n"
	u24AvahiExact = "NOTE: This is only a simulation!\n" +
		"Inst avahi-daemon (0.8-13ubuntu6.3 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n" +
		"Conf avahi-daemon (0.8-13ubuntu6.3 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\nkensa-plan-exit 0\n"
	u24AvahiCoreGone = "Inst libavahi-core7 (0.8-13ubuntu6.3 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n" +
		"Inst avahi-daemon (0.8-13ubuntu6.3 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n" +
		"Conf libavahi-core7 (0.8-13ubuntu6.3 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n" +
		"Conf avahi-daemon (0.8-13ubuntu6.3 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\nkensa-plan-exit 0\n"
	avahiV = "0.8-13ubuntu6.3"
)

// The reinstall plan is read fail closed: only a resolution that restores
// exactly the installed packages, adding and removing nothing, is a plan;
// the commands quote only validated names and versions and run Python
// isolated from /.
//
// @spec handler-package-absent
// @ac AC-12
func TestTheReinstallPlanIsReadFailClosed(t *testing.T) {
	t.Log("// @spec handler-package-absent\n// @ac AC-12")
	rpmCases := []struct{ name, out, want string }{
		{"exact (AlmaLinux 9 bind)", el9BindExact, ""},
		{"a requirement is gone (AlmaLinux 9 bind-libs)", el9BindLibsGone, "would also install bind-libs-32:9.16.50-12.el9_9.1.x86_64"},
		{"a package would be removed", "kensa-plan-remove libx-0:1-1.el9.x86_64\n" + el9BindExact, "would also remove or replace libx"},
		{"not reinstalled", "kensa-plan-captured bind-32:9.16.50-12.el9_9.1.x86_64\nkensa-plan-exit 0\n", "would not restore exactly bind"},
		{"another name captured", "kensa-plan-captured bindx-32:1-1.el9.x86_64\nkensa-plan-reinstall bindx-32:1-1.el9.x86_64\nkensa-plan-exit 0\n", "listed bindx-32:1-1.el9.x86_64 as bind"},
		{"nothing installed", "kensa-plan-exit 0\n", "would not restore exactly bind"},
		{"the resolver failed", "kensa-plan-error Exception: no configured repository offers bind-32:9.16.50-12.el9_9.1.x86_64\nkensa-plan-exit 3\n", "failed (exit 3)"},
		{"no exit marker", "kensa-plan-captured bind-32:9.16.50-12.el9_9.1.x86_64\n", "did not complete"},
		{"an unknown line", "hello\n" + el9BindExact, "printed \"hello\""},
	}
	for _, c := range rpmCases {
		t.Run("handler-package-absent/AC-12/rpm "+c.name, func(t *testing.T) {
			plan, got := pkgstate.ParseRPMReinstallPlan("bind", &api.CommandResult{Stdout: c.out})
			if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
				t.Fatalf("reason %q, want one containing %q", got, c.want)
			}
			if c.want == "" && !reflect.DeepEqual([]string(plan), []string{"bind-32:9.16.50-12.el9_9.1.x86_64"}) {
				t.Fatalf("plan %v", plan)
			}
		})
	}
	debCases := []struct{ name, out, ver, want string }{
		{"exact (Ubuntu 24.04 avahi-daemon)", u24AvahiExact, avahiV, ""},
		{"a requirement is gone (Ubuntu 24.04 libavahi-core7)", u24AvahiCoreGone, avahiV, "would also install libavahi-core7:amd64"},
		{"another version", u24AvahiExact, "0.8-13ubuntu6", "not version 0.8-13ubuntu6"},
		{"a package would be removed", "Remv libx [1]\n" + u24AvahiExact, avahiV, "would also change installed packages: removes libx"},
		{"apt failed", "kensa-plan-exit 100\n", avahiV, "could not plan"},
		{"no exit marker", "Inst avahi-daemon (0.8-13ubuntu6.3 Ubuntu:24.04/noble [amd64])\n", avahiV, "could not plan"},
	}
	for _, c := range debCases {
		t.Run("handler-package-absent/AC-12/apt "+c.name, func(t *testing.T) {
			_, got := pkgstate.ParseDpkgReinstallPlan("avahi-daemon", c.ver, &api.CommandResult{Stdout: c.out})
			if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
				t.Fatalf("reason %q, want one containing %q", got, c.want)
			}
		})
	}
	t.Run("handler-package-absent/AC-12/commands", func(t *testing.T) {
		for _, n := range []string{"", "a'b", "-x", "a b", "$(id)"} {
			if _, err := pkgstate.RPMReinstallPlan(n); err == nil {
				t.Errorf("RPMReinstallPlan accepted %q", n)
			}
			if _, err := pkgstate.DpkgReinstallPlan(n, avahiV); err == nil {
				t.Errorf("DpkgReinstallPlan accepted %q", n)
			}
		}
		if _, err := pkgstate.DpkgReinstallPlan("avahi-daemon:amd64", avahiV); err == nil {
			t.Error("DpkgReinstallPlan accepted a name with an architecture")
		}
		for _, v := range []string{"", "1'", "1 2", "$(id)"} {
			if _, err := pkgstate.DpkgReinstallPlan("avahi-daemon", v); err == nil {
				t.Errorf("DpkgReinstallPlan accepted version %q", v)
			}
		}
		for _, mk := range []func() (string, error){
			func() (string, error) { return pkgstate.RPMReinstallPlan("bind") },
			func() (string, error) { return pkgstate.RPMInstallPlan("bind") },
		} {
			cmd, _ := mk()
			if !strings.Contains(cmd, "cd / || exit 1;") || !strings.Contains(cmd, `"$_kpy" -I -c '`) {
				t.Errorf("the plan does not run Python isolated from /: %.200q", cmd)
			}
		}
		cmd, _ := pkgstate.DpkgReinstallPlan("avahi-daemon", avahiV)
		if !strings.Contains(cmd, "install --no-install-recommends 'avahi-daemon="+avahiV+"'") || !strings.Contains(cmd, `rm -rf "$_kt"`) {
			t.Errorf("apt plan %q", cmd)
		}
	})
}

// Through the engine, with validation forced to fail, a package_absent or
// apt_absent step on a host with the package removes it and reinstalls
// exactly it: the package database after equals the one before, though
// the package recommends another. A reinstall that would add a package is
// refused before the removal; a reinstall that adds one anyway is caught by
// the read-back; a database changed between capture and apply is refused.
//
// @spec handler-package-absent
// @ac AC-11
func TestAbsentRollbackReinstallsExactlyWhatItRemoved(t *testing.T) {
	t.Log("// @spec handler-package-absent\n// @ac AC-11")
	type outcome struct {
		status    api.TransactionStatus
		unchanged bool
	}
	rolledBack := outcome{api.StatusRolledBack, true}
	failed := outcome{api.StatusRollbackFailed, false}
	refused := outcome{api.StatusRefused, true}
	const (
		bind     = "bind-32:9.16.50-12.el9_9.1.x86_64"
		bindLibs = "bind-libs-32:9.16.50-12.el9_9.1.x86_64"
		bindUtil = "bind-utils-32:9.16.50-12.el9_9.1.x86_64"
		avahi    = "avahi-daemon:amd64"
		mdns     = "libnss-mdns:amd64 0.15.1-4build1"
		core     = "libavahi-core7:amd64 0.8-13ubuntu6.3"
	)
	cases := []struct {
		name  string
		rpm   bool
		setup func(m *pkgstatetest.Model)
		want  outcome
	}{
		{"rpm: a package with weak dependencies", true, func(m *pkgstatetest.Model) {
			m.Recommends["bind"] = []string{bindUtil}
		}, rolledBack},
		{"rpm: the reinstall would add a requirement", true, func(m *pkgstatetest.Model) {
			m.Requires["bind"] = []string{bindLibs}
		}, refused},
		{"rpm: the reinstall plan cannot be made", true, func(m *pkgstatetest.Model) {
			m.PlanError = "Exception: no configured repository offers " + bind
		}, refused},
		{"rpm: the reinstall adds more than its plan", true, func(m *pkgstatetest.Model) {
			m.ReinstallDrift = []string{bindUtil}
		}, failed},
		{"rpm: the database changed between capture and apply", true, func(m *pkgstatetest.Model) {
			m.AfterPlan = func(m *pkgstatetest.Model) { m.Installed[bindUtil] = "1700000009" }
		}, failed},
		{"apt: a package with recommends", false, func(m *pkgstatetest.Model) {
			m.Recommends["avahi-daemon"] = []string{mdns}
		}, rolledBack},
		{"apt: the reinstall would add a requirement", false, func(m *pkgstatetest.Model) {
			m.Requires["avahi-daemon"] = []string{core}
		}, refused},
		{"apt: the reinstall plan cannot be made", false, func(m *pkgstatetest.Model) {
			m.PlanError = "Unable to locate package avahi-daemon"
		}, refused},
		{"apt: the reinstall adds more than its plan", false, func(m *pkgstatetest.Model) {
			m.ReinstallDrift = []string{mdns}
		}, failed},
		{"apt: the database changed between capture and apply", false, func(m *pkgstatetest.Model) {
			m.AfterPlan = func(m *pkgstatetest.Model) { m.Installed["libnss-mdns:amd64"] = "ii 0.15.1-4build1" }
		}, failed},
	}
	for _, c := range cases {
		t.Run("handler-package-absent/AC-11/"+c.name, func(t *testing.T) {
			ctx := context.Background()
			s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			mech, name, h := "package_absent", "bind", api.Handler(packageabsent.New())
			installed := map[string]string{bind: "1700000001"}
			if !c.rpm {
				mech, name, h = "apt_absent", "avahi-daemon", aptabsent.New()
				installed = map[string]string{avahi: "ii " + avahiV}
			}
			reg := handler.NewRegistry()
			reg.Register(h)
			m := pkgstatetest.NewModel(t, c.rpm, installed)
			m.Requires, m.Recommends = map[string][]string{}, map[string][]string{}
			c.setup(m)
			before := m.Snapshot()
			e := engine.New(engine.WithStore(s), engine.WithRegistry(reg), engine.WithForceValidateFail())
			txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: "pkg-" + mech, Transactional: true, StartedAt: time.Now().UTC(),
				Steps: []api.Step{{Index: 0, Mechanism: mech, Params: api.Params{"name": name}}}}
			res, err := e.Run(ctx, m, txn, false)
			if err != nil {
				t.Fatal(err)
			}
			if res.Status != c.want.status || res.HostUnchanged != c.want.unchanged {
				t.Fatalf("status %s unchanged %v, want %s %v; steps %+v rollbacks %+v; runs %q", res.Status, res.HostUnchanged, c.want.status, c.want.unchanged, res.Steps, res.RollbackResults, m.Runs())
			}
			after := m.Snapshot()
			if c.rpm {
				// A reinstall gives the package a new INSTALLTID; the
				// database is compared by identity.
				for _, snap := range []map[string]string{before, after} {
					for k := range snap {
						snap[k] = ""
					}
				}
			}
			var removes int
			for _, cmd := range m.Runs() {
				if strings.HasPrefix(cmd, "dnf remove -y") || strings.Contains(cmd, "apt-get remove -y") {
					removes++
				}
			}
			switch {
			case c.want == rolledBack:
				if !reflect.DeepEqual(before, after) || removes != 1 {
					t.Errorf("removes %d; the package database after the rollback differs:\nbefore %v\nafter  %v", removes, before, after)
				}
			case c.want == refused:
				if removes != 0 || !reflect.DeepEqual(before, after) || !strings.Contains(res.Steps[0].Detail, "a rollback could not install it again exactly: ") {
					t.Errorf("removes %d detail %q", removes, res.Steps[0].Detail)
				}
			case strings.Contains(c.name, "changed between capture and apply"):
				if removes != 0 || !strings.Contains(res.Steps[0].Detail, "the package database changed since capture (new: ") {
					t.Errorf("removes %d detail %q", removes, res.Steps[0].Detail)
				}
			default:
				if removes != 1 || len(res.RollbackResults) != 1 || !strings.Contains(res.RollbackResults[0].Detail, "[post-state") {
					t.Errorf("removes %d rollbacks %+v", removes, res.RollbackResults)
				}
			}
		})
	}
}

// The deadman's undo of an install, run by a real sh with set -eu against
// stand-in rpm and dpkg tools, removes the planned packages the capture did
// not list and that are installed, and nothing else; with none installed it
// does nothing and succeeds.
//
// @spec handler-package-present
// @ac AC-15
func TestTheDeadmanUndoScriptRunsInAShell(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-15")
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, cmd, installed string) string {
		dir := t.TempDir()
		write := func(name, body string) {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("#!"+sh+"\n"+body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		log := filepath.Join(dir, "log")
		// installed lists "NAME STATUS" lines; rpm -q --quiet answers by
		// name, dpkg-query prints the status.
		write("rpm", `if [ "$1" = -q ]; then grep -q "^$3 " "`+dir+`/db"; exit; fi; echo "rpm $*" >> "`+log+`"`)
		write("dpkg-query", `for a do p=$a; done; s=$(grep "^$p " "`+dir+`/db" | cut -d' ' -f2); [ -n "$s" ] || exit 1; printf '%s ' "$s"`)
		write("dpkg", `echo "dpkg $*" >> "`+log+`"`)
		if err := os.WriteFile(filepath.Join(dir, "db"), []byte(installed), 0o644); err != nil {
			t.Fatal(err)
		}
		c := exec.Command(sh, "-eu", "-c", cmd)
		c.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("the script failed: %v\n%s", err, out)
		}
		b, _ := os.ReadFile(log)
		return string(b)
	}
	rpmPlan := pkgstate.Plan{"aide-0:0.16-14.el9.x86_64", "libdep-0:1.0-1.el9.x86_64", "libpre-0:2.0-1.el9.x86_64"}
	rpmBefore := pkgstate.Set{RPM: true, Entries: map[string]string{"libpre-0:2.0-1.el9.x86_64": "1"}}
	rpmCmd, err := pkgstate.UndoInstallScript(true, rpmPlan, rpmBefore)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("handler-package-present/AC-15/rpm removes the installed members the capture did not list", func(t *testing.T) {
		got := run(t, rpmCmd, "aide-0.16-14.el9.x86_64 x\nlibdep-1.0-1.el9.x86_64 x\nlibpre-2.0-1.el9.x86_64 x\n")
		if got != "rpm -e aide-0.16-14.el9.x86_64 libdep-1.0-1.el9.x86_64\n" {
			t.Fatalf("ran %q", got)
		}
	})
	t.Run("handler-package-present/AC-15/rpm skips a member not installed", func(t *testing.T) {
		if got := run(t, rpmCmd, "aide-0.16-14.el9.x86_64 x\n"); got != "rpm -e aide-0.16-14.el9.x86_64\n" {
			t.Fatalf("ran %q", got)
		}
		if got := run(t, rpmCmd, ""); got != "" {
			t.Fatalf("ran %q with nothing installed", got)
		}
	})
	debPlan := pkgstate.Plan{"aide:amd64 0.18.6-2build2", "libdep:amd64 1.0-1", "libold:amd64 1.0-1", "libpre:all 2.0-1"}
	debBefore := pkgstate.Set{Entries: map[string]string{"libpre:all": "ii 2.0-1", "libold:amd64": "rc 1.0-1"}}
	debCmd, err := pkgstate.UndoInstallScript(false, debPlan, debBefore)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("handler-package-present/AC-15/dpkg removes, then purges what the capture did not know", func(t *testing.T) {
		got := run(t, debCmd, "aide ii\nlibdep ii\nlibold ii\nlibpre ii\n")
		if got != "dpkg --remove aide libdep libold\ndpkg --purge aide\ndpkg --purge libdep\n" {
			t.Fatalf("ran %q", got)
		}
	})
	t.Run("handler-package-present/AC-15/nothing to undo", func(t *testing.T) {
		cmd, err := pkgstate.UndoInstallScript(true, pkgstate.Plan{"libpre-0:2.0-1.el9.x86_64"}, rpmBefore)
		if err != nil || cmd != "" {
			t.Fatalf("command %q, %v", cmd, err)
		}
	})
}
