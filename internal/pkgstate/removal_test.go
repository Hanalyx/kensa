package pkgstate_test

import (
	"context"
	"errors"
	"path/filepath"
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

// Answers to the removal check in the form the host prints them: rpm,
// dnf, apt-get and apt-cache output with the check's markers.
const (
	aideNEVRA = "aide-0.16-100.el9.x86_64"
	aideDebV  = "0.18.6-2build2"

	rpmRestorable = "kensa-deps-exit 0\nkensa-avail aide-0.16-100.el9.x86_64\nkensa-avail-exit 0\n"
	rpmDependent  = "error: Failed dependencies:\n\taide >= 0.16 is needed by (installed) aide-report-1.0-1.el9.noarch\nkensa-deps-exit 1\nkensa-avail aide-0.16-100.el9.x86_64\nkensa-avail-exit 0\n"
	rpmFileDep    = "error: Failed dependencies:\n\t/usr/sbin/aide is needed by (installed) aide-cron-1.0-1.el9.noarch\nkensa-deps-exit 1\nkensa-avail aide-0.16-100.el9.x86_64\nkensa-avail-exit 0\n"
	rpmSeveral    = "error: \"aide\" specifies multiple packages:\n  aide-0.16-100.el9.x86_64\n  aide-0.16-100.el9.i686\nkensa-deps-exit 1\nkensa-avail aide-0.16-100.el9.x86_64\nkensa-avail-exit 0\n"
	rpmNoMetadata = "kensa-deps-exit 0\nError: Failed to download metadata for repo 'baseos': Cannot download repomd.xml: Cannot download repodata/repomd.xml: All mirrors were tried\nkensa-avail-exit 1\n"
	rpmNewerOnly  = "kensa-deps-exit 0\nkensa-avail aide-0.16-101.el9.x86_64\nkensa-avail-exit 0\n"
	rpmNoneListed = "kensa-deps-exit 0\nkensa-avail-exit 0\n"
	rpmHalf       = "kensa-deps-exit 0\n"
	rpmExtra      = "kensa-deps-exit 0\nkensa-avail aide-0.16-100.el9.x86_64\nkensa-avail-exit 0\nkensa-avail-exit 0\n"

	aptPlan       = "Reading package lists...\nBuilding dependency tree...\nReading state information...\nThe following packages will be REMOVED:\n  aide\n0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.\n"
	aptRestorable = aptPlan + "Remv aide [0.18.6-2build2]\nkensa-deps-exit 0\n      aide | 0.18.6-2build2 | http://archive.ubuntu.com/ubuntu noble/universe amd64 Packages\nkensa-avail-exit 0\n"
	aptDependent  = aptPlan + "Remv aide-common [0.18.6-2build2]\nRemv aide [0.18.6-2build2]\nkensa-deps-exit 0\n      aide | 0.18.6-2build2 | http://archive.ubuntu.com/ubuntu noble/universe amd64 Packages\nkensa-avail-exit 0\n"
	aptInstalls   = aptPlan + "Remv aide [0.18.6-2build2]\nInst tripwire (2.4.3.7-5 Ubuntu:24.04/noble [amd64])\nConf tripwire (2.4.3.7-5 Ubuntu:24.04/noble [amd64])\nkensa-deps-exit 0\n      aide | 0.18.6-2build2 | http://archive.ubuntu.com/ubuntu noble/universe amd64 Packages\nkensa-avail-exit 0\n"
	aptNoPlan     = "E: Unable to locate package aide\nkensa-deps-exit 100\nkensa-avail-exit 0\n"
	aptNoLists    = aptPlan + "Remv aide [0.18.6-2build2]\nkensa-deps-exit 0\nN: Unable to locate package aide\nkensa-avail-exit 0\n"
	aptNewerOnly  = aptPlan + "Remv aide [0.18.6-2build2]\nkensa-deps-exit 0\n      aide | 0.18.6-2ubuntu0.1 | http://archive.ubuntu.com/ubuntu noble-updates/universe amd64 Packages\nkensa-avail-exit 0\n"
	aptCacheError = aptPlan + "Remv aide [0.18.6-2build2]\nkensa-deps-exit 0\nE: Could not open lock file /var/lib/apt/lists/lock\nkensa-avail-exit 100\n"
	aptArch       = aptPlan + "Remv aide:amd64 [0.18.6-2build2]\nkensa-deps-exit 0\n      aide | 0.18.6-2build2 | http://archive.ubuntu.com/ubuntu noble/universe amd64 Packages\nkensa-avail-exit 0\n"
)

// The removal check is read by an ordered list, every answer that is not
// a definite "restorable" is a reason, and the command quotes only
// validated names and versions.
//
// @spec handler-package-absent
// @ac AC-09
func TestRemovalCheckIsReadFailClosed(t *testing.T) {
	t.Log("// @spec handler-package-absent\n// @ac AC-09")
	rpmCases := []struct {
		name, out string
		exit      int
		want      string
	}{
		{"restorable", rpmRestorable, 0, ""},
		{"a package requires it", rpmDependent, 0, "would break or remove installed packages"},
		{"a package requires a file it provides", rpmFileDep, 0, "would break or remove installed packages"},
		{"several installed versions", rpmSeveral, 0, "would break or remove installed packages"},
		{"metadata cannot be read", rpmNoMetadata, 0, "metadata could not be read"},
		{"only a newer version is available", rpmNewerOnly, 0, "is not available"},
		{"no version is available", rpmNoneListed, 0, "is not available"},
		{"half an answer", rpmHalf, 0, "repository check gave no answer"},
		{"more than the answer", rpmExtra, 0, "printed more than it should"},
		{"the shell did not run", "", 127, "did not run"},
	}
	for _, c := range rpmCases {
		t.Run("handler-package-absent/AC-09/rpm "+c.name, func(t *testing.T) {
			got := pkgstate.ParseRPMRemovalCheck(aideNEVRA, &api.CommandResult{Stdout: c.out, ExitCode: c.exit})
			if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
				t.Fatalf("reason %q, want one containing %q", got, c.want)
			}
		})
	}
	debCases := []struct {
		name, pkg, out, want string
	}{
		{"restorable", "aide", aptRestorable, ""},
		{"restorable with an architecture", "aide:amd64", aptArch, ""},
		{"another package would be removed", "aide", aptDependent, "would change other installed packages"},
		{"another package would be installed", "aide", aptInstalls, "would change other installed packages"},
		{"apt cannot plan the removal", "aide", aptNoPlan, "could not plan the removal"},
		{"no package lists", "aide", aptNoLists, "is not available"},
		{"only a newer version is available", "aide", aptNewerOnly, "is not available"},
		{"the cache cannot be read", "aide", aptCacheError, "metadata could not be read"},
	}
	for _, c := range debCases {
		t.Run("handler-package-absent/AC-09/dpkg "+c.name, func(t *testing.T) {
			got := pkgstate.ParseDpkgRemovalCheck(c.pkg, aideDebV, &api.CommandResult{Stdout: c.out})
			if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
				t.Fatalf("reason %q, want one containing %q", got, c.want)
			}
		})
	}
	t.Run("handler-package-absent/AC-09/unquotable versions are not sent", func(t *testing.T) {
		for _, v := range []string{"", "1.0'; reboot; '", "1.0 2.0", "$(id)"} {
			if _, err := pkgstate.RPMRemovalCheck("aide", v); err == nil {
				t.Errorf("RPMRemovalCheck accepted version %q", v)
			}
			if _, err := pkgstate.DpkgRemovalCheck("aide", v); err == nil {
				t.Errorf("DpkgRemovalCheck accepted version %q", v)
			}
		}
	})
}

// exactReinstall answers a reinstall plan for aide with one that restores
// exactly the installed package.
func exactReinstall(cmd string) (*api.CommandResult, bool) {
	switch {
	case strings.Contains(cmd, "kensa-plan-reinstall"):
		return &api.CommandResult{Stdout: "kensa-plan-captured aide-0:0.16-100.el9.x86_64\nkensa-plan-reinstall aide-0:0.16-100.el9.x86_64\nkensa-plan-exit 0\n"}, true
	case strings.Contains(cmd, "Dir::State::status"):
		return &api.CommandResult{Stdout: "Inst aide (0.18.6-2build2 Ubuntu:24.04/noble [amd64])\nConf aide (0.18.6-2build2 Ubuntu:24.04/noble [amd64])\nkensa-plan-exit 0\n"}, true
	}
	return nil, false
}

// removalHost answers the capture with the package stand-ins and the
// removal check with a recorded answer.
func removalHost(t *testing.T, host pkgstatetest.Host, check string) *engine.FakeTransport {
	t.Helper()
	sh := pkgstatetest.New(t, host)
	tr := engine.NewFakeTransport()
	tr.Respond = func(cmd string) (*api.CommandResult, bool) {
		if strings.Contains(cmd, "rpm -e --test") || strings.Contains(cmd, "apt-get -s remove") {
			return &api.CommandResult{Stdout: check}, true
		}
		if res, ok := exactReinstall(cmd); ok {
			return res, true
		}
		if mutating(cmd) {
			return &api.CommandResult{}, true
		}
		res, err := sh.Run(context.Background(), cmd)
		if err != nil {
			t.Errorf("stand-in shell: %v", err)
			return nil, false
		}
		return res, true
	}
	return tr
}

// Through the engine, a package_absent or apt_absent step whose removal
// the rollback could not undo ends before any remove command, with the
// host unchanged and the reason as the step's detail; a restorable one
// removes the package.
//
// @spec handler-package-absent
// @ac AC-10
func TestAbsentRefusesARemovalItCouldNotUndo(t *testing.T) {
	t.Log("// @spec handler-package-absent\n// @ac AC-10")
	ctx := context.Background()
	cases := []struct {
		name, mechanism string
		h               api.Handler
		host            pkgstatetest.Host
		check           string
		refused         bool
	}{
		{"rpm dependent", "package_absent", packageabsent.New(), rpmHost(pkgstatetest.DBOK, aide), rpmDependent, true},
		{"rpm no metadata", "package_absent", packageabsent.New(), rpmHost(pkgstatetest.DBOK, aide), rpmNoMetadata, true},
		{"rpm version gone", "package_absent", packageabsent.New(), rpmHost(pkgstatetest.DBOK, aide), rpmNewerOnly, true},
		{"rpm restorable", "package_absent", packageabsent.New(), rpmHost(pkgstatetest.DBOK, aide), rpmRestorable, false},
		{"apt dependent", "apt_absent", aptabsent.New(), debHost(pkgstatetest.DBOK, aideDeb("ii ")), aptDependent, true},
		{"apt no lists", "apt_absent", aptabsent.New(), debHost(pkgstatetest.DBOK, aideDeb("ii ")), aptNoLists, true},
		{"apt restorable", "apt_absent", aptabsent.New(), debHost(pkgstatetest.DBOK, aideDeb("ii ")), aptRestorable, false},
	}
	for _, c := range cases {
		t.Run("handler-package-absent/AC-10/"+c.name, func(t *testing.T) {
			s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			reg := handler.NewRegistry()
			reg.Register(c.h)
			e := engine.New(engine.WithStore(s), engine.WithRegistry(reg))
			tr := removalHost(t, c.host, c.check)
			txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: "pkg-" + c.mechanism, Transactional: true, StartedAt: time.Now().UTC(),
				Steps: []api.Step{{Index: 0, Mechanism: c.mechanism, Params: api.Params{"name": "aide"}}}}
			res, err := e.Run(ctx, tr, txn, false)
			if err != nil {
				t.Fatal(err)
			}
			var removes, checks int
			for _, cmd := range tr.Runs {
				switch {
				case strings.Contains(cmd, "rpm -e --test") || strings.Contains(cmd, "apt-get -s remove"):
					checks++
				case strings.Contains(cmd, "dnf remove") || strings.Contains(cmd, "apt-get remove"):
					removes++
				case mutating(cmd):
					t.Errorf("the engine sent %q", cmd)
				}
			}
			if checks != 1 {
				t.Fatalf("the removal check ran %d times, want once: %q", checks, tr.Runs)
			}
			if c.refused {
				if removes != 0 || res.Status == api.StatusCommitted || !res.HostUnchanged || len(res.Steps) != 1 || res.Steps[0].Success ||
					!strings.Contains(res.Steps[0].Detail, "so a rollback could not restore it") {
					t.Fatalf("not refused before any change: removes %d status %s unchanged %v steps %+v", removes, res.Status, res.HostUnchanged, res.Steps)
				}
				return
			}
			if removes != 1 || len(res.Steps) != 1 || !res.Steps[0].Success {
				t.Fatalf("a restorable removal did not run: removes %d status %s steps %+v err %v", removes, res.Status, res.Steps, res.Error)
			}
		})
	}
	t.Run("handler-package-absent/AC-10/the refusal wraps ErrNotRestorable and ErrRefused", func(t *testing.T) {
		tr := removalHost(t, rpmHost(pkgstatetest.DBOK, aide), rpmDependent)
		pre := &api.PreState{Data: map[string]interface{}{"name": "aide", "pkg_installed": true, "prior_version": aideNEVRA}}
		sr, err := packageabsent.New().Apply(ctx, tr, api.Params{"name": "aide"}, pre)
		if sr != nil || !errors.Is(err, handler.ErrNotRestorable) || !errors.Is(err, api.ErrRefused) {
			t.Fatalf("Apply returned %+v, %v", sr, err)
		}
	})
}
