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
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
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

// outcome is what a Capture must record, or "refuse" for
// api.ErrCaptureIncomplete.
type outcome struct {
	refuse    bool
	installed bool
	version   string
}

var refuse = outcome{refuse: true}

type captureCase struct {
	name string
	host pkgstatetest.Host
	pkg  string
	want outcome
	// noQuery: the name alone decides, so Capture must send no command.
	noQuery bool
}

var (
	rpmSelf  = pkgstatetest.RPM{Name: "rpm", Version: "4.16.1.3", Release: "39.el9", Arch: "x86_64"}
	aide     = pkgstatetest.RPM{Name: "aide", Version: "0.16", Release: "100.el9", Arch: "x86_64"}
	kernelA  = pkgstatetest.RPM{Name: "kernel", Version: "5.14.0", Release: "70.el9", Arch: "x86_64"}
	kernelB  = pkgstatetest.RPM{Name: "kernel", Version: "5.14.0", Release: "162.el9", Arch: "x86_64"}
	dpkgSelf = pkgstatetest.Deb{Abbrev: "ii ", Package: "dpkg", Version: "1.22.6ubuntu6"}

	// sNail and inetTelnet provide another package's name, as measured on
	// Rocky 10 (s-nail provides mailx) and Ubuntu 24.04 (inetutils-telnet
	// provides telnet). aideNG stands for a second package that provides a
	// name which is also installed under that name.
	sNail      = pkgstatetest.RPM{Name: "s-nail", Version: "14.9.24", Release: "12.el10", Arch: "x86_64", Provides: []string{"mailx", "/usr/bin/mailx"}}
	aideNG     = pkgstatetest.RPM{Name: "aide-ng", Version: "1.0", Release: "1.el9", Arch: "x86_64", Provides: []string{"aide"}}
	inetTelnet = pkgstatetest.Deb{Abbrev: "ii ", Package: "inetutils-telnet", Version: "2:2.5-3ubuntu4", Provides: "telnet, telnet-client"}
)

// providerDeb is a package in the given state that provides aide.
func providerDeb(abbrev string) pkgstatetest.Deb {
	return pkgstatetest.Deb{Abbrev: abbrev, Package: "aide-ng", Version: "1.0", Provides: "aide (= 1.0), aide-common"}
}

func rpmHost(db pkgstatetest.DB, pkgs ...pkgstatetest.RPM) pkgstatetest.Host {
	return pkgstatetest.Host{DB: db, NoDpkg: true, RPMs: append([]pkgstatetest.RPM{rpmSelf}, pkgs...)}
}

func debHost(db pkgstatetest.DB, debs ...pkgstatetest.Deb) pkgstatetest.Host {
	return pkgstatetest.Host{DB: db, NoRPM: true, Debs: append([]pkgstatetest.Deb{dpkgSelf}, debs...)}
}

func aideDeb(abbrev string) pkgstatetest.Deb {
	return pkgstatetest.Deb{Abbrev: abbrev, Package: "aide", Version: "0.18.6-2build2"}
}

// rpmCases is the rpm half of the precedence list: a state is recorded only
// when the rpm database answered for that exact name.
var rpmCases = []captureCase{
	{"installed", rpmHost(pkgstatetest.DBOK, aide), "aide", outcome{installed: true, version: "aide-0.16-100.el9.x86_64"}, false},
	{"installed by name.arch", rpmHost(pkgstatetest.DBOK, aide), "aide.x86_64", outcome{installed: true, version: "aide-0.16-100.el9.x86_64"}, false},
	{"two versions installed", rpmHost(pkgstatetest.DBOK, kernelA, kernelB), "kernel",
		outcome{installed: true, version: "kernel-5.14.0-70.el9.x86_64\nkernel-5.14.0-162.el9.x86_64"}, false},
	{"not installed", rpmHost(pkgstatetest.DBOK), "aide", outcome{}, false},
	{"corrupt database, package installed", rpmHost(pkgstatetest.DBCorrupt, aide), "aide", refuse, false},
	{"corrupt database, package absent", rpmHost(pkgstatetest.DBCorrupt), "aide", refuse, false},
	{"unreadable database", rpmHost(pkgstatetest.DBUnreadable, aide), "aide", refuse, false},
	{"empty database", rpmHost(pkgstatetest.DBEmpty, aide), "aide", refuse, false},
	{"rpm missing", pkgstatetest.Host{NoRPM: true, NoDpkg: true}, "aide", refuse, false},
	{"glob name", rpmHost(pkgstatetest.DBOK, aide), "aid*", refuse, true},
	{"path name", rpmHost(pkgstatetest.DBOK, aide), "/usr/sbin/aide", refuse, true},
	{"option-like name", rpmHost(pkgstatetest.DBOK), "-x", refuse, true},
	{"provides expression", rpmHost(pkgstatetest.DBOK), "aide >= 0.16", refuse, true},
	{"only another installed package provides the name", rpmHost(pkgstatetest.DBOK, sNail), "mailx", refuse, false},
	{"installed, another package also provides the name", rpmHost(pkgstatetest.DBOK, aide, aideNG), "aide", outcome{installed: true, version: "aide-0.16-100.el9.x86_64"}, false},
	{"a provider of another name is not a provider", rpmHost(pkgstatetest.DBOK, sNail), "aide", outcome{}, false},
}

// dpkgCases is the dpkg half: installed means selection install, status
// installed and no error flag; not installed means status not-installed or
// config-files; held, partial and reinstall-required states refuse.
var dpkgCases = []captureCase{
	{"installed", debHost(pkgstatetest.DBOK, aideDeb("ii ")), "aide", outcome{installed: true, version: "0.18.6-2build2"}, false},
	{"installed, arch-qualified name", debHost(pkgstatetest.DBOK, aideDeb("ii ")), "aide:amd64", outcome{installed: true, version: "0.18.6-2build2"}, false},
	{"unknown to dpkg", debHost(pkgstatetest.DBOK), "aide", outcome{}, false},
	{"config files remain", debHost(pkgstatetest.DBOK, aideDeb("rc ")), "aide", outcome{}, false},
	{"known, not installed", debHost(pkgstatetest.DBOK, aideDeb("un ")), "aide", outcome{}, false},
	{"selected for purge, not installed", debHost(pkgstatetest.DBOK, aideDeb("pn ")), "aide", outcome{}, false},
	{"held, installed", debHost(pkgstatetest.DBOK, aideDeb("hi ")), "aide", refuse, false},
	{"held, not installed", debHost(pkgstatetest.DBOK, aideDeb("hn ")), "aide", refuse, false},
	{"unpacked", debHost(pkgstatetest.DBOK, aideDeb("iU ")), "aide", refuse, false},
	{"half-configured", debHost(pkgstatetest.DBOK, aideDeb("iF ")), "aide", refuse, false},
	{"half-installed, reinstall required", debHost(pkgstatetest.DBOK, aideDeb("iHR")), "aide", refuse, false},
	{"installed, reinstall required", debHost(pkgstatetest.DBOK, aideDeb("iiR")), "aide", refuse, false},
	{"triggers awaited", debHost(pkgstatetest.DBOK, aideDeb("iW ")), "aide", refuse, false},
	{"installed, removal selected", debHost(pkgstatetest.DBOK, aideDeb("ri ")), "aide", refuse, false},
	{"two architectures", debHost(pkgstatetest.DBOK, aideDeb("ii "), aideDeb("ii ")), "aide", refuse, false},
	{"corrupt database", debHost(pkgstatetest.DBCorrupt, aideDeb("ii ")), "aide", refuse, false},
	{"unreadable database", debHost(pkgstatetest.DBUnreadable, aideDeb("ii ")), "aide", refuse, false},
	{"empty database", pkgstatetest.Host{DB: pkgstatetest.DBEmpty, NoRPM: true}, "aide", refuse, false},
	{"dpkg-query missing", pkgstatetest.Host{NoRPM: true, NoDpkg: true}, "aide", refuse, false},
	{"glob name", debHost(pkgstatetest.DBOK, aideDeb("ii ")), "aid*", refuse, true},
	{"path name", debHost(pkgstatetest.DBOK), "/usr/bin/aide", refuse, true},
	{"option-like name", debHost(pkgstatetest.DBOK), "-x", refuse, true},
	{"only another installed package provides the name", debHost(pkgstatetest.DBOK, inetTelnet), "telnet", refuse, false},
	{"provided name, arch-qualified", debHost(pkgstatetest.DBOK, inetTelnet), "telnet:amd64", refuse, false},
	{"config files remain, another package provides the name", debHost(pkgstatetest.DBOK, aideDeb("rc "), providerDeb("ii ")), "aide", refuse, false},
	{"held provider", debHost(pkgstatetest.DBOK, providerDeb("hi ")), "aide", refuse, false},
	{"unpacked provider", debHost(pkgstatetest.DBOK, providerDeb("iU ")), "aide", refuse, false},
	{"provider removed, config files remain", debHost(pkgstatetest.DBOK, providerDeb("rc ")), "aide", outcome{}, false},
	{"installed, another package also provides the name", debHost(pkgstatetest.DBOK, aideDeb("ii "), providerDeb("ii ")), "aide", outcome{installed: true, version: "0.18.6-2build2"}, false},
	{"a provides entry that only starts with the name", debHost(pkgstatetest.DBOK, inetTelnet), "telnet-c", outcome{}, false},
}

// mutating reports whether cmd could change a host's packages. The two
// install plans, exactly as pkgstate builds them, do not: apt-get -s only
// simulates, and the dnf script resolves without running a transaction
// (TestTheInstallPlanOnlyResolves).
func mutating(cmd string) bool {
	if name, ok := plannedName(cmd); ok {
		rpmPlan, _ := pkgstate.RPMInstallPlan(name)
		debPlan, _ := pkgstate.DpkgInstallPlan(name)
		rpmReplan, _ := pkgstate.RPMReinstallPlan(name)
		if cmd == rpmPlan || cmd == debPlan || cmd == rpmReplan {
			return false
		}
		if n, v, ok := strings.Cut(name, "="); ok {
			if debReplan, _ := pkgstate.DpkgReinstallPlan(n, v); cmd == debReplan {
				return false
			}
		}
	}
	for _, w := range []string{"dnf", "yum", "apt-get", "apt ", "dpkg -i", "dpkg -r", "dpkg -P", "rpm -e", "rpm -i", "rpm -U"} {
		if strings.Contains(cmd, w) {
			return true
		}
	}
	return false
}

func runCaptureCases(t *testing.T, h api.CaptureHandler, cases []captureCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sh := pkgstatetest.New(t, c.host)
			pre, err := h.Capture(context.Background(), sh, api.Params{"name": c.pkg})
			for _, cmd := range sh.Runs() {
				if mutating(cmd) {
					t.Errorf("Capture sent a command that can change packages: %q", cmd)
				}
			}
			if c.noQuery && len(sh.Runs()) != 0 {
				t.Errorf("Capture queried the host for a name it must refuse: %q", sh.Runs())
			}
			if c.want.refuse {
				if !errors.Is(err, api.ErrCaptureIncomplete) {
					t.Fatalf("Capture recorded %+v (err %v); want api.ErrCaptureIncomplete", data(pre), err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Capture: %v", err)
			}
			if pre.Data["name"] != c.pkg || pre.Data["pkg_installed"] != c.want.installed || pre.Data["prior_version"] != c.want.version {
				t.Fatalf("Capture recorded %+v; want name %q installed %v version %q", pre.Data, c.pkg, c.want.installed, c.want.version)
			}
		})
	}
}

func data(pre *api.PreState) map[string]interface{} {
	if pre == nil {
		return nil
	}
	return pre.Data
}

// A transport that answers nothing at all (exit 0, no output) is not an
// answer from the package database.
func runNoAnswer(t *testing.T, h api.CaptureHandler) {
	t.Helper()
	t.Run("no answer", func(t *testing.T) {
		pre, err := h.Capture(context.Background(), engine.NewFakeTransport(), api.Params{"name": "aide"})
		if !errors.Is(err, api.ErrCaptureIncomplete) {
			t.Fatalf("an empty answer was captured as %+v (err %v)", data(pre), err)
		}
	})
}

// @spec handler-package-present
// @ac AC-10
func TestPresentCaptureRecordsOnlyADefiniteAnswer(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-10")
	t.Run("package_present", func(t *testing.T) {
		runCaptureCases(t, packagepresent.New(), rpmCases)
		runNoAnswer(t, packagepresent.New())
	})
	t.Run("apt_present", func(t *testing.T) {
		runCaptureCases(t, aptpresent.New(), dpkgCases)
		runNoAnswer(t, aptpresent.New())
	})
}

// @spec handler-package-absent
// @ac AC-07
func TestAbsentCaptureRecordsOnlyADefiniteAnswer(t *testing.T) {
	t.Log("// @spec handler-package-absent\n// @ac AC-07")
	t.Run("package_absent", func(t *testing.T) {
		runCaptureCases(t, packageabsent.New(), rpmCases)
		runNoAnswer(t, packageabsent.New())
	})
	t.Run("apt_absent", func(t *testing.T) {
		runCaptureCases(t, aptabsent.New(), dpkgCases)
		runNoAnswer(t, aptabsent.New())
	})
}

// Kensa's transports strip the trailing newline the query's last echo
// prints, and the stand-in shell strips it the same way. This test runs the
// queries through the agent's own local transport instead, with the
// stand-ins first on PATH, so a definite answer and a provider refusal are
// proven on a real transport's output too.
//
// @spec handler-package-present
// @ac AC-10
func TestCaptureReadsTheAgentLocalTransport(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-10")
	cases := []struct {
		handler string
		h       api.CaptureHandler
		c       captureCase
	}{
		{"package_present", packagepresent.New(), rpmCases[0]},
		{"package_absent", packageabsent.New(), rpmCases[3]},
		{"package_present", packagepresent.New(), captureCase{"provided name", rpmHost(pkgstatetest.DBOK, sNail), "mailx", refuse, false}},
		{"apt_present", aptpresent.New(), dpkgCases[0]},
		{"apt_absent", aptabsent.New(), dpkgCases[2]},
		{"apt_absent", aptabsent.New(), captureCase{"provided name", debHost(pkgstatetest.DBOK, inetTelnet), "telnet", refuse, false}},
	}
	for _, tc := range cases {
		t.Run(tc.handler+"/"+tc.c.name, func(t *testing.T) {
			shell := pkgstatetest.New(t, tc.c.host)
			shell.UseInProcess(t)
			pre, err := tc.h.Capture(context.Background(), shell.Through(local.New()), api.Params{"name": tc.c.pkg})
			if tc.c.want.refuse {
				if !errors.Is(err, api.ErrCaptureIncomplete) {
					t.Fatalf("Capture recorded %+v (err %v); want api.ErrCaptureIncomplete", data(pre), err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Capture: %v", err)
			}
			if pre.Data["pkg_installed"] != tc.c.want.installed || pre.Data["prior_version"] != tc.c.want.version {
				t.Fatalf("Capture recorded %+v; want installed %v version %q", pre.Data, tc.c.want.installed, tc.c.want.version)
			}
		})
	}
}

// engineCase drives one handler through the engine on a host whose package
// database gives no definite answer.
type engineCase struct {
	mechanism string
	h         api.Handler
	host      pkgstatetest.Host
	name      string
}

func runEngineRefusals(t *testing.T, cases []engineCase) {
	t.Helper()
	ctx := context.Background()
	for _, c := range cases {
		t.Run(c.mechanism+"/"+c.name, func(t *testing.T) {
			s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			reg := handler.NewRegistry()
			reg.Register(c.h)
			e := engine.New(engine.WithStore(s), engine.WithRegistry(reg))
			sh := pkgstatetest.New(t, c.host)
			tr := engine.NewFakeTransport()
			tr.Respond = func(cmd string) (*api.CommandResult, bool) {
				res, err := sh.Run(ctx, cmd)
				if err != nil {
					t.Errorf("stand-in shell: %v", err)
					return nil, false
				}
				return res, true
			}
			txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: "pkg-" + c.mechanism, Transactional: true, StartedAt: time.Now().UTC(),
				Steps: []api.Step{{Index: 0, Mechanism: c.mechanism, Params: api.Params{"name": c.name}}}}
			res, err := e.Run(ctx, tr, txn, false)
			if err != nil {
				t.Fatal(err)
			}
			for _, cmd := range tr.Runs {
				if mutating(cmd) {
					t.Errorf("the engine sent %q after a Capture with no definite answer", cmd)
				}
			}
			if res.Status == api.StatusCommitted || !res.HostUnchanged || !errors.Is(res.Error, api.ErrCaptureIncomplete) {
				t.Fatalf("not stopped before any change: status %s host unchanged %v error %v", res.Status, res.HostUnchanged, res.Error)
			}
		})
	}
}

// @spec handler-package-present
// @ac AC-11
func TestPresentStopsBeforeInstallWithoutADefiniteAnswer(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-11")
	runEngineRefusals(t, []engineCase{
		{"package_present", packagepresent.New(), rpmHost(pkgstatetest.DBCorrupt, aide), "aide"},
		{"package_present", packagepresent.New(), rpmHost(pkgstatetest.DBEmpty), "aide"},
		{"package_present", packagepresent.New(), rpmHost(pkgstatetest.DBOK), "aid*"},
		{"apt_present", aptpresent.New(), debHost(pkgstatetest.DBCorrupt), "aide"},
		{"apt_present", aptpresent.New(), debHost(pkgstatetest.DBOK, aideDeb("iU ")), "aide"},
		{"package_present", packagepresent.New(), rpmHost(pkgstatetest.DBOK, sNail), "mailx"},
		{"apt_present", aptpresent.New(), debHost(pkgstatetest.DBOK, inetTelnet), "telnet"},
	})
}

// @spec handler-package-absent
// @ac AC-08
func TestAbsentStopsBeforeRemoveWithoutADefiniteAnswer(t *testing.T) {
	t.Log("// @spec handler-package-absent\n// @ac AC-08")
	runEngineRefusals(t, []engineCase{
		{"package_absent", packageabsent.New(), rpmHost(pkgstatetest.DBCorrupt, aide), "aide"},
		{"package_absent", packageabsent.New(), pkgstatetest.Host{NoRPM: true, NoDpkg: true}, "aide"},
		{"package_absent", packageabsent.New(), rpmHost(pkgstatetest.DBOK, aide), "xorg-x11-server*"},
		{"apt_absent", aptabsent.New(), debHost(pkgstatetest.DBOK, aideDeb("hi ")), "aide"},
		{"apt_absent", aptabsent.New(), debHost(pkgstatetest.DBUnreadable, aideDeb("ii ")), "aide"},
		{"package_absent", packageabsent.New(), rpmHost(pkgstatetest.DBOK, sNail), "mailx"},
		{"apt_absent", aptabsent.New(), debHost(pkgstatetest.DBOK, inetTelnet), "telnet"},
	})
}

// plannedName is the last single-quoted word of cmd, the package an
// install plan names.
func plannedName(cmd string) (string, bool) {
	end := strings.LastIndex(cmd, "'")
	if end < 1 {
		return "", false
	}
	start := strings.LastIndex(cmd[:end], "'")
	if start < 0 {
		return "", false
	}
	return cmd[start+1 : end], true
}
