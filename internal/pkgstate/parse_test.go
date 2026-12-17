package pkgstate_test

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/pkgstate"
)

// rpmOut and debOut build a well-formed answer in which no other package
// provides aide; the cases below then break one part of it at a time.
// rpmProv and debProv set the provides answer too.
func rpmOut(db, dbExit, pkg, exit string) string {
	return rpmProv(db, dbExit, pkg, exit, rpmNoProv, "1")
}

func rpmProv(db, dbExit, pkg, exit, prov, provExit string) string {
	return db + "\nkensa-db-exit " + dbExit + "\n" + pkg + "\nkensa-exit " + exit + "\n" + prov + "\nkensa-prov-exit " + provExit
}

func debOut(db, dbExit, pkg, exit string) string {
	return debProv(db, dbExit, pkg, exit, debList, "0")
}

func debProv(db, dbExit, pkg, exit, prov, provExit string) string {
	return db + "\nkensa-db-exit " + dbExit + "\n" + pkg + "\nkensa-exit " + exit + "\n" + prov + "\nkensa-prov-exit " + provExit
}

const (
	rpmDB   = "kensa-db rpm"
	rpmAide = "kensa-pkg aide-0.16-100.el9.x86_64"
	rpmNo   = "package aide is not installed"
	debDB   = "kensa-db ii "
	debAide = "kensa-pkg ii |aide|0.18.6-2build2"
	debNo   = "dpkg-query: no packages found matching aide"

	// rpmNoProv is rpm's answer when nothing provides aide; debList is a
	// package listing in which nothing else provides it.
	rpmNoProv = "no package provides aide"
	debList   = "kensa-prov ii |dpkg|\nkensa-prov ii |hostname|"
)

type parseCase struct {
	name      string
	res       *api.CommandResult
	installed bool
	version   string
	refuse    bool
}

func runParse(t *testing.T, parse func(string, *api.CommandResult) (pkgstate.State, error), cases []parseCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st, err := parse("aide", c.res)
			if c.refuse {
				if !errors.Is(err, api.ErrCaptureIncomplete) {
					t.Fatalf("got %+v, %v; want api.ErrCaptureIncomplete", st, err)
				}
				if !utf8.ValidString(err.Error()) {
					t.Fatalf("error is not valid UTF-8: %q", err)
				}
				return
			}
			if err != nil || st.Installed != c.installed || st.Version != c.version {
				t.Fatalf("got %+v, %v; want installed %v version %q", st, err, c.installed, c.version)
			}
		})
	}
}

// @spec handler-package-present
// @ac AC-10
func TestParseRPMReadsOnlyTheExpectedLayout(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-10")
	ok := func(s string) *api.CommandResult { return &api.CommandResult{Stdout: s} }
	runParse(t, pkgstate.ParseRPM, []parseCase{
		{name: "installed", res: ok(rpmOut(rpmDB, "0", rpmAide, "0")), installed: true, version: "aide-0.16-100.el9.x86_64"},
		{name: "not installed", res: ok(rpmOut(rpmDB, "0", rpmNo, "1"))},
		{name: "ssh warning on the transport's stderr is ignored", res: &api.CommandResult{Stdout: rpmOut(rpmDB, "0", rpmNo, "1"),
			Stderr: "** WARNING: connection is not using a post-quantum key exchange algorithm."}},
		{name: "nil result", res: nil, refuse: true},
		{name: "shell exit not zero", res: &api.CommandResult{ExitCode: 1, Stdout: rpmOut(rpmDB, "0", rpmNo, "1")}, refuse: true},
		{name: "empty output", res: ok(""), refuse: true},
		{name: "no database status", res: ok(rpmDB + "\n" + rpmNo + "\nkensa-exit 1"), refuse: true},
		{name: "no package status", res: ok(rpmDB + "\nkensa-db-exit 0\n" + rpmNo), refuse: true},
		{name: "output after the end", res: ok(rpmOut(rpmDB, "0", rpmNo, "1") + "\nextra"), refuse: true},
		{name: "exit status not a number", res: ok(rpmOut(rpmDB, "0", rpmNo, "x")), refuse: true},
		{name: "exit status padded", res: ok(rpmOut(rpmDB, "0", rpmNo, " 1")), refuse: true},
		{name: "exit status with sign", res: ok(rpmOut(rpmDB, "0", rpmNo, "+1")), refuse: true},
		{name: "database probe failed", res: ok(rpmOut("package rpm is not installed", "1", rpmNo, "1")), refuse: true},
		{name: "database probe with errors", res: ok(rpmOut("error: cannot open Packages database in /var/lib/rpm\n"+rpmDB, "0", rpmNo, "1")), refuse: true},
		{name: "database probe names another package", res: ok(rpmOut("kensa-db bash", "0", rpmNo, "1")), refuse: true},
		{name: "not-installed text for another name", res: ok(rpmOut(rpmDB, "0", "package aide2 is not installed", "1")), refuse: true},
		{name: "not-installed text with exit 0", res: ok(rpmOut(rpmDB, "0", rpmNo, "0")), refuse: true},
		{name: "not-installed after an error line", res: ok(rpmOut(rpmDB, "0", "error: rpmdb: damaged\n"+rpmNo, "1")), refuse: true},
		{name: "installed with an error line", res: ok(rpmOut(rpmDB, "0", rpmAide+"\nwarning: something", "0")), refuse: true},
		{name: "installed line empty", res: ok(rpmOut(rpmDB, "0", "kensa-pkg ", "0")), refuse: true},
		{name: "exit 0 without a line", res: ok(rpmDB + "\nkensa-db-exit 0\nkensa-exit 0\n" + rpmNoProv + "\nkensa-prov-exit 1"), refuse: true},
		{name: "exit 2", res: ok(rpmOut(rpmDB, "0", rpmNo, "2")), refuse: true},
		{name: "missing tool", res: ok(rpmOut("sh: 1: rpm: not found", "127", "sh: 1: rpm: not found", "127")), refuse: true},
		{name: "long invalid diagnostic", res: ok(rpmOut(strings.Repeat("\xe0", 1000), "1", rpmNo, "1")), refuse: true},
		{name: "no provides status", res: ok(rpmDB + "\nkensa-db-exit 0\n" + rpmNo + "\nkensa-exit 1\n" + rpmNoProv), refuse: true},
		{name: "output after the provides status", res: ok(rpmOut(rpmDB, "0", rpmNo, "1") + "\n"), refuse: true},
		{name: "installed, provides lists itself", res: ok(rpmProv(rpmDB, "0", rpmAide, "0", "kensa-prov aide", "0")), installed: true, version: "aide-0.16-100.el9.x86_64"},
		{name: "installed, another package also provides it", res: ok(rpmProv(rpmDB, "0", rpmAide, "0", "kensa-prov aide\nkensa-prov aide-ng", "0")), installed: true, version: "aide-0.16-100.el9.x86_64"},
		{name: "not installed, another package provides it", res: ok(rpmProv(rpmDB, "0", rpmNo, "1", "kensa-prov s-nail", "0")), refuse: true},
		{name: "not installed, two providers", res: ok(rpmProv(rpmDB, "0", rpmNo, "1", "kensa-prov s-nail\nkensa-prov mailx-alt", "0")), refuse: true},
		{name: "provides query names another capability", res: ok(rpmProv(rpmDB, "0", rpmNo, "1", "no package provides aide2", "1")), refuse: true},
		{name: "provides exit 0 without a line", res: ok(rpmProv(rpmDB, "0", rpmNo, "1", "", "0")), refuse: true},
		{name: "provides line without its marker", res: ok(rpmProv(rpmDB, "0", rpmNo, "1", "s-nail", "0")), refuse: true},
		{name: "provides line empty", res: ok(rpmProv(rpmDB, "0", rpmNo, "1", "kensa-prov ", "0")), refuse: true},
		{name: "provides with an error line", res: ok(rpmProv(rpmDB, "0", rpmNo, "1", "error: rpmdb: damaged\n"+rpmNoProv, "1")), refuse: true},
		{name: "provides exit 2", res: ok(rpmProv(rpmDB, "0", rpmNo, "1", rpmNoProv, "2")), refuse: true},
	})
}

// @spec handler-package-present
// @ac AC-10
func TestParseDpkgReadsOnlyTheExpectedLayout(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-10")
	ok := func(s string) *api.CommandResult { return &api.CommandResult{Stdout: s} }
	runParse(t, pkgstate.ParseDpkg, []parseCase{
		{name: "installed", res: ok(debOut(debDB, "0", debAide, "0")), installed: true, version: "0.18.6-2build2"},
		{name: "unknown", res: ok(debOut(debDB, "0", debNo, "1"))},
		{name: "ssh warning on the transport's stderr is ignored", res: &api.CommandResult{Stdout: debOut(debDB, "0", debAide, "0"),
			Stderr: "** WARNING: connection is not using a post-quantum key exchange algorithm."}, installed: true, version: "0.18.6-2build2"},
		{name: "dpkg itself held", res: ok(debOut("kensa-db hi ", "0", debNo, "1"))},
		{name: "nil result", res: nil, refuse: true},
		{name: "shell exit not zero", res: &api.CommandResult{ExitCode: 255, Stdout: debOut(debDB, "0", debNo, "1")}, refuse: true},
		{name: "database probe exit 2", res: ok(debOut("dpkg-query: error: parsing file '/var/lib/dpkg/status' near line 0:", "2", debNo, "1")), refuse: true},
		{name: "dpkg not installed in its own database", res: ok(debOut("dpkg-query: no packages found matching dpkg", "1", debNo, "1")), refuse: true},
		{name: "dpkg half-configured", res: ok(debOut("kensa-db iF ", "0", debNo, "1")), refuse: true},
		{name: "dpkg reinstall required", res: ok(debOut("kensa-db iiR", "0", debNo, "1")), refuse: true},
		{name: "unknown for another name", res: ok(debOut(debDB, "0", "dpkg-query: no packages found matching aide2", "1")), refuse: true},
		{name: "unknown with exit 0", res: ok(debOut(debDB, "0", debNo, "0")), refuse: true},
		{name: "other package's line", res: ok(debOut(debDB, "0", "kensa-pkg ii |aide-common|1.0", "0")), refuse: true},
		{name: "status too short", res: ok(debOut(debDB, "0", "kensa-pkg ii|aide|1.0", "0")), refuse: true},
		{name: "fields missing", res: ok(debOut(debDB, "0", "kensa-pkg ii |aide", "0")), refuse: true},
		{name: "no marker", res: ok(debOut(debDB, "0", "ii |aide|1.0", "0")), refuse: true},
		{name: "error exit with a line", res: ok(debOut(debDB, "0", debAide, "2")), refuse: true},
		{name: "unknown selection, installed", res: ok(debOut(debDB, "0", "kensa-pkg ui |aide|1.0", "0")), refuse: true},
		{name: "purge selected, installed", res: ok(debOut(debDB, "0", "kensa-pkg pi |aide|1.0", "0")), refuse: true},
		{name: "triggers pending", res: ok(debOut(debDB, "0", "kensa-pkg it |aide|1.0", "0")), refuse: true},
		{name: "half-installed", res: ok(debOut(debDB, "0", "kensa-pkg iH |aide|1.0", "0")), refuse: true},
		{name: "removed, config files", res: ok(debOut(debDB, "0", "kensa-pkg rc |aide|1.0", "0"))},
		{name: "install selected, not installed", res: ok(debOut(debDB, "0", "kensa-pkg in |aide|", "0"))},
		{name: "held, config files", res: ok(debOut(debDB, "0", "kensa-pkg hc |aide|1.0", "0")), refuse: true},
		{name: "config files, reinstall required", res: ok(debOut(debDB, "0", "kensa-pkg rcR|aide|1.0", "0")), refuse: true},
		{name: "no provides status", res: ok(debDB + "\nkensa-db-exit 0\n" + debNo + "\nkensa-exit 1\n" + debList), refuse: true},
		{name: "unknown, installed package provides it", res: ok(debProv(debDB, "0", debNo, "1", "kensa-prov ii |aide-ng|aide, aide-common", "0")), refuse: true},
		{name: "unknown, provides with version", res: ok(debProv(debDB, "0", debNo, "1", "kensa-prov ii |aide-ng|aide (= 1.0)", "0")), refuse: true},
		{name: "unknown, provides with arch", res: ok(debProv(debDB, "0", debNo, "1", "kensa-prov ii |aide-ng|libfoo, aide:any", "0")), refuse: true},
		{name: "unknown, held provider", res: ok(debProv(debDB, "0", debNo, "1", "kensa-prov hi |aide-ng|aide", "0")), refuse: true},
		{name: "unknown, half-installed provider", res: ok(debProv(debDB, "0", debNo, "1", "kensa-prov iU |aide-ng|aide", "0")), refuse: true},
		{name: "config files, installed package provides it", res: ok(debProv(debDB, "0", "kensa-pkg rc |aide|1.0", "0", "kensa-prov ii |aide-ng|aide", "0")), refuse: true},
		{name: "unknown, provider removed with config files", res: ok(debProv(debDB, "0", debNo, "1", "kensa-prov rc |aide-ng|aide", "0"))},
		{name: "unknown, provider not installed", res: ok(debProv(debDB, "0", debNo, "1", "kensa-prov un |aide-ng|aide", "0"))},
		{name: "unknown, a provides name that only starts with it", res: ok(debProv(debDB, "0", debNo, "1", "kensa-prov ii |aide-ng|aide-common, aidex", "0"))},
		{name: "installed, another package also provides it", res: ok(debProv(debDB, "0", debAide, "0", "kensa-prov ii |aide|\nkensa-prov ii |aide-ng|aide", "0")), installed: true, version: "0.18.6-2build2"},
		{name: "provides listing failed", res: ok(debProv(debDB, "0", debNo, "1", "dpkg-query: error: something", "2")), refuse: true},
		// A listing that fails with only well-formed lines, or none, is refused
		// by its exit status alone: a listing cut short at a line boundary can
		// have dropped the provider's line.
		{name: "provides listing failed with no output", res: ok(debDB + "\nkensa-db-exit 0\n" + debNo + "\nkensa-exit 1\nkensa-prov-exit 2"), refuse: true},
		{name: "provides listing killed after a well-formed line", res: ok(debProv(debDB, "0", debNo, "1", "kensa-prov ii |dpkg|", "143")), refuse: true},
		{name: "installed, provides listing failed", res: ok(debProv(debDB, "0", debAide, "0", "kensa-prov ii |aide|", "2")), refuse: true},
		{name: "provides line without its marker", res: ok(debProv(debDB, "0", debNo, "1", "ii |aide-ng|aide", "0")), refuse: true},
		{name: "provides line with a short status", res: ok(debProv(debDB, "0", debNo, "1", "kensa-prov ii|aide-ng|aide", "0")), refuse: true},
		{name: "provides line without fields", res: ok(debProv(debDB, "0", debNo, "1", "kensa-prov ii |aide-ng", "0")), refuse: true},
		{name: "provides line without a package", res: ok(debProv(debDB, "0", debNo, "1", "kensa-prov ii ||aide", "0")), refuse: true},
	})
}

// A name either query would not resolve as the package manager does sends
// nothing to the host.
//
// @spec handler-package-present
// @ac AC-10
func TestQueriesRefuseNamesThePackageManagerResolvesDifferently(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-10")
	for _, name := range []string{"", "aid*", "aide?", "[a]ide", "/usr/sbin/aide", "-x", "--all", "aide >= 1", "aide(x86-64)", "a b", "a'b", "a;b", "a\nb", "ai\x00de"} {
		if _, err := pkgstate.RPMQuery(name); !errors.Is(err, api.ErrCaptureIncomplete) {
			t.Errorf("RPMQuery(%q) = %v; want api.ErrCaptureIncomplete", name, err)
		}
		if _, err := pkgstate.DpkgQuery(name); !errors.Is(err, api.ErrCaptureIncomplete) {
			t.Errorf("DpkgQuery(%q) = %v; want api.ErrCaptureIncomplete", name, err)
		}
	}
	for _, name := range []string{"aide", "libstdc++", "python3.12", "kernel-5.14.0", "aide.x86_64", "xorg-x11-server-Xorg", "NetworkManager"} {
		if _, err := pkgstate.RPMQuery(name); err != nil {
			t.Errorf("RPMQuery(%q): %v", name, err)
		}
	}
	for _, name := range []string{"aide", "libstdc++6", "python3.12", "aide:amd64", "g++-13"} {
		if _, err := pkgstate.DpkgQuery(name); err != nil {
			t.Errorf("DpkgQuery(%q): %v", name, err)
		}
	}
	for _, name := range []string{"NetworkManager", "aide:AMD64", "aide.x86_64:amd64:i386"} {
		if _, err := pkgstate.DpkgQuery(name); !errors.Is(err, api.ErrCaptureIncomplete) {
			t.Errorf("DpkgQuery(%q) = %v; want api.ErrCaptureIncomplete", name, err)
		}
	}
}

// The provider refusal names the provider and says only what was measured:
// dnf can act on the provider, and apt's handling of a provided name was not
// measured, so the reason must not claim that apt acts on the provider.
//
// @spec handler-package-present
// @ac AC-10
func TestProviderRefusalStatesOnlyTheMeasuredReason(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-10")
	ok := func(s string) *api.CommandResult { return &api.CommandResult{Stdout: s} }
	for _, c := range []struct {
		name, provider string
		parse          func(string, *api.CommandResult) (pkgstate.State, error)
		res            *api.CommandResult
	}{
		{"rpm", "s-nail", pkgstate.ParseRPM, ok(rpmProv(rpmDB, "0", rpmNo, "1", "kensa-prov s-nail", "0"))},
		{"dpkg", "aide-ng", pkgstate.ParseDpkg, ok(debProv(debDB, "0", debNo, "1", "kensa-prov ii |aide-ng|aide", "0"))},
	} {
		_, err := c.parse("aide", c.res)
		if !errors.Is(err, api.ErrCaptureIncomplete) {
			t.Fatalf("%s: err = %v; want api.ErrCaptureIncomplete", c.name, err)
		}
		msg := err.Error()
		for _, want := range []string{"installed package " + c.provider + " provides it", "may act on that provider", "does not change it"} {
			if !strings.Contains(msg, want) {
				t.Errorf("%s: reason %q lacks %q", c.name, msg, want)
			}
		}
		if strings.Contains(msg, "apt would") || strings.Contains(msg, "dnf or apt") {
			t.Errorf("%s: reason %q claims apt behavior that was not measured", c.name, msg)
		}
	}
}
