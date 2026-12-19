package aptpresent_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/aptpresent"
	"github.com/Hanalyx/kensa/internal/pkgstate/pkgstatetest"
)

func TestApply_InstallsPackage(t *testing.T) {
	tp := engine.NewFakeTransport()
	h := aptpresent.New()
	res, err := h.Apply(context.Background(), tp, api.Params{"name": "aide"}, nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Success {
		t.Errorf("Success=false: %s", res.Detail)
	}
	if len(tp.Runs) != 1 || !strings.Contains(tp.Runs[0], "apt-get install") {
		t.Errorf("expected apt-get install; got %v", tp.Runs)
	}
	if !strings.Contains(tp.Runs[0], "aide") {
		t.Errorf("expected package name in command; got %q", tp.Runs[0])
	}
}

func TestCapture_PackageInstalled(t *testing.T) {
	tp := pkgstatetest.New(t, pkgstatetest.Host{NoRPM: true, Debs: []pkgstatetest.Deb{
		{Abbrev: "ii ", Package: "dpkg", Version: "1.22.6ubuntu6"},
		{Abbrev: "ii ", Package: "aide", Version: "0.17.4-1"},
	}})
	h := aptpresent.New()
	pre, err := h.Capture(context.Background(), tp, api.Params{"name": "aide"})
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if pre.Data["pkg_installed"] != true {
		t.Errorf("pkg_installed=%v, want true", pre.Data["pkg_installed"])
	}
	if pre.Data["prior_version"] != "0.17.4-1" {
		t.Errorf("prior_version=%v, want 0.17.4-1", pre.Data["prior_version"])
	}
}

func TestCapture_PackageAbsent(t *testing.T) {
	tp := pkgstatetest.New(t, pkgstatetest.Host{NoRPM: true, Debs: []pkgstatetest.Deb{{Abbrev: "ii ", Package: "dpkg", Version: "1.22.6ubuntu6"}}})
	h := aptpresent.New()
	pre, err := h.Capture(context.Background(), tp, api.Params{"name": "aide"})
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if pre.Data["pkg_installed"] != false {
		t.Errorf("pkg_installed=%v, want false", pre.Data["pkg_installed"])
	}
}

func TestRollback_NoOpWhenWasInstalled(t *testing.T) {
	tp := engine.NewFakeTransport()
	h := aptpresent.New()
	pre := &api.PreState{Data: map[string]interface{}{"name": "aide", "pkg_installed": true}}
	res, err := h.Rollback(context.Background(), tp, pre)
	if err != nil || !res.Success {
		t.Fatalf("Rollback: err=%v success=%v", err, res.Success)
	}
	if len(tp.Runs) != 0 {
		t.Errorf("expected no-op; got %v", tp.Runs)
	}
}

// Rollback removes exactly the packages the install added and purges those
// dpkg did not know at capture; a dependency installed before stays.
//
// @spec handler-package-present
// @ac AC-05
func TestRollback_RemovesWhenWasAbsent(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-05")
	pre := &api.PreState{Data: map[string]interface{}{
		"name": "aide", "pkg_installed": false, "prior_version": "",
		"installed_set": []interface{}{"dpkg:amd64 ii 1.22.6ubuntu6", "libpre:all ii 2.0-1"},
		"install_plan":  []interface{}{"aide:amd64 0.18.6-2build2", "libdep:amd64 1.0-1"},
	}}
	m := pkgstatetest.NewModel(t, false, map[string]string{"libpre:all": "ii 2.0-1", "aide:amd64": "ii 0.18.6-2build2", "libdep:amd64": "ii 1.0-1"})
	res, err := aptpresent.New().Rollback(context.Background(), m, pre)
	if err != nil || !res.Success {
		t.Fatalf("Rollback: err=%v result=%+v", err, res)
	}
	runs := m.Runs()
	want := "LC_ALL=C; export LC_ALL; DEBIAN_FRONTEND=noninteractive; export DEBIAN_FRONTEND; apt-get remove -y 'aide' 'libdep' && dpkg --purge 'aide' 'libdep'"
	if len(runs) != 4 || !strings.Contains(runs[1], "dpkg -L 'aide' 'libdep'") || !strings.Contains(runs[2], "apt-get -s remove 'aide' 'libdep'") || runs[3] != want {
		t.Fatalf("got %q, want the package list, the list of their files, the removal simulation, then %q", runs, want)
	}
	after := m.Snapshot()
	if _, ok := after["libpre:all"]; !ok || len(after) != 2 {
		t.Errorf("after the rollback: %v", after)
	}
}

func TestHandler_SatisfiesCombinedHandler(t *testing.T) {
	var _ api.CombinedHandler = aptpresent.New()
}
