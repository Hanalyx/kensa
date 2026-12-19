package packageabsent_test

import (
	"context"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/packageabsent"
	"github.com/Hanalyx/kensa/internal/pkgstate/pkgstatetest"
)

// @spec handler-package-absent
// @ac AC-01
func TestApply_AC01_RunsDnfRemove(t *testing.T) {
	t.Log("// @spec handler-package-absent")
	t.Log("// @ac AC-01")
	tp := engine.NewFakeTransport()
	h := packageabsent.New()
	res, err := h.Apply(context.Background(), tp, api.Params{"name": "telnet"}, nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Success {
		t.Errorf("Success=false: %s", res.Detail)
	}
	if tp.Runs[0] != "dnf remove -y --setopt=clean_requirements_on_remove=False 'telnet'" {
		t.Errorf("got %q, want dnf remove -y --setopt=clean_requirements_on_remove=False telnet", tp.Runs[0])
	}
}

// @spec handler-package-absent
// @ac AC-02
func TestApply_AC02_IsIdempotent(t *testing.T) {
	t.Log("// @spec handler-package-absent")
	t.Log("// @ac AC-02")
	tp := engine.NewFakeTransport()
	h := packageabsent.New()
	for i := 0; i < 3; i++ {
		res, err := h.Apply(context.Background(), tp, api.Params{"name": "telnet"}, nil)
		if err != nil || !res.Success {
			t.Fatalf("invocation %d: err=%v success=%v", i+1, err, res.Success)
		}
	}
}

// @spec handler-package-absent
// @ac AC-03
func TestCapture_AC03_RecordsInstalledPackage(t *testing.T) {
	t.Log("// @spec handler-package-absent")
	t.Log("// @ac AC-03")
	tp := pkgstatetest.New(t, pkgstatetest.Host{NoDpkg: true, RPMs: []pkgstatetest.RPM{
		{Name: "rpm", Version: "4.16.1.3", Release: "39.el9", Arch: "x86_64"},
		{Name: "telnet", Version: "0.17", Release: "85.el9", Arch: "x86_64"},
	}})
	h := packageabsent.New()
	pre, err := h.Capture(context.Background(), tp, api.Params{"name": "telnet"})
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if pre.Data["pkg_installed"] != true {
		t.Errorf("pkg_installed=%v, want true", pre.Data["pkg_installed"])
	}
	if pre.Data["prior_version"] != "telnet-0.17-85.el9.x86_64" {
		t.Errorf("prior_version=%v, want telnet-0.17-85.el9.x86_64", pre.Data["prior_version"])
	}
}

// @spec handler-package-absent
// @ac AC-04
func TestCapture_AC04_RecordsNotInstalledPackage(t *testing.T) {
	t.Log("// @spec handler-package-absent")
	t.Log("// @ac AC-04")
	tp := pkgstatetest.New(t, pkgstatetest.Host{NoDpkg: true, RPMs: []pkgstatetest.RPM{{Name: "rpm", Version: "4.16.1.3", Release: "39.el9", Arch: "x86_64"}}})
	h := packageabsent.New()
	pre, err := h.Capture(context.Background(), tp, api.Params{"name": "rsh"})
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if pre.Data["pkg_installed"] != false {
		t.Errorf("pkg_installed=%v, want false", pre.Data["pkg_installed"])
	}
}

// @spec handler-package-absent
// @ac AC-05
func TestRollback_AC05_ReinstallsPackageWhenPresentAtCapture(t *testing.T) {
	t.Log("// @spec handler-package-absent")
	t.Log("// @ac AC-05")
	tp := engine.NewFakeTransport()
	h := packageabsent.New()
	pre := &api.PreState{
		Data: map[string]interface{}{
			"name":          "telnet",
			"pkg_installed": true,
			"prior_version": "telnet-0.17-85.el9.x86_64",
		},
	}
	res, err := h.Rollback(context.Background(), tp, pre)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if !res.Success {
		t.Errorf("Success=false: %s", res.Detail)
	}
	if len(tp.Runs) != 1 || tp.Runs[0] != "dnf install -y --setopt=install_weak_deps=False 'telnet-0.17-85.el9.x86_64'" {
		t.Errorf("got %q, want the captured version reinstalled: dnf install -y --setopt=install_weak_deps=False telnet-0.17-85.el9.x86_64", tp.Runs)
	}
}

// @spec handler-package-absent
// @ac AC-06
func TestRollback_AC06_NoOpWhenAbsentAtCapture(t *testing.T) {
	t.Log("// @spec handler-package-absent")
	t.Log("// @ac AC-06")
	tp := engine.NewFakeTransport()
	h := packageabsent.New()
	pre := &api.PreState{
		Data: map[string]interface{}{
			"name":          "rsh",
			"pkg_installed": false,
		},
	}
	res, err := h.Rollback(context.Background(), tp, pre)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if !res.Success {
		t.Errorf("Success=false: %s", res.Detail)
	}
	if len(tp.Runs) != 0 {
		t.Errorf("got %d Run calls, want 0 (no-op rollback)", len(tp.Runs))
	}
}

func TestHandler_SatisfiesCombinedHandler(t *testing.T) {
	var _ api.CombinedHandler = packageabsent.New()
}
