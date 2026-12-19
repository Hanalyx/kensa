package aptabsent_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/aptabsent"
	"github.com/Hanalyx/kensa/internal/pkgstate/pkgstatetest"
)

func TestApply_RemovesPackage(t *testing.T) {
	tp := engine.NewFakeTransport()
	h := aptabsent.New()
	res, err := h.Apply(context.Background(), tp, api.Params{"name": "telnet"}, nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Success {
		t.Errorf("Success=false: %s", res.Detail)
	}
	if len(tp.Runs) != 1 || !strings.Contains(tp.Runs[0], "apt-get remove") {
		t.Errorf("expected apt-get remove; got %v", tp.Runs)
	}
	if !strings.Contains(tp.Runs[0], "telnet") {
		t.Errorf("expected package name in command; got %q", tp.Runs[0])
	}
}

func TestCapture_PackageInstalled(t *testing.T) {
	tp := pkgstatetest.New(t, pkgstatetest.Host{NoRPM: true, Debs: []pkgstatetest.Deb{
		{Abbrev: "ii ", Package: "dpkg", Version: "1.22.6ubuntu6"},
		{Abbrev: "ii ", Package: "telnet", Version: "0.17-42"},
	}})
	h := aptabsent.New()
	pre, err := h.Capture(context.Background(), tp, api.Params{"name": "telnet"})
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if pre.Data["pkg_installed"] != true || pre.Data["prior_version"] != "0.17-42" {
		t.Errorf("pkg_installed=%v prior_version=%v, want true 0.17-42", pre.Data["pkg_installed"], pre.Data["prior_version"])
	}
}

func TestCapture_PackageAbsent(t *testing.T) {
	tp := pkgstatetest.New(t, pkgstatetest.Host{NoRPM: true, Debs: []pkgstatetest.Deb{{Abbrev: "ii ", Package: "dpkg", Version: "1.22.6ubuntu6"}}})
	h := aptabsent.New()
	pre, err := h.Capture(context.Background(), tp, api.Params{"name": "telnet"})
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if pre.Data["pkg_installed"] != false {
		t.Errorf("pkg_installed=%v, want false", pre.Data["pkg_installed"])
	}
}

func TestRollback_NoOpWhenWasAbsent(t *testing.T) {
	tp := engine.NewFakeTransport()
	h := aptabsent.New()
	pre := &api.PreState{Data: map[string]interface{}{"name": "telnet", "pkg_installed": false}}
	res, err := h.Rollback(context.Background(), tp, pre)
	if err != nil || !res.Success {
		t.Fatalf("Rollback: err=%v success=%v", err, res.Success)
	}
	if len(tp.Runs) != 0 {
		t.Errorf("expected no-op; got %v", tp.Runs)
	}
}

// @spec handler-package-absent
// @ac AC-05
func TestRollback_ReinstallsWhenWasPresent(t *testing.T) {
	t.Log("// @spec handler-package-absent\n// @ac AC-05")
	tp := engine.NewFakeTransport()
	h := aptabsent.New()
	pre := &api.PreState{Data: map[string]interface{}{"name": "telnet", "pkg_installed": true, "prior_version": "0.17-44build1"}}
	res, err := h.Rollback(context.Background(), tp, pre)
	if err != nil || !res.Success {
		t.Fatalf("Rollback: err=%v success=%v", err, res.Success)
	}
	if len(tp.Runs) != 1 || tp.Runs[0] != "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends 'telnet=0.17-44build1'" {
		t.Errorf("expected the captured version reinstalled; got %v", tp.Runs)
	}
}

func TestHandler_SatisfiesCombinedHandler(t *testing.T) {
	var _ api.CombinedHandler = aptabsent.New()
}
