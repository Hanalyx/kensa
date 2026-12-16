package rules_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/detect"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/aptpresent"
	"github.com/Hanalyx/kensa/internal/handlers/packagepresent"
	"github.com/Hanalyx/kensa/internal/mechanism"
	"github.com/Hanalyx/kensa/internal/rule"
)

// TestRsyslogInstallRefusal checks both implementations of the shipped rule.
// @spec handler-package-present
// @ac AC-07
func TestRsyslogInstallRefusal(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-07")
	r := loadCorpus(t)["rsyslog-installed"]
	for _, tc := range []struct {
		name    string
		caps    api.CapabilitySet
		release string
	}{
		{"ubuntu", api.CapabilitySet{"apt": true}, "ID=ubuntu"},
		{"apt unavailable", api.CapabilitySet{"apt": false}, "ID=ubuntu"},
		{"unknown capabilities", nil, "ID=ubuntu"},
		{"unknown platform", nil, ""},
		{"rpm platform", nil, "ID=rocky\nVERSION_ID=9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			impl, err := rule.Select(r, tc.caps)
			if err != nil {
				t.Fatal(err)
			}
			tp := engine.NewFakeTransport()
			tp.Results[detect.OSReleaseCommand] = &api.CommandResult{Stdout: tc.release}
			m := impl.Remediation
			var h api.CombinedHandler
			switch m.Mechanism {
			case "apt_present":
				h = aptpresent.New()
			case "package_present":
				h = packagepresent.New()
			default:
				t.Fatal(m.Mechanism)
			}
			ctx := context.Background()
			for label, output := range map[string]string{
				"empty":      "",
				"diagnostic": "error: cannot open Packages database\n",
				"absent":     "package rsyslog is not installed\n",
			} {
				t.Run(label, func(t *testing.T) {
					tp.Respond = func(string) (*api.CommandResult, bool) { return &api.CommandResult{Stdout: output}, true }
					pre, err := h.Capture(ctx, tp, m.Params)
					if err != nil || pre == nil {
						t.Fatalf("capture: %+v %v", pre, err)
					}
					raw, err := json.Marshal(pre)
					if err != nil {
						t.Fatal(err)
					}
					var recovered api.PreState
					if err := json.Unmarshal(raw, &recovered); err != nil {
						t.Fatal(err)
					}
					if !recovered.Capturable || recovered.Mechanism != h.Name() || len(recovered.Data) != 1 || recovered.Data["preinstalled_name"] != "rsyslog" {
						t.Fatalf("unsafe journal: %s", raw)
					}
					for _, state := range []*api.PreState{nil, &recovered, {Data: map[string]any{"name": "rsyslog", "pkg_installed": false}}} {
						result, err := h.Apply(ctx, tp, m.Params, state)
						if result != nil || !errors.Is(err, api.ErrRefused) || !strings.Contains(err.Error(), "rsyslog") {
							t.Fatalf("apply: %+v, %v", result, err)
						}
					}
					// Recovery may run even if Apply never started.
					rollback, err := h.Rollback(ctx, tp, &recovered)
					if err != nil || rollback == nil || !rollback.Success {
						t.Fatalf("rollback: %+v, %v", rollback, err)
					}
					// A stray legacy absence flag must never authorize removal.
					recovered.Data["name"] = "rsyslog"
					recovered.Data["pkg_installed"] = false
					rollback, err = h.Rollback(ctx, tp, &recovered)
					if err != nil || rollback == nil || !rollback.Success {
						t.Fatalf("rollback with legacy fields: %+v, %v", rollback, err)
					}
					if len(tp.Runs) != 0 {
						t.Fatalf("unexpected commands %v", tp.Runs)
					}
				})
			}
		})
	}
}

// TestPackageInstallCompatibility covers unguarded custom rule calls and
// rejects ambiguous input before a transport can run.
// @spec handler-package-present
// @ac AC-08
func TestPackageInstallCompatibility(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-08")
	for _, tc := range []struct {
		h       api.CombinedHandler
		command string
	}{
		{aptpresent.New(), "apt-get install"},
		{packagepresent.New(), "dnf install"},
	} {
		t.Run(tc.h.Name(), func(t *testing.T) {
			for _, p := range []api.Params{{"name": "rsyslog", "preinstalled_name": "rsyslog"}, {"preinstalled_name": false}, {"preinstalled_name": ""}} {
				tr := engine.NewFakeTransport()
				if pre, err := tc.h.Capture(context.Background(), tr, p); err == nil || pre != nil {
					t.Fatalf("captured invalid %v", p)
				}
				result, err := tc.h.Apply(context.Background(), tr, p, nil)
				if err == nil || result != nil || len(tr.Runs) != 0 {
					t.Fatalf("accepted invalid %v", p)
				}
			}
			if len(mechanism.ValidateParams(tc.h.Name(), []string{"name", "preinstalled_name"})) == 0 {
				t.Fatal("accepted conflicting package names")
			}
			tr := engine.NewFakeTransport()
			result, err := tc.h.Apply(context.Background(), tr, api.Params{"name": "rsyslog"}, nil)
			if err != nil || result == nil || !result.Success || len(tr.Runs) != 1 || !strings.Contains(tr.Runs[0], tc.command+" -y 'rsyslog'") {
				t.Fatalf("custom package call changed: %v %v", tr.Runs, err)
			}
		})
	}
}
