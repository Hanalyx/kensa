package rules_test

import (
	"context"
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
		allow   bool
	}{
		{"ubuntu", api.CapabilitySet{"apt": true}, "ID=ubuntu", false},
		{"apt unavailable", api.CapabilitySet{"apt": false}, "ID=ubuntu", false},
		{"unknown capabilities", nil, "ID=ubuntu", false},
		{"unknown platform", nil, "", false},
		{"rpm platform", nil, "ID=rocky\nVERSION_ID=9", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			impl, err := rule.Select(r, tc.caps)
			if err != nil {
				t.Fatal(err)
			}
			tp := engine.NewFakeTransport()
			tp.Results[detect.OSReleaseCommand] = &api.CommandResult{Stdout: tc.release}
			m := impl.Remediation
			var h api.Handler
			switch m.Mechanism {
			case "apt_present":
				h = aptpresent.New()
			case "package_present":
				h = packagepresent.New()
			default:
				t.Fatal(m.Mechanism)
			}
			result, err := h.Apply(context.Background(), tp, m.Params, nil)
			if tc.allow {
				if err != nil || result == nil || !result.Success || len(tp.Runs) == 0 || !strings.Contains(tp.Runs[len(tp.Runs)-1], "dnf install -y 'rsyslog'") {
					t.Fatalf("unexpected RPM path: %v %v", tp.Runs, err)
				}
				return
			}
			if result != nil || !errors.Is(err, api.ErrRefused) || !strings.Contains(err.Error(), "rsyslog") {
				t.Errorf("expected refusal, got %+v, %v", result, err)
			}
			for _, cmd := range tp.Runs {
				if cmd != detect.OSReleaseCommand {
					t.Errorf("unexpected command %q", cmd)
				}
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
		h            api.Handler
		key, command string
	}{
		{aptpresent.New(), "preinstalled_name", "apt-get install"},
		{packagepresent.New(), "rhel_name", "dnf install"},
	} {
		t.Run(tc.h.Name(), func(t *testing.T) {
			for _, p := range []api.Params{{"name": "rsyslog", tc.key: "rsyslog"}, {tc.key: false}, {tc.key: ""}} {
				tr := engine.NewFakeTransport()
				result, err := tc.h.Apply(context.Background(), tr, p, nil)
				if err == nil || result != nil || len(tr.Runs) != 0 {
					t.Fatalf("accepted invalid %v", p)
				}
			}
			if len(mechanism.ValidateParams(tc.h.Name(), []string{"name", tc.key})) == 0 {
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

func TestRestrictedRPMRequiresPlatformEvidence(t *testing.T) {
	for _, release := range []api.CommandResult{{ExitCode: 1}, {Stdout: "ID=ubuntu"}, {Stdout: ""}} {
		tp := engine.NewFakeTransport()
		tp.Results[detect.OSReleaseCommand] = &release
		h := packagepresent.New()
		p := api.Params{"rhel_name": "rsyslog"}
		if pre, err := h.Capture(context.Background(), tp, p); pre != nil || err == nil {
			t.Fatalf("unconfirmed RPM capture: %+v, %v", pre, err)
		}
		if step, err := h.Apply(context.Background(), tp, p, nil); step != nil || !errors.Is(err, api.ErrRefused) {
			t.Fatalf("unconfirmed RPM apply: %+v, %v", step, err)
		}
		for _, cmd := range tp.Runs {
			if cmd != detect.OSReleaseCommand {
				t.Fatalf("unexpected command %q", cmd)
			}
		}
	}
}
