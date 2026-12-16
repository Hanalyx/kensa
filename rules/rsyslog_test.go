package rules_test

import (
	"slices"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/detect"
	"github.com/Hanalyx/kensa/internal/rule"
)

func TestRsyslogPrerequisite(t *testing.T) {
	corpus := loadCorpus(t)
	const pkg = "rsyslog-installed"
	required := []string{pkg, "rsyslog-service-enabled", "rsyslog-remote-access-monitored"}
	for _, id := range required {
		if corpus[id] == nil {
			t.Fatalf("missing %s", id)
		}
		if id != pkg && !slices.Contains(corpus[id].DependsOn, pkg) {
			t.Errorf("%s dependencies %v omit %s", id, corpus[id].DependsOn, pkg)
		}
		for _, dep := range corpus[id].DependsOn {
			if corpus[dep] == nil {
				t.Errorf("%s has unknown dependency %s", id, dep)
			}
		}
	}
	for _, family := range []string{"rhel", "rocky", "almalinux", "ol", "ubuntu"} {
		versions := []string{"8", "9", "10"}
		if family == "ubuntu" {
			versions = []string{"22", "24", "26"}
		}
		for _, version := range versions {
			t.Run(family+version, func(t *testing.T) {
				host := detect.OSInfo{Family: family, Version: version}
				for _, id := range required {
					if !detect.AppliesTo(corpus[id].Platforms, host) {
						t.Errorf("%s excluded", id)
					}
				}
				for _, id := range required[1:] {
					plan := rule.Resolve([]*api.Rule{corpus[id], corpus[pkg]})
					if len(plan.Order) != 2 || plan.Order[0].ID != pkg || len(plan.Conflicts)+len(plan.Cycles) != 0 {
						t.Errorf("expected %s before %s", pkg, id)
					}
				}
			})
		}
	}
	for _, host := range []detect.OSInfo{{Family: "ubuntu", Version: "20"}, {Family: "rhel", Version: "7"}, {Family: "debian", Version: "12"}} {
		if detect.AppliesTo(corpus[pkg].Platforms, host) {
			t.Errorf("unexpected eligibility for %v", host)
		}
	}
	for apt, want := range map[bool]string{false: "package_present", true: "apt_present"} {
		impl, err := rule.Select(corpus[pkg], api.CapabilitySet{"apt": apt})
		if err != nil {
			t.Fatal(err)
		}
		key := "rhel_name"
		if apt {
			key = "preinstalled_name"
		}
		if _, ok := impl.Remediation.Params["name"]; ok {
			t.Fatal("restricted remediation carries unrestricted name")
		}
		if impl.Check.Method != "package_state" || impl.Check.Params["name"] != "rsyslog" || impl.Check.Params["state"] != "present" || impl.Remediation.Mechanism != want || impl.Remediation.Params[key] != "rsyslog" {
			t.Errorf("apt=%v: unexpected implementation %+v", apt, impl)
		}
	}
}
