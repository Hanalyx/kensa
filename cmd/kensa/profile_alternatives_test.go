package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/detect"
	"github.com/Hanalyx/kensa/internal/rule"
)

// TestProfileAlternatives checks the explicit input examples in the guide.
// A compatible selection alone says nothing about compliance on a host.
func TestProfileAlternatives(t *testing.T) {
	root := filepath.Join("..", "..", "rules")
	paths, err := filepath.Glob(filepath.Join(root, "*", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var all []*api.Rule
	byID := map[string]string{}
	for _, path := range paths {
		r, err := rule.ParseFile(path)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, r)
		byID[r.ID] = path
	}
	for _, tc := range []struct {
		profile, version, desktop string
		pairs                     int
	}{
		{"cis_rhel8", "8", "gdm-disable-user-list", 5},
		{"cis_rhel9", "9", "gdm-disable-user-list", 8},
		{"cis_rhel10", "10", "gdm-disable-user-list", 4},
		{"stig_rhel8", "8", "gdm-disable-user-list", 2},
		{"stig_rhel10", "10", "gdm-smartcard-removal-lock", 6},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			mapped := filterRulesByFramework(all, tc.profile)
			full := rule.Resolve(mapped)
			if len(full.Conflicts) != tc.pairs {
				t.Fatalf("conflict pairs: got %v, want %d", full.Conflicts, tc.pairs)
			}
			for _, pair := range full.Conflicts {
				if pair.RuleID == "gdm-removed" || pair.ConflictsWith == "gdm-removed" {
					continue
				}
				if tc.profile != "stig_rhel10" || (pair.RuleID != "ssh-crypto-policy" && pair.ConflictsWith != "ssh-crypto-policy") {
					t.Fatalf("undocumented conflict %v", pair)
				}
			}
			rig := newNoConnectRig(t)
			before := storeRows(t, rig.db)
			code, _, stderr := runCLICapture(t, "--db", rig.db, "remediate", "--rules-dir", root,
				"--framework", tc.profile, "--host=127.0.0.1", "--port="+rig.port, "--user=fixture")
			rig.nothingRan(t, before)
			if code != 2 {
				t.Fatalf("exit %d, want 2: %s", code, stderr)
			}
			if !strings.Contains(stderr, "refusing to remediate") || !strings.Contains(stderr, "gdm-removed") {
				t.Fatalf("expected conflict refusal: %s", stderr)
			}
			for _, desktop := range []bool{true, false} {
				gdm, mechanism := "gdm-removed", "package_absent"
				if desktop {
					gdm, mechanism = tc.desktop, "dconf_set"
				}
				alternatives := [][]string{{gdm}}
				if tc.profile == "stig_rhel10" {
					alternatives = [][]string{
						{gdm, "pkg-openssh-server-present", "ssh-crypto-policy"},
						{gdm, "pkg-openssh-server-present", "ssh-ciphers-fips", "ssh-macs-fips"},
					}
				}
				for _, ids := range alternatives {
					checkProfileSubset(t, byID, ids, tc.profile, tc.version, desktop, gdm, mechanism)
				}
			}
		})
	}
}

func checkProfileSubset(t *testing.T, byID map[string]string, ids []string, profile, version string, desktop bool, gdm, mechanism string) {
	t.Helper()
	var files []string
	for _, id := range ids {
		files = append(files, byID[id])
	}
	chosen, skips, err := loadRulesFromDirOrFiles("", files, nil)
	if err != nil || len(skips) != 0 {
		t.Fatalf("%v: %v skips %v", ids, err, skips)
	}
	plan := rule.Resolve(chosen)
	if len(plan.Conflicts)+len(plan.Cycles)+len(plan.Skipped) != 0 || len(plan.Order) != len(ids) {
		t.Fatalf("invalid selection for %v", ids)
	}
	seen := map[string]bool{}
	for _, r := range plan.Order {
		if !slices.Contains(ids, r.ID) || seen[r.ID] {
			t.Fatalf("unexpected or duplicate %s", r.ID)
		}
		if !detect.AppliesTo(r.Platforms, detect.OSInfo{Family: "rhel", Version: version}) {
			t.Fatalf("%s does not apply", r.ID)
		}
		for _, dep := range r.DependsOn {
			if !seen[dep] {
				t.Fatalf("missing prerequisite %s before %s", dep, r.ID)
			}
		}
		impl, err := rule.Select(r, api.CapabilitySet{"gdm": desktop})
		if err != nil {
			t.Fatal(err)
		}
		if len(filterRulesByFramework([]*api.Rule{r}, profile)) != 1 {
			t.Fatalf("%s has no mapping to %s", r.ID, profile)
		}
		if r.ID == gdm && impl.Remediation.Mechanism != mechanism {
			t.Fatalf("unexpected %s mechanism", gdm)
		}
		seen[r.ID] = true
	}
	t.Logf("explicit %v", ids)
}
