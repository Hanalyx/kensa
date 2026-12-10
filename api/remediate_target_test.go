package api

import (
	"context"
	"reflect"
	"testing"
)

// targetBackend implements every scanner surface, including
// ScannerWithTarget, and records which one it was given.
type targetBackend struct {
	overridesBackend
	targets []RemediationTarget
}

func (b *targetBackend) RemediateForTarget(_ context.Context, _ Transport, target RemediationTarget, _ []*Rule) (*RemediationResult, error) {
	b.targets = append(b.targets, target)
	return &RemediationResult{HostID: "backend"}, nil
}

// TestRemediatePrefersTarget: a scanner implementing ScannerWithTarget gets a
// target built from the connected HostConfig, for nil, empty and non-empty
// capabilities, and neither legacy method runs.
//
// @spec remediation-host-id
// @ac AC-01
func TestRemediatePrefersTarget(t *testing.T) {
	t.Run("remediation-host-id/AC-01", func(t *testing.T) {
		for name, caps := range map[string]CapabilitySet{
			"nil":      nil,
			"empty":    {},
			"override": {"sysctl": true},
		} {
			t.Run(name, func(t *testing.T) {
				backend := &targetBackend{}
				factory := &dispatchFactory{t: t}
				k, err := New(Config{Scanner: backend, TransportFactory: factory})
				if err != nil {
					t.Fatal(err)
				}
				host := HostConfig{
					Hostname: "target", FleetID: "fleet-1", HostUUID: "uuid-1", Capabilities: caps,
					User: "operator", Password: "not-for-the-scanner", SudoPassword: "not-for-the-scanner-either",
				}
				res, err := k.Remediate(context.Background(), host, nil)
				if err != nil || res == nil || res.HostID != "target" {
					t.Fatalf("result %+v, error %v; want HostID target", res, err)
				}
				if len(factory.seen) != 1 || !reflect.DeepEqual(factory.seen[0], host) {
					t.Fatalf("connected %+v, want %+v", factory.seen, host)
				}
				want := []RemediationTarget{{HostID: "target", FleetID: "fleet-1", HostUUID: "uuid-1", Capabilities: caps}}
				if !reflect.DeepEqual(backend.targets, want) {
					t.Errorf("targets = %+v, want %+v", backend.targets, want)
				}
				if len(backend.calls) != 0 {
					t.Errorf("legacy calls = %+v, want none", backend.calls)
				}
			})
		}
	})
}

// TestRemediationTargetCarriesNoCredential: the target holds exactly the host
// ID, the fleet ID and the capability overrides. A new field must be added
// here on purpose, after review, so a credential cannot reach a scanner
// without someone deciding it should.
//
// @spec remediation-host-id
// @ac AC-03
func TestRemediationTargetCarriesNoCredential(t *testing.T) {
	t.Run("remediation-host-id/AC-03", func(t *testing.T) {
		type field struct {
			name string
			typ  reflect.Type
		}
		want := []field{
			{"HostID", reflect.TypeOf("")},
			{"FleetID", reflect.TypeOf("")},
			{"HostUUID", reflect.TypeOf("")},
			{"Capabilities", reflect.TypeOf(CapabilitySet(nil))},
		}
		rt := reflect.TypeOf(RemediationTarget{})
		var got []field
		for i := 0; i < rt.NumField(); i++ {
			got = append(got, field{rt.Field(i).Name, rt.Field(i).Type})
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("RemediationTarget fields = %v, want exactly %v", got, want)
		}
	})
}
