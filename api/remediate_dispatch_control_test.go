package api

import (
	"context"
	"errors"
	"io/fs"
	"reflect"
	"strings"
	"testing"
)

// dispatchTransport is the transport a dispatch test connects. The scanners
// in these tests are fakes, so no command may reach it.
type dispatchTransport struct{ t *testing.T }

func (d dispatchTransport) Run(context.Context, string) (*CommandResult, error) {
	d.t.Error("dispatch test sent a command")
	return nil, errors.New("unexpected command")
}
func (d dispatchTransport) Put(context.Context, string, string, fs.FileMode) error {
	d.t.Error("dispatch test sent a Put")
	return errors.New("unexpected Put")
}
func (d dispatchTransport) Get(context.Context, string, string) error {
	d.t.Error("dispatch test sent a Get")
	return errors.New("unexpected Get")
}
func (dispatchTransport) Close() error                  { return nil }
func (dispatchTransport) ControlChannelSensitive() bool { return false }

// dispatchFactory records every HostConfig it connects.
type dispatchFactory struct {
	t    *testing.T
	seen []HostConfig
}

func (f *dispatchFactory) Connect(_ context.Context, host HostConfig) (Transport, error) {
	f.seen = append(f.seen, host)
	return dispatchTransport{f.t}, nil
}

// dispatchCall is one backend method call a scanner received.
type dispatchCall struct {
	method string
	caps   CapabilitySet
}

// plainBackend implements only ScannerBackend.
type plainBackend struct{ calls []dispatchCall }

func (p *plainBackend) Scan(context.Context, Transport, []*Rule) (*ScanResult, error) {
	p.calls = append(p.calls, dispatchCall{method: "Scan"})
	return &ScanResult{}, nil
}

func (p *plainBackend) Remediate(context.Context, Transport, []*Rule) (*RemediationResult, error) {
	p.calls = append(p.calls, dispatchCall{method: "Remediate"})
	return &RemediationResult{HostID: "backend"}, nil
}

// overridesBackend adds ScannerWithOverrides.
type overridesBackend struct{ plainBackend }

func (o *overridesBackend) ScanWithOverrides(_ context.Context, _ Transport, _ []*Rule, caps CapabilitySet) (*ScanResult, error) {
	o.calls = append(o.calls, dispatchCall{method: "ScanWithOverrides", caps: caps})
	return &ScanResult{}, nil
}

func (o *overridesBackend) RemediateWithOverrides(_ context.Context, _ Transport, _ []*Rule, caps CapabilitySet) (*RemediationResult, error) {
	o.calls = append(o.calls, dispatchCall{method: "RemediateWithOverrides", caps: caps})
	return &RemediationResult{HostID: "backend"}, nil
}

// TestRemediateDispatchWithoutTarget is a control: a scanner without the
// target interface is dispatched exactly as before.
//
// @spec remediation-host-id
// @ac AC-02
func TestRemediateDispatchWithoutTarget(t *testing.T) {
	t.Run("remediation-host-id/AC-02", func(t *testing.T) {
		override := CapabilitySet{"sysctl": true}
		for _, tc := range []struct {
			name      string
			overrides bool
			caps      CapabilitySet
			want      []dispatchCall
			wantErr   string
		}{
			{"plain/nil", false, nil, []dispatchCall{{method: "Remediate"}}, ""},
			{"plain/empty", false, CapabilitySet{}, []dispatchCall{{method: "Remediate"}}, ""},
			{"plain/override", false, override, nil, "capability overrides requested but configured Scanner does not implement ScannerWithOverrides"},
			{"overrides/nil", true, nil, []dispatchCall{{method: "Remediate"}}, ""},
			{"overrides/empty", true, CapabilitySet{}, []dispatchCall{{method: "Remediate"}}, ""},
			{"overrides/override", true, override, []dispatchCall{{method: "RemediateWithOverrides", caps: override}}, ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var backend ScannerBackend
				var calls func() []dispatchCall
				if tc.overrides {
					b := &overridesBackend{}
					backend, calls = b, func() []dispatchCall { return b.calls }
				} else {
					b := &plainBackend{}
					backend, calls = b, func() []dispatchCall { return b.calls }
				}
				k, err := New(Config{Scanner: backend, TransportFactory: &dispatchFactory{t: t}})
				if err != nil {
					t.Fatal(err)
				}
				res, err := k.Remediate(context.Background(), HostConfig{Hostname: "target", Capabilities: tc.caps}, nil)
				if tc.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tc.wantErr) || res != nil {
						t.Fatalf("result %+v, error %v; want nil and %q", res, err, tc.wantErr)
					}
				} else if err != nil || res == nil || res.HostID != "target" {
					t.Fatalf("result %+v, error %v; want HostID target", res, err)
				}
				if !reflect.DeepEqual(calls(), tc.want) {
					t.Errorf("calls = %+v, want %+v", calls(), tc.want)
				}
			})
		}
	})
}
