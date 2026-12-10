package api

import (
	"context"
	"strings"
	"testing"
)

// Remediate refuses before connecting, running nothing, when HostConfig
// names a HostUUID and the Scanner does not implement ScannerWithTarget:
// such a Scanner's transactions could not record the HostUUID. With no
// HostUUID that Scanner is dispatched as before. (A Scanner with the
// target surface receiving the HostUUID is locked by
// TestRemediatePrefersTarget's cases in remediate_target_test.go.)
//
// @spec pkg-held-host-integration
// @ac AC-28
func TestRemediateRefusesAHostUUIDTheScannerCannotCarry(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-28")
	for _, overrides := range []bool{false, true} {
		var backend ScannerBackend
		var calls func() []dispatchCall
		if overrides {
			b := &overridesBackend{}
			backend, calls = b, func() []dispatchCall { return b.calls }
		} else {
			b := &plainBackend{}
			backend, calls = b, func() []dispatchCall { return b.calls }
		}
		factory := &dispatchFactory{t: t}
		k, err := New(Config{Scanner: backend, TransportFactory: factory})
		if err != nil {
			t.Fatal(err)
		}
		res, err := k.Remediate(context.Background(), HostConfig{Hostname: "target", HostUUID: "uuid-1"}, nil)
		if res != nil || err == nil {
			t.Fatalf("overrides=%v: result %+v, error %v; want a refusal", overrides, res, err)
		}
		for _, want := range []string{"nothing was run", "HostConfig.HostUUID is set", "does not implement ScannerWithTarget", "match by host name alone"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("overrides=%v: the refusal does not say %q: %v", overrides, want, err)
			}
		}
		if len(calls()) != 0 || len(factory.seen) != 0 {
			t.Errorf("overrides=%v: the refused remediation called the scanner %+v or connected %+v", overrides, calls(), factory.seen)
		}
		if res, err := k.Remediate(context.Background(), HostConfig{Hostname: "target"}, nil); err != nil || res == nil || len(calls()) != 1 {
			t.Errorf("overrides=%v: with no HostUUID the scanner was not dispatched as before: %+v, %v, %+v", overrides, res, err, calls())
		}
	}
}
