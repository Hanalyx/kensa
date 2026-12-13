package api_test

import (
	"context"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/scan"
)

type postConnectFactory struct {
	transport *remediationTransport
	end       func()
	connects  int
}

func (f *postConnectFactory) Connect(context.Context, api.HostConfig) (api.Transport, error) {
	f.connects++
	f.end()
	return f.transport, nil
}

// A factory may return a connected transport at the same instant that the
// caller's context ends. No scanner, including a custom scanner or a shipped
// runner with a configuration refusal, may dispatch on that ended context.
//
// @spec remediation-cancellation
// @ac AC-01
func TestRemediateEndedContextAfterSuccessfulConnect(t *testing.T) {
	for _, endErr := range []error{context.Canceled, context.DeadlineExceeded} {
		for _, name := range []string{"unwired runner", "mismatched runner", "custom scanner", "custom override refusal"} {
			t.Run(endErr.Error()+"/"+name, func(t *testing.T) {
				ctx := newEndingCtx()
				tr := &remediationTransport{}
				f := &postConnectFactory{transport: tr, end: func() { ctx.end(endErr) }}
				backend := &remediationBackend{result: committedRemediation()}
				var scanner api.ScannerBackend = backend
				host := api.HostConfig{Hostname: "target"}
				switch name {
				case "unwired runner":
					scanner = scan.New(nil)
				case "mismatched runner":
					scanner = scan.New(&cancelEngine{}, scan.WithHostID("different"))
				case "custom override refusal":
					host.Capabilities = api.CapabilitySet{"sysctl": true}
				}
				k, err := api.New(api.Config{Scanner: scanner, TransportFactory: f})
				if err != nil {
					t.Fatal(err)
				}
				got, err := k.Remediate(ctx, host, []*api.Rule{failingRule("one", "kernel.one")})
				if got != nil || err != endErr {
					t.Fatalf("result = %+v, error = %v; want nil and exact %v", got, err, endErr)
				}
				if f.connects != 1 || tr.closes != 1 {
					t.Errorf("connects = %d, closes = %d; want one each", f.connects, tr.closes)
				}
				if backend.plainCalls != 0 || backend.overrideCalls != 0 || backend.targetCalls != 0 {
					t.Errorf("custom scanner dispatched after context ended: %+v", backend)
				}
			})
		}
	}
}
