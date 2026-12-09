package engine_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/internal/targetid"
)

// cannotHoldAs answers the PREPARE probe as a target that cannot hold the
// instance marker, and the read-only probe with id's machine parts.
type cannotHoldAs struct {
	*engine.FakeTransport
	id api.TargetIdentity
}

func (c cannotHoldAs) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if strings.Contains(cmd, targetid.ProbeTag+" prepare") {
		return &api.CommandResult{ExitCode: targetid.CannotHoldExit}, nil
	}
	if strings.Contains(cmd, targetid.ProbeTag) {
		return engine.FakeProbeResult(cmd, &c.id), nil
	}
	return c.FakeTransport.Run(ctx, cmd)
}

// A run bound to the machine its agent was bound to refuses a transaction
// whose PREPARE probe reaches another machine, before its journal write and
// before any change; on the bound machine it proceeds. A bound machine with
// an instance marker is matched on all three parts; one without is matched
// on the machine-id and the host-key digest, also when PREPARE finds a
// target that cannot hold the marker and the parts are read again.
//
// @spec target-identity
// @ac AC-26
func TestTargetBindingRefusesAPrepareOnAnotherMachine(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-26")
	ctx := context.Background()
	x, y := engine.FakeTargetIdentity, engine.FakeTargetIdentity
	y.InstanceID, y.MachineID, y.HostKeysSHA256 = "22222222-2222-4222-8222-222222222222", "other-machine", "other-keys"
	unmarked := func(id api.TargetIdentity) *api.TargetIdentity {
		o := engine.FakeObservedIdentity(id)
		o.InstanceID = ""
		return o
	}
	marked := engine.FakeObservedIdentity(x)
	for _, tc := range []struct {
		name  string
		bound *api.TargetIdentity
		tr    api.Transport
		ok    bool
	}{
		{"marked binding, same machine", marked, &engine.FakeTransport{Identity: &x}, true},
		{"marked binding, another machine", marked, &engine.FakeTransport{Identity: &y}, false},
		{"marked binding, same parts under another marker", marked, func() api.Transport { z := x; z.InstanceID = y.InstanceID; return &engine.FakeTransport{Identity: &z} }(), false},
		{"unmarked binding, the marker PREPARE creates", unmarked(x), &engine.FakeTransport{Identity: &x}, true},
		{"unmarked binding, another machine", unmarked(x), &engine.FakeTransport{Identity: &y}, false},
		{"unmarked binding, cannot hold, same parts", unmarked(x), cannotHoldAs{&engine.FakeTransport{}, x}, true},
		{"unmarked binding, cannot hold, another machine", unmarked(x), cannotHoldAs{&engine.FakeTransport{}, y}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := store.OpenSQLite(ctx, t.TempDir()+"/s.db")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			h := &engine.FakeHandler{HandlerName: "fake_ok", IsCapturable: true}
			r := handler.NewRegistry()
			r.Register(h)
			e := engine.New(engine.WithStore(s), engine.WithRegistry(r), engine.WithTargetBinding(tc.bound))
			txn := fakeTxn()
			res, err := e.Run(ctx, tc.tr, txn, false)
			if err != nil {
				t.Fatal(err)
			}
			if tc.ok {
				if res.Status != api.StatusCommitted || h.ApplyCalls != 1 {
					t.Fatalf("the bound machine was refused: %+v", res)
				}
				return
			}
			if res.Status != api.StatusErrored || h.ApplyCalls != 0 || res.Error == nil || !strings.Contains(res.Error.Error(), "different machine from the one the agent was bound to") {
				t.Fatalf("a PREPARE on another machine was not refused before any change: status %s, applies %d, %q", res.Status, h.ApplyCalls, res.Error)
			}
			if rec, err := s.Get(ctx, txn.ID); err != nil || rec.TargetIdentity != nil || len(rec.Steps) != 0 {
				t.Fatalf("the refused transaction recorded an identity or a step: %+v %v", rec, err)
			}
		})
	}
}
