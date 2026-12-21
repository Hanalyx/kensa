package engine

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/restoration"
)

type partialFileHandler struct {
	FakeHandler
	content, restore string
	unreadable       bool
}

func (h *partialFileHandler) Capture(context.Context, api.Transport, api.Params) (*api.PreState, error) {
	if h.unreadable {
		return nil, errors.New("read failed")
	}
	state := partialFixture(h.Name(), h.content)
	state.Data["runtime_value"] = h.RollbackCalls
	return state, nil
}

func (h *partialFileHandler) Rollback(ctx context.Context, _ api.Transport, _ *api.PreState) (*api.RollbackResult, error) {
	h.RollbackCalls++
	h.content = h.restore
	if h.RollbackOutputsKept {
		restoration.OutputsKept(ctx)
	} else {
		restoration.RunningStateOnly(ctx)
	}
	return &api.RollbackResult{PartialRestore: true, Detail: "file restored"}, nil
}

// @spec engine-transaction
// @ac AC-79
func TestPartialRollbackRequiresFileReadBack(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		kept, accept, unreadable bool
	}{
		{"sysctl_set", false, false, false},
		{"kernel_module_disable", false, false, false},
		{"mount_option_set", false, false, false},
		{"kept", true, false, false},
		{"acceptance", true, true, false},
		{"unobserved", false, false, true},
	} {
		t.Run("engine-transaction/AC-79/"+tc.name, func(t *testing.T) {
			f := newGateFixture(t)
			mechanism := tc.name
			if tc.kept || tc.unreadable {
				mechanism = "audit_rule_set"
			}
			h := &partialFileHandler{
				FakeHandler: FakeHandler{HandlerName: mechanism, IsCapturable: true, RollbackOutputsKept: tc.kept},
				content:     "prior\n", restore: "prior\n",
			}
			reg := handler.NewRegistry()
			reg.Register(h)
			f.e = New(WithStore(f.s), WithRegistry(reg))
			older := f.commit(t, "web1", h.Name())
			txn := f.commit(t, "web1", h.Name())
			ctx := f.ctx
			if tc.accept {
				res, err := f.e.RollbackTransaction(ctx, NewFakeTransport(), txn)
				if err != nil || !res.PartialRestore || !strings.Contains(res.Detail, "--accept-kept-outputs") {
					t.Fatalf("no offer: %+v %v", res, err)
				}
				ctx = WithKeptOutputsAccepted(ctx, txn.ID)
			}
			before := f.eventCount(t, txn.ID, "")
			h.restore = "prior"
			h.unreadable = tc.unreadable
			res, err := f.e.RollbackTransaction(ctx, NewFakeTransport(), txn)
			if err != nil || res.Success || res.PartialRestore ||
				!strings.Contains(res.Detail, notRestoredCause(!tc.unreadable)) ||
				strings.Contains(res.Detail, "file restored") {
				t.Fatalf("unverified file: %+v %v", res, err)
			}
			if f.eventCount(t, txn.ID, "") != before {
				t.Fatal("recorded an unverified outcome")
			}
			var ne *NewerTransactionError
			if _, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older); !errors.As(err, &ne) {
				t.Fatalf("older rollback was not refused: %v", err)
			}
			h.restore = "prior\n"
			h.unreadable = false
			res, err = f.e.RollbackTransaction(ctx, NewFakeTransport(), txn)
			if err != nil || !res.PartialRestore || f.eventCount(t, txn.ID, "") <= before {
				t.Fatalf("verified retry: %+v %v", res, err)
			}
		})
	}
}

func TestPartialFileEvidence(t *testing.T) {
	const mechanism = "audit_rule_set"
	f := newGateFixture(t, mechanism)
	h := f.handlers[mechanism]
	absent := func() *api.PreState {
		state := partialFixture(mechanism, "")
		state.Data["file_existed"] = false
		return state
	}
	for _, tc := range []struct {
		name              string
		edit              func(*api.PreState)
		matched, observed bool
	}{
		{"absent", func(*api.PreState) {}, true, true},
		{"empty file", func(s *api.PreState) { s.Data["file_existed"] = true }, false, true},
		{"different path", func(s *api.PreState) { s.Data["path"] = "/etc/other.rules" }, false, true},
		{"missing bytes", func(s *api.PreState) { delete(s.Data, "prior_content") }, false, false},
		{"missing existence", func(s *api.PreState) { delete(s.Data, "file_existed") }, false, false},
		{"invalid presence", func(s *api.PreState) { s.Data["file_existed"] = "false" }, false, false},
		{"contradictory bytes", func(s *api.PreState) { s.Data["prior_content"] = "x" }, false, false},
		{"missing mechanism", func(s *api.PreState) { s.Mechanism = "" }, false, false},
		{"noncapturable", func(s *api.PreState) { s.Capturable = false }, false, false},
		{"different mechanism", func(s *api.PreState) { s.Mechanism = "sysctl_set" }, false, false},
		{"unobserved", func(s *api.PreState) { s.Data[postStateUnobservedKey] = "unobserved" }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := absent()
			tc.edit(changed)
			for _, states := range [][2]*api.PreState{{absent(), changed}, {changed, absent()}} {
				h.CapturePreState = states[1]
				matched, observed := f.e.partialMatches(f.ctx, NewFakeTransport(), mechanism, states[0])
				if matched != tc.matched || observed != tc.observed {
					t.Fatalf("matched %t observed %t", matched, observed)
				}
			}
		})
	}
}
