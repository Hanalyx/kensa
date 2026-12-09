package engine

import (
	"errors"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// A partial rollback is runtime residue only when the handler said the
// step's state on disk is restored. A partial from one of the four
// mechanisms whose handler said nothing about it is treated like any other
// partial: no runtime residue is recorded, and a rollback of an older
// transaction on the host is refused before any change.
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestAPartialWhoseHandlerDeclaredNothingIsNotRuntimeResidue(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
	for _, mechanism := range []string{"audit_rule_set", "sysctl_set", "mount_option_set", "kernel_module_disable"} {
		t.Run(mechanism, func(t *testing.T) {
			f := newGateFixture(t, "fake_cap", mechanism)
			older := f.commit(t, "web1", "fake_cap")
			newer := f.commit(t, "web1", mechanism)
			f.handlers[mechanism].RollbackResult = &api.RollbackResult{Success: false, PartialRestore: true, Detail: "audit.rules.prev was kept"}
			res, err := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), newer)
			if err != nil || res.Success || !res.PartialRestore {
				t.Fatalf("newer rollback: %+v, %v", res, err)
			}
			standing, err := f.s.RuntimeResidueStanding(f.ctx, newer.ID)
			if err != nil || standing {
				t.Fatalf("an undeclared partial was recorded as runtime residue (%v, %v)", standing, err)
			}
			calls := f.handlers["fake_cap"].RollbackCalls
			_, err = f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older)
			var ne *NewerTransactionError
			if !errors.As(err, &ne) || f.handlers["fake_cap"].RollbackCalls != calls {
				t.Fatalf("the older rollback ran under an undeclared partial: %v", err)
			}
		})
	}
}
