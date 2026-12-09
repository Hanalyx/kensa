package engine

import (
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// The pre-write check refuses, as the rollback does, an older transaction
// under a newer change no rollback restores that is not accepted, and lets
// through one whose acceptance names it, so an instance marker is written
// only for a rollback that would run. Neither reaches a handler.
//
// @spec target-identity
// @ac AC-30
func TestThePreWriteCheckRefusesAnUnacceptedUnrestorableNewerChange(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-30")
	f := newUnrestorableFixture(t, map[string]map[string]interface{}{
		"file_permissions": {"files": []interface{}{map[string]interface{}{"path": "/etc/ssh/ssh_host_rsa_key", "mode": "0644"}}},
	}, "command_exec")
	h := f.handlers["file_permissions"]
	older := f.commit(t, "web1", "file_permissions")
	newer := f.commitUnrestorable(t, "web1", "command_exec")
	observed := FakeObservedIdentity(FakeTargetIdentity)
	calls := h.RollbackCalls

	pre := f.e.RollbackPreWriteRefusal(f.ctx, NewFakeTransport(), older, observed)
	_, rb := f.e.RollbackTransaction(f.ctx, NewFakeTransport(), older)
	var ne *NewerTransactionError
	if !errors.As(rb, &ne) || pre == nil || pre.Error() != rb.Error() || !strings.Contains(pre.Error(), "--accept-unrestorable="+newer.ID.String()) {
		t.Fatalf("the pre-write check did not refuse as the rollback does under an unaccepted unrestorable newer change:\n pre-write: %v\n rollback:  %v", pre, rb)
	}
	if h.RollbackCalls != calls || f.status(t, older.ID) != "committed" {
		t.Fatalf("a refusal reached the host or the log: calls %d, status %s", h.RollbackCalls-calls, f.status(t, older.ID))
	}

	ctx := api.WithAcceptedUnrestorable(f.ctx, newer.ID)
	if pre := f.e.RollbackPreWriteRefusal(ctx, NewFakeTransport(), older, observed); pre != nil {
		t.Fatalf("the pre-write check refused a rollback whose acceptance names the newer change: %v", pre)
	}
	if h.RollbackCalls != calls {
		t.Fatalf("the pre-write check reached a handler: %d calls", h.RollbackCalls-calls)
	}
}
