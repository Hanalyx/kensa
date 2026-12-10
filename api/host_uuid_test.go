package api_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// Transact stamps HostConfig.HostUUID on a transaction that set none, and
// keeps one the caller set.
//
// @spec pkg-held-host-integration
// @ac AC-25
func TestTransactFillsAnEmptyHostUUID(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-25")
	for _, c := range []struct{ set, want string }{{"", "uuid-host"}, {"uuid-caller", "uuid-caller"}} {
		eng := &fakeEngine{wantStat: api.StatusCommitted}
		k, err := api.New(api.Config{Engine: eng, TransportFactory: &fakeFactory{}})
		if err != nil {
			t.Fatal(err)
		}
		txn := &api.Transaction{ID: uuid.New(), RuleID: "test", HostUUID: c.set, Steps: []api.Step{{Mechanism: "noop"}}}
		if _, err := k.Transact(context.Background(), api.HostConfig{Hostname: "h1", HostUUID: "uuid-host"}, txn); err != nil {
			t.Fatal(err)
		}
		if eng.gotTxn.HostUUID != c.want {
			t.Errorf("transaction HostUUID %q: the engine got %q, want %q", c.set, eng.gotTxn.HostUUID, c.want)
		}
	}
}
