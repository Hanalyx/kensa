package engine_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/hostident"
)

// The checked manual rollback, past its identity check, is refused by an
// unfinished transaction recorded with the caller's HostUUID, or under the
// caller's Hostname, while the rolled-back transaction recorded another
// host name and no HostUUID. It refuses before any host work and leaves the
// record unchanged. A caller whose Hostname and HostUUID match nothing
// unfinished rolls back.
//
// @spec pkg-held-host-integration
// @ac AC-27
func TestACheckedRollbackIsHeldByTheCallersKeys(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-27")
	for _, c := range []struct {
		name                     string
		holderHost, holderUUID   string
		callerHost, callerUUID   string
		otherHost, otherHostUUID string
	}{
		{name: "the caller's HostUUID", holderHost: "10.0.0.1", holderUUID: "U", callerHost: "127.0.0.1", callerUUID: "U", otherHost: "127.0.0.1", otherHostUUID: "V"},
		{name: "the caller's Hostname", holderHost: "10.0.0.1", callerHost: "10.0.0.1", otherHost: "10.0.0.9"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newIdentityFixture(t)
			a := newMachine(t, "a-before\n")
			rec := f.remediate(t, a, "127.0.0.1")
			changed := a.read(t, fixtureFile)
			holder := uuid.New()
			entry := api.JournalEntry{TxnID: holder, HostID: c.holderHost, HostUUID: c.holderUUID, RuleID: "r", Transactional: true, Phase: "prepared", Cursor: -1, CreatedAt: time.Now().UTC()}
			if err := f.sqlite.PrepareTransaction(context.Background(), entry, nil); err != nil {
				t.Fatal(err)
			}
			caller := func(host, hostUUID string) context.Context {
				return hostident.WithCaller(context.Background(), hostident.Caller{Hostname: host, HostUUID: hostUUID})
			}
			_, err := checked(t, f.engine).RollbackTransactionChecked(caller(c.callerHost, c.callerUUID), a, rec, api.RollbackTargetOptions{})
			var held *api.HostHeldError
			if !errors.As(err, &held) || held.Kind != api.HoldUnfinished || len(held.Holders) != 1 ||
				held.Holders[0] != (api.HostHolder{TransactionID: holder, Host: c.holderHost, HostUUID: c.holderUUID}) {
				t.Fatalf("the checked rollback was not refused by the holder: %v", err)
			}
			if got := a.read(t, fixtureFile); got != changed {
				t.Fatalf("a refused rollback changed the host: %q", got)
			}
			if after, _ := f.sqlite.Get(context.Background(), rec.ID); after.Status != api.StatusCommitted {
				t.Fatalf("a refused rollback changed the record: %s", after.Status)
			}
			res, err := checked(t, f.engine).RollbackTransactionChecked(caller(c.otherHost, c.otherHostUUID), a, rec, api.RollbackTargetOptions{})
			if err != nil || !res.Success || a.read(t, fixtureFile) != "a-before\n" {
				t.Fatalf("a caller matching nothing unfinished did not roll back: %+v %v", res, err)
			}
		})
	}
}
