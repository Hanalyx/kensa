package auditruleset_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/auditruleset"
	"github.com/Hanalyx/kensa/internal/store"
)

// A transaction remediated by v0.13 recorded no state of the augenrules
// outputs. Its rollback over direct SSH restores the rule's drop-in but
// cannot judge audit.rules or audit.rules.prev, so it is a partial that
// names both as they are and the command that accepts them; an older
// rollback is refused. With --accept-kept-outputs the rollback runs again,
// the outcome is recorded as final, and the older rollback runs. A further
// rollback or acceptance of the accepted transaction is refused with the
// disk unchanged. Runs the installed augenrules (make test-root).
//
// @spec cli-rollback-session-aware
// @ac AC-24
func TestAV013AuditPreStateCanBeAcceptedAndOlderRollbacksGoOn(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-24", func(t *testing.T) {})
	h := newAuditHost(t, 0o640)
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	reg := handler.NewRegistry()
	reg.Register(auditruleset.New())
	e := engine.New(engine.WithStore(s), engine.WithRegistry(reg))

	commit := func(name string) *api.TransactionRecord {
		t.Helper()
		txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: "rule-" + name, Transactional: true, StartedAt: time.Now().UTC(),
			Steps: []api.Step{{Index: 0, Mechanism: "audit_rule_set", Params: ruleParams(name)}}}
		res, err := e.Run(ctx, h.tr, txn, false)
		if err != nil || res.Status != api.StatusCommitted {
			t.Fatalf("remediate %s did not commit: %+v, %v", name, res, err)
		}
		rec, err := s.Get(ctx, txn.ID)
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	older := commit("older")
	newer := commit("newer")
	// The v0.13 shape: no record of the outputs.
	if _, ok := newer.PreStates[0].Data["augenrules_outputs"]; !ok {
		t.Fatal("fixture: the pre-state records no outputs to remove")
	}
	delete(newer.PreStates[0].Data, "augenrules_outputs")

	res, err := e.RollbackTransaction(ctx, h.tr, newer)
	if err != nil {
		t.Fatalf("rollback of the newer transaction: %v", err)
	}
	if res.Success || !res.PartialRestore {
		t.Fatalf("the rollback of a v0.13 pre-state was not a partial: %+v", res)
	}
	o := h.outputs()
	for _, want := range []string{
		"--accept-kept-outputs=" + newer.ID.String(),
		"/etc/audit/audit.rules sha256 " + sha(o[0].content),
		"/etc/audit/audit.rules.prev sha256 " + sha(o[1].content),
	} {
		if !strings.Contains(res.Detail, want) {
			t.Errorf("the partial does not name %q: %q", want, res.Detail)
		}
	}
	if standing, err := s.RuntimeResidueStanding(ctx, newer.ID); err != nil || standing {
		t.Errorf("the partial was recorded as runtime residue (%v, %v)", standing, err)
	}
	var ne *engine.NewerTransactionError
	if _, err := e.RollbackTransaction(ctx, h.tr, older); !errors.As(err, &ne) {
		t.Fatalf("the older rollback was not refused before the acceptance: %v", err)
	}

	res, err = e.RollbackTransaction(engine.WithKeptOutputsAccepted(ctx, newer.ID), h.tr, newer)
	if err != nil || !res.PartialRestore || !strings.Contains(res.Detail, "accepted with --accept-kept-outputs") {
		t.Fatalf("the acceptance was not recorded: %+v, %v", res, err)
	}
	if _, ok, err := s.AcceptedPartial(ctx, newer.ID); err != nil || !ok {
		t.Fatalf("no accepted outcome is recorded (%v, %v)", ok, err)
	}

	if _, err := e.RollbackTransaction(ctx, h.tr, older); errors.As(err, &ne) || err != nil {
		t.Fatalf("the older rollback did not go on after the acceptance: %v", err)
	}
	if st := stateOf(t, filepath.Join(h.root, "rules.d", "50-kensa-older.rules")); st.exists {
		t.Error("the older rollback left its drop-in in place")
	}

	dropIn := filepath.Join(h.root, "rules.d", "50-kensa-newer.rules")
	disk := func() [3]fileState {
		o := h.outputs()
		d := [3]fileState{o[0], o[1], stateOf(t, dropIn)}
		for i := range d {
			d[i].ino = 0
		}
		return d
	}
	before := disk()
	var ae *engine.KeptOutputsAcceptedError
	for _, c := range []context.Context{ctx, engine.WithKeptOutputsAccepted(ctx, newer.ID)} {
		if _, err := e.RollbackTransaction(c, h.tr, newer); !errors.As(err, &ae) {
			t.Errorf("a rollback after the acceptance was not refused as final: %v", err)
		}
	}
	if after := disk(); after != before {
		t.Errorf("a refused rollback changed the disk:\n before %+v\n after  %+v", before, after)
	}
}

func sha(content string) string {
	h := sha256.Sum256([]byte(content))
	return hex.EncodeToString(h[:])
}
