package auditruleset_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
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

// A manual rollback of an audit_rule_set transaction after another reload
// of the audit rules keeps audit.rules.prev as that reload wrote it. The
// drop-in is restored, but a file is not, and the running rules are
// already right. That partial is not runtime residue: nothing records
// "files restored, running state pending", and a rollback of an older
// transaction on the host is refused before any change, as after any
// other partial that leaves state on disk. Runs the installed augenrules
// (make test-root).
//
// @spec cli-rollback-session-aware
// @ac AC-21
func TestARollbackThatKeptTheAuditOutputsIsNotRuntimeResidue(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-21", func(t *testing.T) {})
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

	if err := os.WriteFile(filepath.Join(h.root, "rules.d", "60-operator.rules"), []byte("-w /etc/operator -p wa -k operator\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("augenrules", "--load").CombinedOutput(); err != nil {
		t.Fatalf("operator reload: %v: %s", err, out)
	}

	res, err := e.RollbackTransaction(ctx, h.tr, newer)
	if err != nil {
		t.Fatalf("rollback of the newer transaction: %v", err)
	}
	if res.Success || !res.PartialRestore || !strings.Contains(res.Detail, "was not as this transaction's Apply left it") {
		t.Fatalf("fixture: the rollback did not keep audit.rules.prev: %+v", res)
	}
	if strings.Contains(res.Detail, "files this change wrote are restored") {
		t.Errorf("the result says the files are restored, though audit.rules.prev was kept: %q", res.Detail)
	}
	standing, err := s.RuntimeResidueStanding(ctx, newer.ID)
	if err != nil || standing {
		t.Errorf("a rollback that kept audit.rules.prev was recorded as runtime residue (%v, %v)", standing, err)
	}
	_, err = e.RollbackTransaction(ctx, h.tr, older)
	var ne *engine.NewerTransactionError
	if !errors.As(err, &ne) {
		t.Errorf("the older rollback was not refused under a partial that left a file unrestored: %v", err)
	}

	// The operator may run the rollback again. It changes nothing on disk
	// and gives the same partial: the drop-in is already as captured, and
	// audit.rules.prev is still not as the Apply left it, so it is kept
	// again. Only the detail of the reload differs: this one finds no
	// change to compile.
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
	again, err := e.RollbackTransaction(ctx, h.tr, newer)
	if err != nil {
		t.Fatalf("second rollback of the newer transaction: %v", err)
	}
	if again.Success || !again.PartialRestore || !strings.Contains(again.Detail, "was not as this transaction's Apply left it") ||
		strings.Contains(again.Detail, "files this change wrote are restored") {
		t.Errorf("the second rollback did not give the same partial:\n first  %q\n second %+v", res.Detail, again)
	}
	if after := disk(); after != before {
		t.Errorf("the second rollback changed the disk:\n before %+v\n after  %+v", before, after)
	}
	if standing, err := s.RuntimeResidueStanding(ctx, newer.ID); err != nil || standing {
		t.Errorf("the second rollback was recorded as runtime residue (%v, %v)", standing, err)
	}
}
