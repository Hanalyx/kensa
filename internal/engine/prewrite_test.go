package engine_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/targetid"
)

// The pre-write checks judge the observation they are given, the one the
// marker write will produce, not the one read before it: a gate clearance
// admits that observation only when it is the cleared machine, marker
// included. A fresh marker on the cleared machine's machine-id and host
// keys is refused, as the unmarked read is, and the recovery itself agrees
// with the check on each.
//
// @spec target-identity
// @ac AC-22
func TestPreWriteChecksJudgeTheWouldBeObservation(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	ctx := context.Background()
	e, is := fakeIdentityEngine(t)
	old := finishedWithLeg(t, e, is)
	b := replacementFake()
	if _, err := e.RecoverSelected(ctx, b, "h", old.ID, engine.RecoverOptions{AcknowledgeQuiescence: true}); err != nil {
		t.Fatal(err)
	}
	_, cleared, _ := targetid.Probe(ctx, b, false)
	// B's machine-id and host keys without a marker, and with a fresh one.
	rawUnmarked, rawFresh := *b.Identity, *b.Identity
	rawUnmarked.InstanceID, rawFresh.InstanceID = "", uuid.NewString()
	unmarked, fresh := *engine.FakeObservedIdentity(rawUnmarked), *engine.FakeObservedIdentity(rawFresh)
	raw := map[*api.TargetIdentity]api.TargetIdentity{&unmarked: rawUnmarked, &fresh: rawFresh}

	// A manual rollback of work committed on B: the retained leg refuses it
	// except on B.
	first := fakeTxn()
	if res, err := e.Run(ctx, b, first, false); err != nil || res.Status != api.StatusCommitted {
		t.Fatalf("new work on the cleared machine: %+v %v", res, err)
	}
	rec, err := is.SQLite.Get(ctx, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.RollbackPreWriteRefusal(ctx, b, rec, cleared); err != nil {
		t.Fatalf("the cleared machine's observation was refused for the rollback: %v", err)
	}
	for name, observed := range map[string]*api.TargetIdentity{"unmarked": &unmarked, "fresh marker": &fresh} {
		if err := e.RollbackPreWriteRefusal(ctx, b, rec, observed); err == nil || !strings.Contains(err.Error(), "has retained deadman work") {
			t.Fatalf("%s: the rollback pre-write check did not refuse: %v", name, err)
		}
	}
	// The rollback itself, checked on B, agrees.
	if res, err := checked(t, e).RollbackTransactionChecked(ctx, b, rec, api.RollbackTargetOptions{}); err != nil || !res.Success {
		t.Fatalf("rollback of the committed work on B: %+v %v", res, err)
	}

	// An interrupted entry on B, whose restoration the retained leg refuses
	// except on B.
	is.interrupt = true
	y := fakeTxn()
	if _, err := e.Run(ctx, b, y, false); err != nil {
		t.Fatal(err)
	}

	// The entry as one recorded before identity: any observation's token
	// accepts it, so the recovery reaches the checks after identity.
	r := handler.NewRegistry()
	r.Register(&engine.FakeHandler{HandlerName: "fake_ok", IsCapturable: true})
	e = engine.New(engine.WithStore(legacyJournal{is, y.ID}), engine.WithRegistry(r))

	check := func(observed *api.TargetIdentity) string {
		t.Helper()
		report, err := e.RecoverPreWriteCheck(ctx, b, "h", y.ID, engine.RecoverOptions{}, observed)
		if err != nil {
			t.Fatal(err)
		}
		if report == nil {
			return ""
		}
		if len(report.Refusals) != 1 || len(report.Refusals[0].Findings) != 1 {
			t.Fatalf("pre-write report: %+v", report)
		}
		return report.Refusals[0].Findings[0].Detail
	}
	if got := check(cleared); got != "" {
		t.Fatalf("the cleared machine's observation was refused: %s", got)
	}
	for name, observed := range map[string]*api.TargetIdentity{"unmarked": &unmarked, "fresh marker": &fresh} {
		got := check(observed)
		if !strings.Contains(got, "has retained deadman work") {
			t.Fatalf("%s: the observation was not refused by the retained leg: %q", name, got)
		}
		// Recovery on a machine read as that observation refuses alike,
		// and runs nothing but the identity read.
		tr := engine.NewFakeTransport()
		id := raw[observed]
		tr.Identity = &id
		report, err := e.RecoverSelected(ctx, tr, "h", y.ID, engine.RecoverOptions{AcceptTarget: targetid.Compare(y.ID, nil, targetid.Observed, observed).Token})
		if err != nil {
			t.Fatal(err)
		}
		if len(report.Refusals) != 1 || len(report.Results) != 0 {
			t.Fatalf("%s: recovery did not refuse: %+v", name, report)
		}
		if f := report.Refusals[0].Findings; len(f) != 1 || report.Refusals[0].Target != nil || f[0].Detail != got {
			t.Fatalf("%s: recovery refused otherwise than the pre-write check: %+v\nwant %q", name, f, got)
		}
		for _, r := range tr.Runs {
			if !strings.Contains(r, targetid.ProbeTag) {
				t.Fatalf("%s: recovery ran %q", name, r)
			}
		}
	}
	// On B itself, the observation the check admitted, recovery restores.
	report, err := e.RecoverSelected(ctx, b, "h", y.ID, engine.RecoverOptions{AcceptTarget: targetid.Compare(y.ID, nil, targetid.Observed, cleared).Token})
	if err != nil || len(report.Refusals) != 0 || len(report.Results) != 1 || report.Results[0].Status != api.StatusRecovered {
		t.Fatalf("recovery on the cleared machine: %+v %v", report, err)
	}
}

// legacyJournal reads one journal entry as recorded without a target
// identity, as a store written before identity was recorded holds it.
type legacyJournal struct {
	*interruptStore
	id uuid.UUID
}

func (l legacyJournal) LoadJournalEntry(ctx context.Context, id uuid.UUID) (api.JournalEntry, error) {
	entry, err := l.interruptStore.LoadJournalEntry(ctx, id)
	if id == l.id {
		entry.TargetIdentity = nil
	}
	return entry, err
}
