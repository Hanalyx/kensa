package rules_test

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/rule"
	"github.com/Hanalyx/kensa/rules"
)

// retiredRuleIDs lists rule IDs removed from the corpus because another rule
// now carries the same check. Each stays listed in its successor's
// supersedes, so a rule set that still holds an old copy reports it skipped
// instead of running the check twice.
var retiredRuleIDs = map[string]string{
	"shell-timeout-600":           "shell-timeout",
	"shell-idle-timeout-tmout":    "shell-timeout",
	"usbguard-block-unauthorized": "usbguard-enabled",
}

func loadCorpus(t *testing.T) map[string]*api.Rule {
	t.Helper()
	byID := map[string]*api.Rule{}
	fsys := rules.FS()
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yml") {
			return err
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		r, err := rule.Parse(bytes.NewReader(b))
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		byID[r.ID] = r
		return nil
	})
	if err != nil {
		t.Fatalf("walk corpus: %v", err)
	}
	if len(byID) == 0 {
		t.Fatal("found no rules; the corpus walk is broken")
	}
	return byID
}

// TestRetiredRulesAreSuperseded checks that each retired ID is gone from the
// corpus and that its successor supersedes it.
func TestRetiredRulesAreSuperseded(t *testing.T) {
	corpus := loadCorpus(t)
	for old, successor := range retiredRuleIDs {
		if _, ok := corpus[old]; ok {
			t.Errorf("%s is retired into %s but is still in the corpus", old, successor)
		}
		s, ok := corpus[successor]
		if !ok {
			t.Errorf("%s names %s as its successor, which is not in the corpus", old, successor)
			continue
		}
		found := false
		for _, id := range s.Supersedes {
			if id == old {
				found = true
			}
		}
		if !found {
			t.Errorf("%s does not list %s in supersedes", successor, old)
		}
	}
}

// preStateRecorder is a capturable handler that records the pre-state its
// Rollback is given.
type preStateRecorder struct {
	engine.FakeHandler
	got []api.PreState
}

func (h *preStateRecorder) Rollback(ctx context.Context, tr api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	h.got = append(h.got, *pre)
	return h.FakeHandler.Rollback(ctx, tr, pre)
}

// storedTxnLog returns one stored transaction and nothing else.
type storedTxnLog struct{ rec *api.TransactionRecord }

func (l storedTxnLog) Query(context.Context, api.LogFilter, api.Page) (*api.QueryResult, error) {
	return &api.QueryResult{}, nil
}

func (l storedTxnLog) Get(_ context.Context, id uuid.UUID, _ ...api.GetOption) (*api.TransactionRecord, error) {
	if id != l.rec.ID {
		return nil, fmt.Errorf("transaction %s not found", id)
	}
	return l.rec, nil
}

func (l storedTxnLog) Aggregate(context.Context, api.LogFilter, api.AggregateKey, ...api.AggregateOption) (*api.AggregateResult, error) {
	return &api.AggregateResult{}, nil
}

type fakeTransportFactory struct{}

func (fakeTransportFactory) Connect(context.Context, api.HostConfig) (api.Transport, error) {
	return engine.NewFakeTransport(), nil
}

// TestRetiredRuleTransactionRollsBack shows that a transaction stored for a
// rule that has since been retired can still be rolled back by ID, the path
// "kensa rollback --txn" takes. The rollback is driven by the stored steps
// and pre-state alone; the rule is not looked up in the corpus.
func TestRetiredRuleTransactionRollsBack(t *testing.T) {
	const retired = "usbguard-block-unauthorized"
	if _, ok := loadCorpus(t)[retired]; ok {
		t.Fatalf("%s is still in the corpus; this test needs it retired", retired)
	}

	pre := api.PreState{
		StepIndex:  0,
		Mechanism:  "service_enabled",
		Capturable: true,
		Data:       map[string]interface{}{"name": "usbguard", "was_enabled": false, "was_active": false},
	}
	rec := &api.TransactionRecord{
		ID:     uuid.New(),
		RuleID: retired,
		Steps: []api.StepResult{
			{StepIndex: 0, Mechanism: "service_enabled", Capturable: true, Success: true},
		},
		PreStates: []api.PreState{pre},
	}

	h := &preStateRecorder{FakeHandler: engine.FakeHandler{HandlerName: "service_enabled", IsCapturable: true}}
	reg := handler.NewRegistry()
	reg.Register(h)
	k, err := api.New(api.Config{
		Engine:           engine.New(engine.WithRegistry(reg)),
		Log:              storedTxnLog{rec: rec},
		TransportFactory: fakeTransportFactory{},
	})
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}

	res, err := k.Rollback(context.Background(), api.HostConfig{Hostname: "host"}, rec.ID)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if !res.Success {
		t.Fatalf("rollback of a retired rule's transaction failed: %+v", res)
	}
	if len(h.got) != 1 {
		t.Fatalf("handler rolled back %d steps, want 1", len(h.got))
	}
	if !reflect.DeepEqual(h.got[0], pre) {
		t.Errorf("handler got pre-state %+v, want the stored one %+v", h.got[0], pre)
	}
}
