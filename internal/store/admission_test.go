package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

func admissionStore(t *testing.T) *SQLite {
	t.Helper()
	s, err := OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func admissionEntry(host string) api.JournalEntry {
	return api.JournalEntry{TxnID: uuid.New(), HostID: host, RuleID: "r", Transactional: true, Phase: "prepared", Cursor: -1, Intent: []api.Step{}, CreatedAt: time.Now().UTC()}
}

func admissionOutcome(t *testing.T, s *SQLite, host string, status api.TransactionStatus, marker Resolution) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	entry := admissionEntry(host)
	if err := s.PrepareTransaction(ctx, entry, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	result := &api.TransactionResult{TransactionID: entry.TxnID, Status: status, StartedAt: now, FinishedAt: now,
		Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: entry.TxnID, HostID: host, RuleID: "r", Decision: status, StartedAt: now, FinishedAt: now, Signature: []byte{}}}
	if err := s.PersistOutcome(ctx, result, marker); err != nil {
		t.Fatal(err)
	}
	return entry.TxnID
}

func journalCount(t *testing.T, s *SQLite) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM recover_journal").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A transaction is unfinished on its host while it has a journal entry and
// no outcome, or an unresolved safety record with steps pending, an
// unknown completion, or recorded legs; status does not decide it. The
// transaction asking is never its own obstacle, another host's transaction
// is none, and an empty key matches every host. A PREPARE beside an
// unfinished transaction is refused and writes nothing.
//
// @spec transaction-log
// @ac AC-22
func TestUnfinishedTransactionsHoldTheirHost(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-22")
	ctx := context.Background()
	for _, arm := range []struct {
		name  string
		setup func(*SQLite) uuid.UUID
		kind  UnfinishedKind
	}{
		{"an open entry", func(s *SQLite) uuid.UUID {
			e := admissionEntry("h")
			if err := s.PrepareTransaction(ctx, e, nil); err != nil {
				t.Fatal(err)
			}
			return e.TxnID
		}, UnfinishedOpen},
		{"a rollback_failed outcome with a step pending", func(s *SQLite) uuid.UUID {
			return admissionOutcome(t, s, "h", api.StatusRollbackFailed, Resolution{Pending: []int{0}})
		}, UnfinishedPending},
		{"an errored outcome with a step pending", func(s *SQLite) uuid.UUID {
			return admissionOutcome(t, s, "h", api.StatusErrored, Resolution{Pending: []int{0}})
		}, UnfinishedPending},
		{"a committed outcome with a step pending", func(s *SQLite) uuid.UUID {
			return admissionOutcome(t, s, "h", api.StatusCommitted, Resolution{Pending: []int{0}})
		}, UnfinishedPending},
		{"an outcome whose completion is unknown", func(s *SQLite) uuid.UUID {
			id := admissionOutcome(t, s, "h", api.StatusRollbackFailed, Resolution{Unrestorable: true, Residual: api.StatusRollbackFailed})
			if err := s.MarkQuiescenceUnknown(ctx, id, Resolution{Unrestorable: true, Residual: api.StatusRollbackFailed}); err != nil {
				t.Fatal(err)
			}
			return id
		}, UnfinishedUnknown},
		{"a committed outcome with recorded legs", func(s *SQLite) uuid.UUID {
			id := admissionOutcome(t, s, "h", api.StatusCommitted, Resolution{})
			if err := s.RecordDeadman(ctx, id, []DeadmanLeg{{Scheduler: "at", JobID: "7"}}, time.Time{}); err != nil {
				t.Fatal(err)
			}
			return id
		}, UnfinishedTimers},
	} {
		t.Run(arm.name, func(t *testing.T) {
			s := admissionStore(t)
			id := arm.setup(s)
			found, err := s.UnfinishedOn(ctx, HostNames("h"), uuid.New())
			if err != nil || len(found) != 1 || found[0].TransactionID != id || found[0].Kind != arm.kind || found[0].HostID != "h" {
				t.Fatalf("%s is not unfinished as %s: %+v %v", id, arm.kind, found, err)
			}
			if all, err := s.UnfinishedOn(ctx, HostNames(""), uuid.New()); err != nil || len(all) != 1 {
				t.Fatalf("an empty key does not match every host: %+v %v", all, err)
			}
			if self, err := s.UnfinishedOn(ctx, HostNames("h"), id); err != nil || len(self) != 0 {
				t.Fatalf("a transaction is its own obstacle: %+v %v", self, err)
			}
			if other, err := s.UnfinishedOn(ctx, HostNames("elsewhere"), uuid.New()); err != nil || len(other) != 0 {
				t.Fatalf("another host's transaction holds this one: %+v %v", other, err)
			}
			before := journalCount(t, s)
			second := admissionEntry("h")
			var refused *UnfinishedError
			if err := s.PrepareAdmitted(ctx, second, nil, HostNames("h")); !errors.As(err, &refused) || len(refused.Unfinished) != 1 || refused.Unfinished[0].TransactionID != id {
				t.Fatalf("a PREPARE beside %s was not refused: %v", id, err)
			}
			if journalCount(t, s) != before {
				t.Fatal("a refused PREPARE wrote its entry")
			}
			if m, err := s.LoadResolution(ctx, second.TxnID); err != nil || m != nil {
				t.Fatalf("a refused PREPARE wrote its safety record: %+v %v", m, err)
			}
			if err := s.PrepareAdmitted(ctx, admissionEntry("elsewhere"), nil, HostNames("elsewhere")); err != nil {
				t.Fatalf("another host's PREPARE was refused: %v", err)
			}
		})
	}
}

// Finished transactions hold nothing: committed, rolled back and
// recovered outcomes, a residual no restoration undoes with nothing
// pending, a resolved safety record, and a scan's row, which has no
// journal entry and no safety record.
//
// @spec transaction-log
// @ac AC-22
func TestFinishedTransactionsHoldNoHost(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-22")
	ctx := context.Background()
	s := admissionStore(t)
	admissionOutcome(t, s, "h", api.StatusCommitted, Resolution{})
	admissionOutcome(t, s, "h", api.StatusRolledBack, Resolution{})
	admissionOutcome(t, s, "h", api.StatusRecovered, Resolution{})
	admissionOutcome(t, s, "h", api.StatusRollbackFailed, Resolution{Unrestorable: true, Residual: api.StatusRollbackFailed})
	admissionOutcome(t, s, "h", api.StatusPartiallyApplied, Resolution{Unrestorable: true, Residual: api.StatusPartiallyApplied})
	admissionOutcome(t, s, "h", api.StatusRollbackFailed, Resolution{Resolved: true, Pending: []int{0}})
	// What a scan writes: a committed row with no PREPARE.
	scan := uuid.New()
	now := time.Now().UTC()
	if err := s.PersistResult(ctx, &api.TransactionResult{TransactionID: scan, Status: api.StatusCommitted, StartedAt: now, FinishedAt: now,
		Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: scan, HostID: "h", RuleID: "scan", Decision: api.StatusCommitted, StartedAt: now, FinishedAt: now, Signature: []byte{}}}); err != nil {
		t.Fatal(err)
	}
	if found, err := s.UnfinishedOn(ctx, HostNames("h"), uuid.Nil); err != nil || len(found) != 0 {
		t.Fatalf("a finished transaction holds the host: %+v %v", found, err)
	}
	if err := s.PrepareAdmitted(ctx, admissionEntry("h"), nil, HostNames("h")); err != nil {
		t.Fatalf("a PREPARE beside finished transactions was refused: %v", err)
	}
}

// Three processes that PREPARE on one host of one store at once are
// admitted one at a time: exactly one is admitted and the others are
// refused, even when each one pauses between its check and its write.
//
// @spec transaction-log
// @ac AC-22
func TestConcurrentProcessesAdmitOneTransactionPerHost(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-22")
	if path := os.Getenv("KENSA_TEST_ADMISSION_DB"); path != "" {
		afterAdmissionCheck = func() { time.Sleep(300 * time.Millisecond) }
		start := os.Getenv("KENSA_TEST_ADMISSION_START")
		for deadline := time.Now().Add(10 * time.Second); ; {
			if _, err := os.Stat(start); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("no start signal")
			}
			time.Sleep(5 * time.Millisecond)
		}
		s, err := OpenSQLite(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		err = s.PrepareAdmitted(context.Background(), admissionEntry("h"), nil, HostNames("h"))
		var refused *UnfinishedError
		switch {
		case err == nil:
			fmt.Println("ADMITTED")
		case errors.As(err, &refused):
			fmt.Println("REFUSED")
		default:
			t.Fatal(err)
		}
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "store.db")
	s, err := OpenSQLite(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	start := filepath.Join(dir, "start")
	type out struct {
		text string
		err  error
	}
	results := make(chan out, 3)
	for range 3 {
		command := exec.Command(binary, "-test.run=^TestConcurrentProcessesAdmitOneTransactionPerHost$", "-test.count=1")
		command.Env = append(os.Environ(), "KENSA_TEST_ADMISSION_DB="+path, "KENSA_TEST_ADMISSION_START="+start)
		go func() {
			b, err := command.CombinedOutput()
			results <- out{string(b), err}
		}()
	}
	time.Sleep(200 * time.Millisecond)
	if err := os.WriteFile(start, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	admittedCount, refusedCount := 0, 0
	for range 3 {
		r := <-results
		if r.err != nil {
			t.Fatalf("a child failed: %v\n%s", r.err, r.text)
		}
		admittedCount += strings.Count(r.text, "ADMITTED")
		refusedCount += strings.Count(r.text, "REFUSED")
	}
	if admittedCount != 1 || refusedCount != 2 {
		t.Fatalf("concurrent admissions on one host: admitted=%d refused=%d", admittedCount, refusedCount)
	}
	s, err = OpenSQLite(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if n := journalCount(t, s); n != 1 {
		t.Fatalf("the store holds %d PREPAREs on one host", n)
	}
}

// Prune keeps every transaction that still holds its host, by the same
// predicate admission uses, with its pre-states: an outcome with a step
// pending whatever its status, and one whose completion is unknown. Once
// pruned, a finished transaction no longer holds the host.
//
// @spec cli-history-prune
// @ac AC-11
func TestPruneKeepsEveryTransactionThatHoldsItsHost(t *testing.T) {
	t.Log("// @spec cli-history-prune\n// @ac AC-11")
	ctx := context.Background()
	old := time.Now().UTC().Add(-30 * 24 * time.Hour)
	outcome := func(t *testing.T, s *SQLite, status api.TransactionStatus, marker Resolution) uuid.UUID {
		t.Helper()
		entry := admissionEntry("h")
		entry.CreatedAt = old
		pre := []api.PreState{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Data: map[string]any{"content": "before\n"}, CapturedAt: old}}
		if err := s.PrepareTransaction(ctx, entry, pre); err != nil {
			t.Fatal(err)
		}
		result := &api.TransactionResult{TransactionID: entry.TxnID, Status: status, StartedAt: old, FinishedAt: old,
			Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: entry.TxnID, HostID: "h", RuleID: "r", Decision: status, StartedAt: old, FinishedAt: old, Signature: []byte{}}}
		if err := s.PersistOutcome(ctx, result, marker); err != nil {
			t.Fatal(err)
		}
		return entry.TxnID
	}
	for _, arm := range []struct {
		name   string
		status api.TransactionStatus
		marker Resolution
		held   bool
	}{
		{"a committed outcome with a step pending", api.StatusCommitted, Resolution{Pending: []int{0}}, true},
		{"a partially applied outcome with a step pending", api.StatusPartiallyApplied, Resolution{Pending: []int{0}}, true},
		{"an errored outcome whose completion is unknown", api.StatusErrored, Resolution{QuiescenceUnknown: true, WorkQuiescenceUnknown: true}, true},
		{"a rollback_failed outcome whose completion is unknown", api.StatusRollbackFailed, Resolution{QuiescenceUnknown: true}, true},
		{"a committed outcome with nothing left", api.StatusCommitted, Resolution{Resolved: true}, false},
		{"an unrestorable residual with nothing pending", api.StatusRollbackFailed, Resolution{Unrestorable: true, Residual: api.StatusRollbackFailed}, false},
	} {
		t.Run(arm.name, func(t *testing.T) {
			s := admissionStore(t)
			id := outcome(t, s, arm.status, arm.marker)
			if found, err := s.UnfinishedOn(ctx, HostNames("h"), uuid.Nil); err != nil || (len(found) == 1) != arm.held {
				t.Fatalf("before prune, held=%v: %+v %v", arm.held, found, err)
			}
			if _, err := s.PruneSessions(ctx, time.Now().UTC().Add(-7*24*time.Hour)); err != nil {
				t.Fatal(err)
			}
			found, err := s.UnfinishedOn(ctx, HostNames("h"), uuid.Nil)
			if err != nil {
				t.Fatal(err)
			}
			if !arm.held {
				if len(found) != 0 {
					t.Fatalf("a finished transaction holds the host after prune: %+v", found)
				}
				return
			}
			if len(found) != 1 || found[0].TransactionID != id {
				t.Fatalf("prune released the host: %s is no longer unfinished: %+v", id, found)
			}
			if pre, err := s.LoadPreStates(ctx, id); err != nil || len(pre) != 1 {
				t.Fatalf("prune deleted the pre-states the finishing command needs: %+v %v", pre, err)
			}
		})
	}
}
