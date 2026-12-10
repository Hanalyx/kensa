package store

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

func idEntry(host, hostUUID string) api.JournalEntry {
	return api.JournalEntry{TxnID: uuid.New(), HostID: host, HostUUID: hostUUID, RuleID: "r", Transactional: true, Phase: "prepared", Cursor: -1, CreatedAt: time.Now().UTC()}
}

// Every hold query matches a transaction by its recorded host id as well as
// by its host: the unfinished check and the PREPARE under the write lock,
// retained deadman work, newer journal entries, and the newer revertible
// and unrestorable changes, including the record-keyed variants. A host id
// that differs, or none, matches by name alone. A match by host id alone is
// marked ByUniqueID. The recorded FleetID matches nothing. No other query
// builds a host key clause.
//
// @spec pkg-held-host-integration
// @ac AC-23
func TestEveryHoldQueryMatchesByHostUUID(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-23")
	ctx := context.Background()
	open := func(t *testing.T) *SQLite {
		s, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	byNew := HostKeys{Names: []string{"10.0.0.2"}, UniqueIDs: []string{"F"}}
	other := HostKeys{Names: []string{"10.0.0.2"}, UniqueIDs: []string{"G"}}
	t.Run("unfinished, PREPARE and retained work", func(t *testing.T) {
		s := open(t)
		held := idEntry("10.0.0.1", "F")
		if err := s.PrepareTransaction(ctx, held, nil); err != nil {
			t.Fatal(err)
		}
		found, err := s.UnfinishedOn(ctx, byNew, uuid.Nil)
		if err != nil || len(found) != 1 || found[0].TransactionID != held.TxnID || !found[0].ByUniqueID || found[0].UniqueID != "F" || found[0].HostID != "10.0.0.1" {
			t.Fatalf("the unfinished check by host id: %+v, %v", found, err)
		}
		if found, err := s.UnfinishedOn(ctx, HostKeys{Names: []string{"10.0.0.1"}, UniqueIDs: []string{"F"}}, uuid.Nil); err != nil || len(found) != 1 || found[0].ByUniqueID {
			t.Fatalf("a name match is marked as a host id match: %+v, %v", found, err)
		}
		for _, k := range []HostKeys{other, HostNames("10.0.0.2")} {
			if found, err := s.UnfinishedOn(ctx, k, uuid.Nil); err != nil || len(found) != 0 {
				t.Fatalf("keys %s matched another host: %+v, %v", k, found, err)
			}
		}
		var refused *UnfinishedError
		if err := s.PrepareAdmitted(ctx, idEntry("10.0.0.2", "F"), nil, byNew); !errors.As(err, &refused) || len(refused.Unfinished) != 1 || !refused.Unfinished[0].ByUniqueID {
			t.Fatalf("the PREPARE under the write lock admitted a host held by its host id: %v", err)
		}
		if err := s.PrepareAdmitted(ctx, idEntry("10.0.0.2", "G"), nil, other); err != nil {
			t.Fatalf("the PREPARE refused another host id: %v", err)
		}
		if err := s.RecordDeadman(ctx, held.TxnID, []DeadmanLeg{{Scheduler: "at", JobID: "1", Marker: "/m"}}, time.Time{}); err != nil {
			t.Fatal(err)
		}
		got, err := s.RetainedDeadmen(ctx, byNew, uuid.Nil)
		if err != nil || len(got) != 1 || got[0].TransactionID != held.TxnID || !got[0].ByUniqueID || got[0].UniqueID != "F" {
			t.Fatalf("retained work by host id: %+v, %v", got, err)
		}
		if got, err := s.RetainedDeadmen(ctx, other, uuid.Nil); err != nil || len(got) != 0 {
			t.Fatalf("retained work matched another host id: %+v, %v", got, err)
		}
	})
	t.Run("an entry with no host id", func(t *testing.T) {
		// An entry written before entries recorded a host id matches by
		// name alone.
		s := open(t)
		e := idEntry("10.0.0.1", "U")
		if err := s.PrepareTransaction(ctx, e, nil); err != nil {
			t.Fatal(err)
		}
		if err := s.RecordDeadman(ctx, e.TxnID, []DeadmanLeg{{Scheduler: "at", JobID: "1", Marker: "/m"}}, time.Time{}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`UPDATE recover_journal SET `+uniqueIDColumn+` = NULL WHERE txn_id = ?`, e.TxnID.String()); err != nil {
			t.Fatal(err)
		}
		if got, err := s.RetainedDeadmen(ctx, byNew, uuid.Nil); err != nil || len(got) != 0 {
			t.Fatalf("retained work with no host id matched one: %+v, %v", got, err)
		}
		if found, err := s.UnfinishedOn(ctx, byNew, uuid.Nil); err != nil || len(found) != 0 {
			t.Fatalf("an unfinished entry with no host id matched one: %+v, %v", found, err)
		}
		if got, err := s.RetainedDeadmen(ctx, HostNames("10.0.0.1"), uuid.Nil); err != nil || len(got) != 1 || got[0].ByUniqueID || got[0].UniqueID != "" {
			t.Fatalf("retained work with no host id by its name: %+v, %v", got, err)
		}
	})
	t.Run("the terminal row copies its entry's host id", func(t *testing.T) {
		s := open(t)
		e := idEntry("10.0.0.1", "U")
		if err := s.PrepareTransaction(ctx, e, nil); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		if err := s.PersistResult(ctx, &api.TransactionResult{TransactionID: e.TxnID, Status: api.StatusCommitted, StartedAt: now, FinishedAt: now,
			Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: e.TxnID, HostID: "10.0.0.1", RuleID: "r", Decision: api.StatusCommitted, StartedAt: now, FinishedAt: now, Signature: []byte{}}}); err != nil {
			t.Fatal(err)
		}
		record, err := s.Get(ctx, e.TxnID)
		if err != nil || record.HostUUID != "U" {
			t.Fatalf("the terminal row does not carry its entry's host id: %+v, %v", record, err)
		}
		// Once the entry is gone, the entry read back from the terminal row
		// keeps its host id, and a row written again for the transaction
		// keeps the host id of the row it replaces.
		if err := s.ClearJournalEntry(ctx, e.TxnID); err != nil {
			t.Fatal(err)
		}
		entry, err := s.LoadJournalEntry(ctx, e.TxnID)
		if err != nil || entry.HostUUID != "U" || entry.HostID != "10.0.0.1" {
			t.Fatalf("the entry read back from its terminal row lost its host id: %+v, %v", entry, err)
		}
		if err := s.PersistResult(ctx, &api.TransactionResult{TransactionID: e.TxnID, Status: api.StatusRolledBack, StartedAt: now, FinishedAt: now,
			Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: e.TxnID, HostID: "10.0.0.1", RuleID: "r", Decision: api.StatusRolledBack, StartedAt: now, FinishedAt: now, Signature: []byte{}}}); err != nil {
			t.Fatal(err)
		}
		if record, err := s.Get(ctx, e.TxnID); err != nil || record.HostUUID != "U" || record.Status != api.StatusRolledBack {
			t.Fatalf("a row written again after the entry was cleared lost its host id: %+v, %v", record, err)
		}
	})
	t.Run("a quiescence-unknown refusal names its holder's host id", func(t *testing.T) {
		s := open(t)
		e := idEntry("10.0.0.1", "U")
		if err := s.PrepareTransaction(ctx, e, nil); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		marker := Resolution{Unrestorable: true, Residual: api.StatusRollbackFailed}
		if err := s.PersistOutcome(ctx, &api.TransactionResult{TransactionID: e.TxnID, Status: api.StatusRollbackFailed, StartedAt: now, FinishedAt: now,
			Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: e.TxnID, HostID: "10.0.0.1", RuleID: "r", Decision: api.StatusRollbackFailed, StartedAt: now, FinishedAt: now, Signature: []byte{}}}, marker); err != nil {
			t.Fatal(err)
		}
		if err := s.MarkQuiescenceUnknown(ctx, e.TxnID, marker); err != nil {
			t.Fatal(err)
		}
		err := s.PersistRollback(ctx, e.TxnID, []api.RollbackResult{{StepIndex: 0, Success: true}}, now)
		var held *api.HostHeldError
		if !errors.As(err, &held) || len(held.Holders) != 1 {
			t.Fatalf("a rollback of a transaction whose completion is unknown is not a hold: %v", err)
		}
		if h := held.Holders[0]; h.TransactionID != e.TxnID || h.Host != "10.0.0.1" || h.HostUUID != "U" {
			t.Fatalf("the holder does not carry the host and host id it recorded: %+v", h)
		}
	})
	t.Run("newer journal entries", func(t *testing.T) {
		s := open(t)
		older, newer := idEntry("10.0.0.1", "F"), idEntry("10.0.0.2", "F")
		for _, e := range []api.JournalEntry{older, newer, idEntry("10.0.0.3", "G")} {
			if err := s.PrepareTransaction(ctx, e, nil); err != nil {
				t.Fatal(err)
			}
		}
		got, err := s.NewerJournalEntries(ctx, older.TxnID, HostKeys{Names: []string{"10.0.0.1"}, UniqueIDs: []string{"F"}})
		if err != nil || len(got) != 1 || got[0] != newer.TxnID {
			t.Fatalf("newer entries by host id: %v, %v", got, err)
		}
		if got, err := s.NewerJournalEntries(ctx, older.TxnID, HostNames("10.0.0.1")); err != nil || len(got) != 0 {
			t.Fatalf("newer entries by name alone: %v, %v", got, err)
		}
	})
	t.Run("newer revertible and unrestorable changes", func(t *testing.T) {
		s := open(t)
		target := insertGateRow(t, s, gateRow{host: "10.0.0.1", status: "committed", seq: 1, capturable: true})
		revertible := insertGateRow(t, s, gateRow{host: "10.0.0.2", status: "committed", seq: 2, capturable: true})
		written := insertGateRow(t, s, gateRow{host: "10.0.0.2", status: "errored", seq: 3, capturable: true, applyFailed: true})
		elsewhere := insertGateRow(t, s, gateRow{host: "10.0.0.3", status: "committed", seq: 4, capturable: true})
		for id, hostUUID := range map[uuid.UUID]string{target: "F", revertible: "F", written: "F", elsewhere: "G"} {
			if _, err := s.db.Exec(`UPDATE transactions SET `+uniqueIDColumn+` = ?, fleet_id = 'F' WHERE id = ?`, hostUUID, id.String()); err != nil {
				t.Fatal(err)
			}
		}
		keys := HostKeys{Names: []string{"10.0.0.1"}, UniqueIDs: []string{"F"}}
		rev, err := s.NewerRevertibleOn(ctx, keys, target)
		if err != nil || fmt.Sprint(idsOfRevertible(rev)) != fmt.Sprint([]uuid.UUID{revertible}) || !rev[0].ByUniqueID || rev[0].UniqueID != "F" {
			t.Fatalf("newer revertible by host id: %+v, %v", rev, err)
		}
		if rev, err := s.NewerRevertibleForTxn(ctx, target); err != nil || len(rev) != 1 || rev[0].TransactionID != revertible {
			t.Fatalf("the record-keyed check does not use the record's host id: %+v, %v", rev, err)
		}
		if rev, err := s.NewerRevertibleOn(ctx, HostNames("10.0.0.1"), target); err != nil || len(rev) != 0 {
			t.Fatalf("newer revertible by name alone: %+v, %v", rev, err)
		}
		un, err := s.NewerUnrestorableOn(ctx, keys, target)
		if err != nil || len(un) != 1 || un[0].TransactionID != written || !un[0].ByUniqueID {
			t.Fatalf("newer unrestorable by host id: %+v, %v", un, err)
		}
		if un, err := s.NewerUnrestorableForTxn(ctx, target); err != nil || len(un) != 1 || un[0].TransactionID != written {
			t.Fatalf("the record-keyed check does not use the record's host id: %+v, %v", un, err)
		}
		if un, err := s.NewerUnrestorableOn(ctx, HostNames("10.0.0.1"), target); err != nil || len(un) != 0 {
			t.Fatalf("newer unrestorable by name alone: %+v, %v", un, err)
		}
	})
	t.Run("rows that recorded no host id", func(t *testing.T) {
		// A row from before the migration, or from work with no HostUUID,
		// has a NULL host id. Every query reads it as none and matches it
		// by name.
		s := open(t)
		target := insertGateRow(t, s, gateRow{host: "10.0.0.1", status: "committed", seq: 1, capturable: true})
		revertible := insertGateRow(t, s, gateRow{host: "10.0.0.1", status: "committed", seq: 2, capturable: true})
		written := insertGateRow(t, s, gateRow{host: "10.0.0.1", status: "errored", seq: 3, capturable: true, applyFailed: true})
		if rev, err := s.NewerRevertibleForTxn(ctx, target); err != nil || len(rev) != 1 || rev[0].TransactionID != revertible || rev[0].ByUniqueID || rev[0].UniqueID != "" {
			t.Fatalf("newer revertible for a record with no host id: %+v, %v", rev, err)
		}
		if rev, err := s.NewerRevertibleOn(ctx, HostKeys{Names: []string{"10.0.0.1"}, UniqueIDs: []string{"U"}}, target); err != nil || len(rev) != 1 || rev[0].ByUniqueID {
			t.Fatalf("newer revertible beside rows with no host id: %+v, %v", rev, err)
		}
		if un, err := s.NewerUnrestorableForTxn(ctx, target); err != nil || len(un) != 1 || un[0].TransactionID != written {
			t.Fatalf("newer unrestorable for a record with no host id: %+v, %v", un, err)
		}
		if un, err := s.NewerUnrestorableOn(ctx, HostKeys{Names: []string{"10.0.0.1"}, UniqueIDs: []string{"U"}}, target); err != nil || len(un) != 1 {
			t.Fatalf("newer unrestorable beside rows with no host id: %+v, %v", un, err)
		}
	})
}

// keyQueries are the store functions that build a host key clause. A new
// one must be added here and to [TestEveryHoldQueryMatchesByHostUUID].
var keyQueries = []string{"NewerJournalEntries", "NewerRevertibleOn", "NewerUnrestorableOn", "RetainedDeadmen", "unfinishedOn"}

// No store query builds a host key clause outside [keyQueries].
//
// @spec pkg-held-host-integration
// @ac AC-23
func TestNoOtherQueryBuildsAHostKeyClause(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-23")
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	found := map[string]bool{}
	for _, de := range entries {
		name := de.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name == "host_keys.go" {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "clause" || sel.Sel.Name == "exactClause") {
						found[fn.Name.Name] = true
					}
				}
				return true
			})
		}
	}
	var got []string
	for name := range found {
		got = append(got, name)
	}
	sort.Strings(got)
	if fmt.Sprint(got) != fmt.Sprint(keyQueries) {
		t.Fatalf("functions building a host key clause = %v, want %v", got, keyQueries)
	}
}

func idsOfRevertible(found []NewerRevertible) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(found))
	for _, n := range found {
		out = append(out, n.TransactionID)
	}
	return out
}

// The host-id migration adds a nullable column to recover_journal and to
// transactions and moves the guarded view to the current format. A store at
// the format before it upgrades in one open, keeps every row, and infers no
// host id for an existing entry or row, which then loads with none; an
// entry PREPARE records after the upgrade, as an interrupted run leaves it,
// carries its host id.
//
// @spec pkg-held-host-integration
// @ac AC-24
func TestTheHostUUIDMigrationRecordsItOnAnEntry(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-24")
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "store.db")
	raw := schemaN(t, path, schemaVersion-1)
	old := uuid.New()
	if _, err := raw.Exec(`INSERT INTO recover_journal
		(txn_id,host_id,rule_id,transactional,phase,cursor,intent_json,created_at,start_seq)
		VALUES (?,'10.0.0.1','legacy',1,'prepared',-1,'[]','2026-12-01T00:00:00Z',3)`, old.String()); err != nil {
		t.Fatal(err)
	}
	finished := uuid.New()
	if _, err := raw.Exec(`INSERT INTO transactions (id, rule_id, host_id, fleet_id, status, transactional, started_at, finished_at, envelope_json, envelope_sig)
		VALUES (?, 'legacy', '10.0.0.1', 'F', 'committed', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:01Z', '{}', x'')`, finished.String()); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatalf("open the format before the current one: %v", err)
	}
	defer s.Close()
	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM schema_migration_history WHERE version = ?`, schemaVersion).Scan(&count); err != nil || count != 1 {
		t.Fatalf("version %d recorded %d times (%v)", schemaVersion, count, err)
	}
	var view string
	if err := s.db.QueryRow(`SELECT version FROM schema_version`).Scan(&view); err != nil || view != fmt.Sprintf("kensa-store:%d", schemaVersion) {
		t.Fatalf("guard view %q, schema %d (%v)", view, schemaVersion, err)
	}
	// The migration is the one that adds the column: the format before it
	// has none.
	for _, table := range []string{"recover_journal", "transactions"} {
		if !strings.Contains(migrations[schemaVersion-1], "ALTER TABLE "+table+" ADD COLUMN "+uniqueIDColumn) {
			t.Fatalf("the current migration does not add the host id to %s:\n%s", table, migrations[schemaVersion-1])
		}
	}
	var id *string
	if err := s.db.QueryRow(`SELECT `+uniqueIDColumn+` FROM recover_journal WHERE txn_id = ?`, old.String()).Scan(&id); err != nil || id != nil {
		t.Fatalf("the existing entry was given a host id: %v (%v)", id, err)
	}
	if err := s.db.QueryRow(`SELECT `+uniqueIDColumn+` FROM transactions WHERE id = ?`, finished.String()).Scan(&id); err != nil || id != nil {
		t.Fatalf("the existing row was given a host id: %v (%v)", id, err)
	}
	if got, err := s.Get(ctx, finished); err != nil || got.HostUUID != "" {
		t.Fatalf("the existing row loads with a host id: %+v, %v", got, err)
	}
	if got, err := s.LoadJournalEntry(ctx, old); err != nil || got.HostUUID != "" {
		t.Fatalf("the existing entry loads with a host id: %+v, %v", got, err)
	}
	e := idEntry("10.0.0.2", "U")
	if err := s.PrepareTransaction(ctx, e, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT `+uniqueIDColumn+` FROM recover_journal WHERE txn_id = ?`, e.TxnID.String()).Scan(&id); err != nil || id == nil || *id != "U" {
		t.Fatalf("the PREPARE did not record its host id: %v (%v)", id, err)
	}
	if got, err := s.LoadJournalEntry(ctx, e.TxnID); err != nil || got.HostUUID != "U" {
		t.Fatalf("the interrupted entry does not load with its host id: %+v, %v", got, err)
	}
}

// A store at the format before the rollback-outcome migration, two formats
// before the host-id migration, upgrades through both in one open: each
// later version is recorded once, the view reads the current format, the
// existing journal entry, transaction row and rollback row keep their
// values with no host id and no outcome inferred, and a PREPARE after the
// upgrade records its host id.
//
// @spec transaction-log
// @ac AC-25
func TestAStoreBeforeBothNewMigrationsUpgradesInOneOpen(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-25")
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "store.db")
	before, hostID := -1, -1
	for i, m := range migrations {
		if strings.Contains(m, "ADD COLUMN outcome") {
			before = i
		}
		if strings.Contains(m, "ADD COLUMN "+uniqueIDColumn) {
			hostID = i
		}
	}
	if before < 1 || hostID <= before {
		t.Fatalf("the outcome migration (%d) does not come before the host-id migration (%d)", before, hostID)
	}
	raw := schemaN(t, path, before)
	entry, finished := uuid.New(), uuid.New()
	if _, err := raw.Exec(`INSERT INTO recover_journal
		(txn_id,host_id,rule_id,transactional,phase,cursor,intent_json,created_at,start_seq)
		VALUES (?,'10.0.0.1','legacy',1,'prepared',-1,'[]','2026-12-01T00:00:00Z',3)`, entry.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO transactions (id, rule_id, host_id, fleet_id, status, transactional, started_at, finished_at, envelope_json, envelope_sig)
		VALUES (?, 'legacy', '10.0.0.1', 'F', 'committed', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:01Z', '{}', x'')`, finished.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO rollback_events(transaction_id,step_index,source,executed_at,success,detail)
		VALUES(?,0,'manual','2026-12-01T00:00:02Z',1,'old')`, finished.String()); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatalf("open a store two formats back: %v", err)
	}
	defer s.Close()
	for v := before + 1; v <= schemaVersion; v++ {
		var count int
		if err := s.db.QueryRow(`SELECT count(*) FROM schema_migration_history WHERE version = ?`, v).Scan(&count); err != nil || count != 1 {
			t.Fatalf("version %d recorded %d times (%v)", v, count, err)
		}
	}
	var view string
	if err := s.db.QueryRow(`SELECT version FROM schema_version`).Scan(&view); err != nil || view != fmt.Sprintf("kensa-store:%d", schemaVersion) {
		t.Fatalf("guard view %q, schema %d (%v)", view, schemaVersion, err)
	}
	var outcome, id *string
	var success int
	if err := s.db.QueryRow(`SELECT outcome, success FROM rollback_events WHERE transaction_id = ?`, finished.String()).Scan(&outcome, &success); err != nil || outcome != nil || success != 1 {
		t.Fatalf("the rollback row changed: outcome %v success %d (%v)", outcome, success, err)
	}
	if err := s.db.QueryRow(`SELECT `+uniqueIDColumn+` FROM transactions WHERE id = ?`, finished.String()).Scan(&id); err != nil || id != nil {
		t.Fatalf("the transaction row was given a host id: %v (%v)", id, err)
	}
	if got, err := s.Get(ctx, finished); err != nil || got.HostUUID != "" || got.FleetID != "F" || got.HostID != "10.0.0.1" {
		t.Fatalf("the transaction row reads back changed: %+v, %v", got, err)
	}
	if got, err := s.LoadJournalEntry(ctx, entry); err != nil || got.HostUUID != "" || got.HostID != "10.0.0.1" {
		t.Fatalf("the journal entry reads back changed: %+v, %v", got, err)
	}
	e := idEntry("10.0.0.2", "U")
	if err := s.PrepareTransaction(ctx, e, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := s.LoadJournalEntry(ctx, e.TxnID); err != nil || got.HostUUID != "U" {
		t.Fatalf("a PREPARE after the upgrade does not record its host id: %+v, %v", got, err)
	}
}
