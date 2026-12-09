package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// schemaN builds a store at format n from the current migration bodies,
// recording history the way the runner does.
func schemaN(t *testing.T, path string, n int) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := db.Exec(migrations[i]); err != nil {
			t.Fatal(err)
		}
		table := "schema_version"
		if i+1 >= 4 {
			table = "schema_migration_history"
		}
		if _, err := db.Exec("INSERT INTO "+table+"(version) VALUES(?)", i+1); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// A format-3 store (the v0.13.0 release) migrates through 4 to 5 in one
// open, and a store already at format 4 upgrades to 5. Both keep every
// existing row and its signed bytes, existing rows record no identity, and
// a PREPARE after the upgrade records one that its terminal row copies.
//
// @spec transaction-log
// @ac AC-14
// @ac AC-15
func TestTargetIdentityMigrationUpgradesFormats3And4(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-14\n// @ac AC-15")
	for _, format := range []int{3, 4} {
		t.Run(fmt.Sprintf("format-%d", format), func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "store.db")
			raw := schemaN(t, path, format)
			terminal, leftover := uuid.New(), uuid.New()
			body := `{"schema_version":"v1","decision":"committed"}`
			sig := []byte{9, 8, 7}
			for _, id := range []uuid.UUID{terminal, leftover} {
				if _, err := raw.Exec(`INSERT INTO transactions(id,rule_id,host_id,status,transactional,started_at,finished_at,envelope_json,envelope_sig)
 VALUES(?,'legacy','h','committed',1,'2026-11-01T00:00:00Z','2026-11-01T00:00:01Z',?,?)`, id.String(), body, sig); err != nil {
					t.Fatal(err)
				}
			}
			// A journal entry left beside its terminal row: format 3's
			// migration to 4 refuses an entry with no outcome.
			if _, err := raw.Exec(`INSERT INTO recover_journal
		(txn_id,host_id,rule_id,transactional,phase,cursor,intent_json,created_at)
		VALUES (?,'h','legacy',1,'applying',0,'[]','2026-11-02T00:00:00Z')`, leftover.String()); err != nil {
				t.Fatal(err)
			}
			// A format-4 store also holds an unfinished entry and its safety
			// record, as a format-4 build writes them.
			open := uuid.New()
			if format == 4 {
				if _, err := raw.Exec(`INSERT INTO recover_journal
		(txn_id,host_id,rule_id,transactional,phase,cursor,intent_json,created_at,start_seq)
		VALUES (?,'h','legacy',1,'prepared',-1,'[]','2026-11-03T00:00:00Z',7)`, open.String()); err != nil {
					t.Fatal(err)
				}
				if _, err := raw.Exec(`INSERT INTO transaction_resolution(txn_id,resolved,quiescence_unknown) VALUES (?,0,0)`, open.String()); err != nil {
					t.Fatal(err)
				}
			}
			// transaction_resolution exists from format 4 on.
			tables := []string{"transactions", "recover_journal"}
			if format >= 4 {
				tables = append(tables, "transaction_resolution")
			}
			rowCounts := func(db *sql.DB) []int {
				var n []int
				for _, table := range tables {
					var c int
					if err := db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&c); err != nil {
						t.Fatal(err)
					}
					n = append(n, c)
				}
				return n
			}
			before := rowCounts(raw)
			if err := raw.Close(); err != nil {
				t.Fatal(err)
			}

			s, err := OpenSQLite(ctx, path)
			if err != nil {
				t.Fatalf("open format %d: %v", format, err)
			}
			defer s.Close()
			for v := format + 1; v <= 5; v++ {
				var count int
				if err := s.db.QueryRow(`SELECT count(*) FROM schema_migration_history WHERE version=?`, v).Scan(&count); err != nil || count != 1 {
					t.Fatalf("version %d recorded %d times (%v)", v, count, err)
				}
			}
			var max int
			if err := s.db.QueryRow(`SELECT MAX(version) FROM schema_migration_history`).Scan(&max); err != nil || max != schemaVersion {
				t.Fatalf("max version %d (%v)", max, err)
			}
			var view string
			if err := s.db.QueryRow(`SELECT version FROM schema_version`).Scan(&view); err != nil || view != fmt.Sprintf("kensa-store:%d", schemaVersion) {
				t.Fatalf("guard view %q (%v)", view, err)
			}
			// An integer-reading opener cannot parse the guard.
			var asInt int
			if err := s.db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM schema_version`).Scan(&asInt); err == nil {
				t.Fatalf("old integer reader admitted the guarded store")
			}

			// Every row is kept, and none records an identity or a clearance.
			if after := rowCounts(s.db); fmt.Sprint(after) != fmt.Sprint(before) {
				t.Fatalf("rows changed by the upgrade: %v -> %v", before, after)
			}
			for _, q := range []string{
				`SELECT count(*) FROM transactions WHERE target_identity_json IS NOT NULL`,
				`SELECT count(*) FROM recover_journal WHERE target_identity_json IS NOT NULL`,
				`SELECT count(*) FROM transaction_resolution WHERE identity_clearance_json IS NOT NULL`,
			} {
				var n int
				if err := s.db.QueryRow(q).Scan(&n); err != nil || n != 0 {
					t.Fatalf("%s: %d (%v)", q, n, err)
				}
			}
			for _, id := range []uuid.UUID{terminal, leftover} {
				var gotBody string
				var gotSig []byte
				if err := s.db.QueryRow(`SELECT envelope_json, envelope_sig FROM transactions WHERE id=?`, id.String()).Scan(&gotBody, &gotSig); err != nil || gotBody != body || string(gotSig) != string(sig) {
					t.Fatalf("signed bytes changed: %q %v (%v)", gotBody, gotSig, err)
				}
				rec, err := s.Get(ctx, id, api.WithoutPreStates())
				if err != nil || rec.TargetIdentity != nil {
					t.Fatalf("legacy record identity %+v (%v)", rec, err)
				}
			}
			entry, err := s.LoadJournalEntry(ctx, leftover)
			if err != nil || entry.TargetIdentity != nil {
				t.Fatalf("legacy journal identity %+v (%v)", entry.TargetIdentity, err)
			}
			if format == 4 {
				entries, err := s.LoadOpenJournalEntries(ctx)
				if err != nil || len(entries) != 1 || entries[0].TxnID != open || entries[0].TargetIdentity != nil {
					t.Fatalf("the unfinished entry did not survive the upgrade unchanged: %+v (%v)", entries, err)
				}
				if seq, known, err := s.StartOrder(ctx, open); err != nil || !known || seq != 7 {
					t.Fatalf("the unfinished entry's start order changed: %d %v %v", seq, known, err)
				}
			}

			// A new PREPARE records identity and the terminal row copies it.
			id := &api.TargetIdentity{InstanceID: uuid.NewString(), MachineID: "m", HostKeysSHA256: "k"}
			fresh := uuid.New()
			now := time.Now().UTC()
			if err := s.PrepareTransaction(ctx, api.JournalEntry{TxnID: fresh, HostID: "other", RuleID: "r", Phase: "prepared", Cursor: -1, CreatedAt: now, TargetIdentity: id}, nil); err != nil {
				t.Fatal(err)
			}
			got, err := s.LoadJournalEntry(ctx, fresh)
			if err != nil || got.TargetIdentity == nil || *got.TargetIdentity != *id {
				t.Fatalf("journal identity %+v (%v)", got.TargetIdentity, err)
			}
			result := &api.TransactionResult{TransactionID: fresh, Status: api.StatusCommitted, StartedAt: now, FinishedAt: now,
				Envelope: &api.EvidenceEnvelope{SchemaVersion: "v1", TransactionID: fresh, RuleID: "r", HostID: "other", Decision: api.StatusCommitted}}
			if err := s.PersistResult(ctx, result); err != nil {
				t.Fatal(err)
			}
			rec, err := s.Get(ctx, fresh, api.WithoutPreStates())
			if err != nil || rec.TargetIdentity == nil || *rec.TargetIdentity != *id {
				t.Fatalf("terminal identity %+v (%v)", rec, err)
			}
		})
	}
}

// The identity a PREPARE records is durable with its journal entry, every
// journal loader returns it, and the terminal row copies it. Once the
// journal entry is deleted, the record and the entry rebuilt from it still
// carry it, and a rewrite of the terminal row keeps it.
//
// @spec target-identity
// @ac AC-13
func TestTargetIdentityIsDurableWithTheJournalAndTheTerminalRow(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-13")
	ctx := context.Background()
	s := admissionStore(t)
	id := &api.TargetIdentity{InstanceID: uuid.NewString(), MachineID: "m", HostKeysSHA256: "k", HostKeysUnreadable: false}
	entry := admissionEntry("h")
	entry.TargetIdentity = id
	if err := s.PrepareTransaction(ctx, entry, nil); err != nil {
		t.Fatal(err)
	}
	same := func(what string, got *api.TargetIdentity, err error) {
		t.Helper()
		if err != nil || got == nil || *got != *id {
			t.Fatalf("%s: identity %+v (%v), want %+v", what, got, err, *id)
		}
	}
	one := func(what string, entries []api.JournalEntry, err error) {
		t.Helper()
		if err != nil || len(entries) != 1 || entries[0].TxnID != entry.TxnID {
			t.Fatalf("%s: got entries %+v (%v), want only %s", what, entries, err, entry.TxnID)
		}
		same(what, entries[0].TargetIdentity, nil)
	}
	got, err := s.LoadJournalEntry(ctx, entry.TxnID)
	same("LoadJournalEntry", got.TargetIdentity, err)
	entries, err := s.LoadOpenJournalEntries(ctx)
	one("LoadOpenJournalEntries", entries, err)
	entries, err = s.LoadRecoverableJournalEntries(ctx)
	one("LoadRecoverableJournalEntries", entries, err)

	// A restoration that did not finish: the resumable loader returns it.
	now := time.Now().UTC()
	result := &api.TransactionResult{TransactionID: entry.TxnID, Status: api.StatusRollbackFailed, StartedAt: now, FinishedAt: now,
		Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: entry.TxnID, HostID: "h", RuleID: "r", Decision: api.StatusRollbackFailed, StartedAt: now, FinishedAt: now, Signature: []byte{}}}
	if err := s.PersistOutcome(ctx, result, Resolution{Pending: []int{0}, Residual: api.StatusRollbackFailed}); err != nil {
		t.Fatal(err)
	}
	entries, err = s.LoadResumableJournalEntries(ctx)
	one("LoadResumableJournalEntries", entries, err)
	rec, err := s.Get(ctx, entry.TxnID, api.WithoutPreStates())
	if err != nil {
		t.Fatal(err)
	}
	same("Get", rec.TargetIdentity, nil)

	// The journal entry is gone once the transaction is resolved.
	result.Status, result.Envelope.Decision = api.StatusRolledBack, api.StatusRolledBack
	if err := s.PersistOutcome(ctx, result, Resolution{Resolved: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearJournalEntry(ctx, entry.TxnID); err != nil {
		t.Fatal(err)
	}
	var journalRows int
	if err := s.db.QueryRow(`SELECT count(*) FROM recover_journal WHERE txn_id=?`, entry.TxnID.String()).Scan(&journalRows); err != nil || journalRows != 0 {
		t.Fatalf("journal entry still present: %d (%v)", journalRows, err)
	}
	got, err = s.LoadJournalEntry(ctx, entry.TxnID)
	same("LoadJournalEntry from the terminal record", got.TargetIdentity, err)
	rec, err = s.Get(ctx, entry.TxnID, api.WithoutPreStates())
	if err != nil {
		t.Fatal(err)
	}
	same("Get after the journal entry is deleted", rec.TargetIdentity, nil)

	// A rewrite of the terminal row with no journal entry keeps the identity.
	if err := s.PersistResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	rec, err = s.Get(ctx, entry.TxnID, api.WithoutPreStates())
	if err != nil {
		t.Fatal(err)
	}
	same("Get after a rewrite without the journal entry", rec.TargetIdentity, nil)

	// A transaction prepared without an identity records none.
	bare := admissionEntry("other")
	if err := s.PrepareTransaction(ctx, bare, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := s.LoadJournalEntry(ctx, bare.TxnID); err != nil || got.TargetIdentity != nil {
		t.Fatalf("an entry without identity reads %+v (%v)", got.TargetIdentity, err)
	}
	var stored sql.NullString
	if err := s.db.QueryRow(`SELECT target_identity_json FROM recover_journal WHERE txn_id=?`, bare.TxnID.String()).Scan(&stored); err != nil || stored.Valid {
		t.Fatalf("no identity is stored as %q (%v), want NULL", stored.String, err)
	}
}

// A stored identity that does not decode, or decodes without an
// instance_id, is ErrUndecodable for every reader of it, never "no
// identity recorded".
//
// @spec target-identity
// @ac AC-13
// @spec transaction-log
// @ac AC-23
func TestTargetIdentityDamagedValueIsNotLegacy(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-13")
	t.Log("// @spec transaction-log\n// @ac AC-23")
	ctx := context.Background()
	for _, bad := range []string{`{"machine_id":"m"}`, `not json`, `{"instance_id":7}`} {
		t.Run(bad, func(t *testing.T) {
			s, id := undecodableFixture(t, true)
			for _, update := range []string{
				`UPDATE recover_journal SET target_identity_json=? WHERE txn_id=?`,
				`UPDATE transactions SET target_identity_json=? WHERE id=?`,
			} {
				if _, err := s.db.Exec(update, bad, id.String()); err != nil {
					t.Fatal(err)
				}
			}
			for name, read := range map[string]func() error{
				"LoadJournalEntry":              func() error { _, err := s.LoadJournalEntry(ctx, id); return err },
				"LoadRecoverableJournalEntries": func() error { _, err := s.LoadRecoverableJournalEntries(ctx); return err },
				"LoadResumableJournalEntries":   func() error { _, err := s.LoadResumableJournalEntries(ctx); return err },
				"Get":                           func() error { _, err := s.Get(ctx, id, api.WithoutPreStates()); return err },
			} {
				if err := read(); !errors.Is(err, ErrUndecodable) {
					t.Errorf("%s: damaged identity %q: got %v, want ErrUndecodable", name, bad, err)
				}
			}
			open, _ := undecodableFixture(t, false)
			var openID uuid.UUID
			if err := open.db.QueryRow(`SELECT txn_id FROM recover_journal`).Scan(&openID); err != nil {
				t.Fatal(err)
			}
			if _, err := open.db.Exec(`UPDATE recover_journal SET target_identity_json=? WHERE txn_id=?`, bad, openID.String()); err != nil {
				t.Fatal(err)
			}
			if _, err := open.LoadOpenJournalEntries(ctx); !errors.Is(err, ErrUndecodable) {
				t.Errorf("LoadOpenJournalEntries: damaged identity %q: got %v, want ErrUndecodable", bad, err)
			}
		})
	}
}
