package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// The migration that adds rollback_events.outcome keeps the rows of a
// store at the format before it: they keep their success and stay NULL. A
// rollback recorded afterwards says what became of each step: restored,
// runtime_pending for a runtime-residue partial, or partial for a step of a
// kept-outputs record or its acceptance. The test finds that
// migration by its DDL, so it holds whichever number the migration takes.
//
// @spec transaction-log
// @ac AC-24
func TestRollbackOutcomeMigrationKeepsEarlierRows(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-24")
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "store.db")
	before := -1
	for i, m := range migrations {
		if strings.Contains(m, "ADD COLUMN outcome") {
			before = i
		}
	}
	if before < 1 {
		t.Fatal("no migration adds rollback_events.outcome")
	}
	raw := schemaN(t, path, before)
	legacy, rolled, residue, kept := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{legacy, rolled, residue, kept} {
		if _, err := raw.Exec(`INSERT INTO transactions(id,rule_id,host_id,status,transactional,started_at,finished_at,envelope_json,envelope_sig)
 VALUES(?,'r','h','committed',1,'2026-11-01T00:00:00Z','2026-11-01T00:00:01Z','{"schema_version":"v1"}',x'090807')`, id.String()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := raw.Exec(`INSERT INTO rollback_events(transaction_id,step_index,source,executed_at,success,detail)
 VALUES(?,0,'manual','2026-11-01T00:00:02Z',1,'old')`, legacy.String()); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var view string
	if err := s.db.QueryRow(`SELECT version FROM schema_version`).Scan(&view); err != nil || view != fmt.Sprintf("kensa-store:%d", schemaVersion) {
		t.Fatalf("guard view %q at schema %d (%v)", view, schemaVersion, err)
	}
	outcome := func(id uuid.UUID, step int) (sql.NullString, int) {
		t.Helper()
		var o sql.NullString
		var success int
		if err := s.db.QueryRow(`SELECT outcome, success FROM rollback_events WHERE transaction_id=? AND step_index=?`, id.String(), step).Scan(&o, &success); err != nil {
			t.Fatal(err)
		}
		return o, success
	}
	if o, success := outcome(legacy, 0); o.Valid || success != 1 {
		t.Errorf("an earlier row changed: outcome %+v success %d", o, success)
	}
	at := time.Now().UTC()
	if err := s.PersistRollback(ctx, rolled, []api.RollbackResult{{StepIndex: 0, Success: true, Source: "manual", ExecutedAt: at}}, at); err != nil {
		t.Fatal(err)
	}
	if o, _ := outcome(rolled, 0); o.String != "restored" {
		t.Errorf("a restored step recorded %+v", o)
	}
	if err := s.PersistRuntimeResidue(ctx, residue, []api.RollbackResult{
		{StepIndex: 0, Success: true, ExecutedAt: at},
		{StepIndex: 1, PartialRestore: true, Detail: "running value not set", ExecutedAt: at},
	}, at); err != nil {
		t.Fatal(err)
	}
	if o, success := outcome(residue, 0); o.String != "restored" || success != 1 {
		t.Errorf("a restored step of a residue outcome recorded %+v, success %d", o, success)
	}
	if o, success := outcome(residue, 1); o.String != "runtime_pending" || success != 0 {
		t.Errorf("a residue partial recorded %+v, success %d", o, success)
	}
	// The kept-outputs record and its acceptance write a partial step as
	// partial, and a restored one as restored.
	keptSteps := []api.RollbackResult{
		{StepIndex: 0, Success: true, ExecutedAt: at},
		{StepIndex: 1, PartialRestore: true, Detail: "audit outputs kept", ExecutedAt: at},
	}
	if err := s.PersistKeptOutputs(ctx, kept, keptSteps, at); err != nil {
		t.Fatal(err)
	}
	if err := s.PersistAcceptedPartial(ctx, kept, keptSteps, at); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{SourceKeptOutputs, SourceAcceptedPartial} {
		for step, want := range []string{"restored", "partial"} {
			var o sql.NullString
			if err := s.db.QueryRow(`SELECT outcome FROM rollback_events WHERE transaction_id=? AND step_index=? AND source=?`, kept.String(), step, source).Scan(&o); err != nil {
				t.Fatal(err)
			}
			if o.String != want {
				t.Errorf("%s step %d recorded %+v, want %s", source, step, o, want)
			}
		}
	}
}

// A store opened by this build is upgraded past the format an earlier build
// supports, and the format guard refuses at open a store whose history is
// newer than the build's own format, before any write. The test shows the
// refusal with a store one format ahead of this build; an earlier build
// applies the same guard with its own, lower format.
//
// @spec transaction-log
// @ac AC-24
func TestAnUpgradedStoreIsRefusedByABuildThatSupportsLess(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-24")
	ctx := context.Background()
	before := -1
	for i, m := range migrations {
		if strings.Contains(m, "ADD COLUMN outcome") {
			before = i
		}
	}
	if before < 0 {
		t.Fatal("no migration adds rollback_events.outcome")
	}
	path := filepath.Join(t.TempDir(), "s.db")
	if err := schemaN(t, path, before).Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	var upgraded int
	if err := s.db.QueryRow(`SELECT MAX(version) FROM schema_migration_history`).Scan(&upgraded); err != nil || upgraded <= before {
		t.Fatalf("the store was not upgraded past format %d: %d (%v)", before, upgraded, err)
	}
	if _, err := s.db.Exec(`INSERT INTO schema_migration_history(version) VALUES(?)`, schemaVersion+1); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	sum := func() [32]byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return sha256.Sum256(b)
	}
	was := sum()
	if s, err := OpenSQLite(ctx, path); err == nil {
		_ = s.Close()
		t.Fatal("a store newer than this build was opened")
	} else if !strings.Contains(err.Error(), fmt.Sprintf("schema %d requires a newer Kensa", schemaVersion+1)) {
		t.Fatalf("the refusal does not name the newer format: %v", err)
	}
	if sum() != was {
		t.Error("the refused open changed the store")
	}
}
