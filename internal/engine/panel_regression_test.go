package engine_test

import (
	"context"
	"database/sql"
	"encoding/json"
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
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/evidence"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/store"
)

// terminalFileFixture has a successful Apply whose inverse did not complete.
// It uses a real captured file and store, not a fabricated missing-prestate row.
func terminalFileFixture(t *testing.T) *cancellationFixture {
	t.Helper()
	ctx := context.Background()
	f := newCancellationFixture(t)
	f.txn.Steps = f.txn.Steps[:1]
	pre, err := filecontent.New().Capture(ctx, f.transport, f.txn.Steps[0].Params)
	if err != nil {
		t.Fatal(err)
	}
	pre.StepIndex = 0
	now := time.Now().UTC().Add(-time.Second)
	f.txn.StartedAt = now
	if err := f.store.PrepareTransaction(ctx, api.JournalEntry{TxnID: f.txn.ID, HostID: f.txn.HostID, RuleID: f.txn.RuleID, Transactional: true, Phase: "applying", Cursor: 0, Intent: f.txn.Steps, CreatedAt: now}, []api.PreState{*pre}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.files[0], []byte("changed-0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env := &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: f.txn.ID, HostID: f.txn.HostID, RuleID: f.txn.RuleID, Severity: "critical", Decision: api.StatusRollbackFailed, StartedAt: now, FinishedAt: now.Add(time.Millisecond), PreStateBundle: []api.PreState{*pre}}
	env.ApplySteps = []api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: true}}
	signer, err := evidence.Generate()
	if err != nil {
		t.Fatal(err)
	}
	sig, key, err := signer.Sign(env)
	if err != nil {
		t.Fatal(err)
	}
	env.Signature = sig
	env.SigningKeyID = key
	result := &api.TransactionResult{TransactionID: f.txn.ID, Status: api.StatusRollbackFailed, StartedAt: env.StartedAt, FinishedAt: env.FinishedAt, Error: errors.New("original inverse failure"), Steps: []api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: true}}, Envelope: env}
	if err := f.store.PersistOutcome(ctx, result, store.Resolution{Pending: []int{0}}); err != nil {
		t.Fatal(err)
	}
	return f
}

// @spec engine-transaction
// @ac AC-41
func TestManualRollbackClosesRecoveryState(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-41")
	f := terminalFileFixture(t)
	ctx := context.Background()
	record, err := f.store.Get(ctx, f.txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	r, err := f.engine.RollbackTransaction(ctx, f.transport, record)
	if err != nil || r == nil || !r.Success {
		t.Fatalf("manual=%+v %v", r, err)
	}
	f.expectFile(t, 0, true)
	report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
	if err != nil || len(report.Results) != 0 || len(report.Refusals) != 0 {
		t.Fatalf("manual restore was replayed: %+v %v", report, err)
	}
	f.expectMarker(t, true, false)
}

type panelFactory struct{ tr api.Transport }

func (f panelFactory) Connect(context.Context, api.HostConfig) (api.Transport, error) {
	return f.tr, nil
}

// @spec engine-transaction
// @ac AC-42
func TestAPIRollbackRefusesUnknownQuiescence(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-42")
	f := terminalFileFixture(t)
	ctx := context.Background()
	if err := f.store.MarkQuiescenceUnknown(ctx, f.txn.ID, store.Resolution{Pending: []int{0}}); err != nil {
		t.Fatal(err)
	}
	k, err := api.New(api.Config{Engine: f.engine, Log: f.store, TransportFactory: panelFactory{f.transport}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := k.Rollback(ctx, api.HostConfig{Hostname: f.txn.HostID}, f.txn.ID)
	want := fmt.Sprintf("kensa recover --host %s --txn %s --acknowledge-quiescence", f.txn.HostID, f.txn.ID)
	if err == nil || !strings.Contains(err.Error(), want) || result != nil {
		t.Fatalf("unknown manual restore admitted: %+v %v want %q", result, err, want)
	}
	f.expectFile(t, 0, false)
	f.expectMarker(t, false, true)
}

// @spec recovery-replay
// @ac AC-17
func TestTerminalRecoveryRefusesSupersededState(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-17")
	for _, arm := range []string{"same-rule", "same-target", "missing-later-capture", "other-host", "disjoint-target"} {
		t.Run(arm, func(t *testing.T) {
			f := terminalFileFixture(t)
			ctx := context.Background()
			target := f.files[0]
			host := f.txn.HostID
			rule := f.txn.RuleID
			if arm != "same-rule" {
				rule = "later-other-rule"
			}
			if arm == "other-host" {
				host = "different-host"
			}
			if arm == "disjoint-target" {
				target = f.files[1]
			}
			later := &api.Transaction{ID: uuid.New(), HostID: host, RuleID: rule, Transactional: true, StartedAt: time.Now().UTC(), Steps: []api.Step{{Index: 0, Mechanism: "file_content", Params: api.Params{"path": target, "content": "later-B\n", "mode": "0600"}}}}
			b, err := f.engine.Run(ctx, f.transport, later, false)
			if err != nil || b.Status != api.StatusCommitted {
				t.Fatalf("B did not commit: %+v %v", b, err)
			}
			if arm == "missing-later-capture" {
				db, err := sql.Open("sqlite", f.db)
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				if _, err := db.Exec(`DELETE FROM pre_states WHERE transaction_id=?`, b.TransactionID.String()); err != nil {
					t.Fatal(err)
				}
			}
			report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
			if err != nil {
				t.Fatal(err)
			}
			refuse := arm == "same-rule" || arm == "same-target" || arm == "missing-later-capture"
			if refuse {
				if len(report.Refusals) != 1 || len(report.Results) != 0 || report.Refusals[0].Findings[0].Code != "superseded" {
					t.Fatalf("later state overwritten: %+v", report)
				}
				body, _ := os.ReadFile(f.files[0])
				if string(body) != "later-B\n" {
					t.Fatalf("B bytes lost: %q", body)
				}
			} else if len(report.Results) != 1 || len(report.Refusals) != 0 {
				t.Fatalf("disjoint control refused: %+v", report)
			}
		})
	}
}

func terminalRow(t *testing.T, db *sql.DB, id uuid.UUID) string {
	t.Helper()
	var b string
	if err := db.QueryRow(`SELECT json_array(id,rule_id,host_id,fleet_id,status,transactional,severity,started_at,finished_at,committed_at,rolled_back_at,envelope_json,hex(envelope_sig),error_text,session_id) FROM transactions WHERE id=?`, id.String()).Scan(&b); err != nil {
		t.Fatal(err)
	}
	return b
}

// @spec recovery-replay
// @ac AC-18
func TestRecoveryPreservesOriginalSignedRow(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-18")
	f := terminalFileFixture(t)
	ctx := context.Background()
	sess := &store.Session{ID: uuid.New(), StartedAt: time.Now().UTC().Add(-time.Hour), Hostname: f.txn.HostID, Subcommand: "remediate"}
	if err := f.store.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if err := f.store.AttachTransaction(ctx, f.txn.ID, sess.ID); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", f.db)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	before := terminalRow(t, db, f.txn.ID)
	report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
	if err != nil || len(report.Results) != 1 {
		t.Fatalf("recover=%+v %v", report, err)
	}
	after := terminalRow(t, db, f.txn.ID)
	if before != after {
		t.Fatalf("original signed history replaced:\nbefore=%s\nafter=%s", before, after)
	}
	var events int
	if err := db.QueryRow(`SELECT count(*) FROM rollback_events WHERE transaction_id=? AND source='recovery'`, f.txn.ID.String()).Scan(&events); err != nil || events == 0 {
		t.Fatalf("recovery evidence absent: %d %v", events, err)
	}
	f.expectMarker(t, true, false)
}

// @spec recovery-replay
// @ac AC-19
func TestAcknowledgedCrashIncludesInFlightProductionStep(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-19")
	if dir := os.Getenv("KENSA_R2_UNKNOWN_CRASH_DIR"); dir != "" {
		f := newCancellationFixtureAt(t, dir)
		f.transport.target = f.files[1]
		f.transport.mode = "disconnect"
		raw, err := json.Marshal(crashFixtureManifest{DB: f.db, ID: f.txn.ID, Files: f.files, Before: f.before})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "fixture.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		reg := handler.NewRegistry()
		reg.Register(filecontent.New())
		e := engine.New(engine.WithStore(crashStore{SQLite: f.store, cut: "after-detected-flag"}), engine.WithRegistry(reg))
		_, _ = e.Run(context.Background(), f.transport, f.txn, false)
		t.Fatal("crash boundary missed")
	}
	dir := t.TempDir()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "-test.run=^TestAcknowledgedCrashIncludesInFlightProductionStep$")
	cmd.Env = append(os.Environ(), "KENSA_R2_UNKNOWN_CRASH_DIR="+dir)
	output, err := cmd.CombinedOutput()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 77 {
		t.Fatalf("cut=%v %s", err, output)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m crashFixtureManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenSQLite(context.Background(), m.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	reg := handler.NewRegistry()
	reg.Register(filecontent.New())
	e := engine.New(engine.WithStore(st), engine.WithRegistry(reg))
	tr := &cancellationTransport{}
	refused, err := e.RecoverReport(context.Background(), tr, "fixture")
	if err != nil || len(refused.Refusals) != 1 {
		t.Fatalf("default=%+v %v", refused, err)
	}
	report, err := e.RecoverAcknowledged(context.Background(), tr, "fixture", m.ID)
	if err != nil || len(report.Results) != 1 {
		t.Fatalf("ack=%+v %v", report, err)
	}
	for i, path := range m.Files {
		body, err := os.ReadFile(path)
		if err != nil || string(body) != m.Before[i] {
			t.Errorf("captured step %d skipped: %q %v", i, body, err)
		}
	}
}

type panelSlowCancel struct{}

func (panelSlowCancel) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	return "slow-cancel", time.Now().Add(3 * time.Second).Unix(), nil
}
func (panelSlowCancel) Cancel(ctx context.Context, _ api.Transport, _ uuid.UUID) error {
	select {
	case <-time.After(500 * time.Millisecond):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// @spec engine-transaction
// @ac AC-44
func TestCommitTimerCancelKeepsBaseTiming(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-44")
	f := newCancellationFixture(t)
	reg := handler.NewRegistry()
	reg.Register(filecontent.New())
	e := engine.New(engine.WithRegistry(reg), engine.WithStore(f.store), engine.WithDeadman(panelSlowCancel{}))
	rule := multiStepRule([]api.RemediationStep{{Mechanism: "file_content", Params: f.txn.Steps[0].Params}})
	plan, err := e.PlanTransaction(context.Background(), f.transport, rule)
	if err != nil {
		t.Fatal(err)
	}
	plan.HostID = f.txn.HostID
	plan.ControlChannelSensitive = true
	r, err := e.ExecutePlan(context.Background(), f.transport, plan)
	if err != nil || r.Status != api.StatusCommitted || r.Error != nil {
		t.Fatalf("uncanceled commit changed by unreachable phase budgets: %+v %v", r, err)
	}
}

type panelCancelFailure struct{ cancel context.CancelFunc }

func (d panelCancelFailure) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	d.cancel()
	return "still-armed", time.Now().Add(120 * time.Second).Unix(), nil
}
func (panelCancelFailure) Cancel(context.Context, api.Transport, uuid.UUID) error {
	return errors.New("timer cancel failed")
}

// @spec engine-transaction
// @ac AC-45
func TestZeroAttemptTimerFailureRetainsUnsafeIntent(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-45")
	f := newCancellationFixture(t)
	caller, cancel := context.WithCancel(context.Background())
	defer cancel()
	reg := handler.NewRegistry()
	reg.Register(filecontent.New())
	e := engine.New(engine.WithRegistry(reg), engine.WithStore(f.store), engine.WithDeadman(panelCancelFailure{cancel}))
	rule := multiStepRule([]api.RemediationStep{{Mechanism: "file_content", Params: f.txn.Steps[0].Params}})
	plan, err := e.PlanTransaction(context.Background(), f.transport, rule)
	if err != nil {
		t.Fatal(err)
	}
	plan.HostID = f.txn.HostID
	plan.ControlChannelSensitive = true
	r, err := e.ExecutePlan(caller, f.transport, plan)
	if err != nil || len(r.Steps) != 0 || r.Error == nil {
		t.Fatalf("zero-attempt fixture failed: %+v %v", r, err)
	}
	marker, err := f.store.LoadResolution(context.Background(), r.TransactionID)
	if err != nil || marker == nil || marker.Resolved || !marker.QuiescenceUnknown || r.HostUnchanged {
		t.Fatalf("armed timer silently discarded: result=%+v marker=%+v %v", r, marker, err)
	}
	report, err := e.RecoverReport(context.Background(), f.transport, f.txn.HostID)
	if err != nil || len(report.Refusals) != 1 {
		t.Fatalf("armed timer admitted recovery: %+v %v", report, err)
	}
}

type panelFailedInverse struct{ *filecontent.Handler }

func (panelFailedInverse) Rollback(context.Context, api.Transport, *api.PreState) (*api.RollbackResult, error) {
	return nil, errors.New("inverse still unavailable")
}

// @spec recovery-replay
// @ac AC-18
func TestFailedRecoveryPreservesActionableSession(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-18")
	f := terminalFileFixture(t)
	ctx := context.Background()
	sess := &store.Session{ID: uuid.New(), StartedAt: time.Now().UTC().Add(-time.Hour), Hostname: f.txn.HostID, Subcommand: "remediate"}
	if err := f.store.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if err := f.store.AttachTransaction(ctx, f.txn.ID, sess.ID); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", f.db)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	before := terminalRow(t, db, f.txn.ID)
	reg := handler.NewRegistry()
	reg.Register(&panelFailedInverse{filecontent.New()})
	e := engine.New(engine.WithStore(f.store), engine.WithRegistry(reg))
	report, err := e.RecoverReport(ctx, f.transport, f.txn.HostID)
	if err != nil || len(report.Results) != 1 || report.Results[0].Status != api.StatusRollbackFailed {
		t.Fatalf("failed inverse=%+v %v", report, err)
	}
	prune, err := f.store.PruneSessions(ctx, time.Now().UTC().Add(time.Hour))
	if err != nil || prune.UnresolvedTransactionsRetained != 1 {
		t.Fatalf("lost actionable record: %+v %v", prune, err)
	}
	after := terminalRow(t, db, f.txn.ID)
	if after != before {
		t.Fatalf("failed recovery replaced original: %s -> %s", before, after)
	}
	var count int
	if err := db.QueryRow(`SELECT count(*) FROM sessions WHERE id=?`, sess.ID.String()).Scan(&count); err != nil || count != 1 {
		t.Fatalf("actionable session pruned: %d %v", count, err)
	}
}
