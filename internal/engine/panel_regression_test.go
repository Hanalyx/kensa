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
	if err := f.store.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: engine.FakeObservedIdentity(engine.FakeTargetIdentity), TxnID: f.txn.ID, HostID: f.txn.HostID, RuleID: f.txn.RuleID, Transactional: true, Phase: "applying", Cursor: 0, Intent: f.txn.Steps, CreatedAt: now}, []api.PreState{*pre}); err != nil {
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

// terminalFailedApplyFixture records a terminal transaction whose final
// capturable Apply failed and remains pending after quiescence was established.
// Earlier steps, when present, completed successfully and are still eligible
// for ordinary manual restoration.
func terminalFailedApplyFixture(t *testing.T, stepCount int) *cancellationFixture {
	t.Helper()
	ctx := context.Background()
	f := newCancellationFixture(t)
	f.txn.Steps = f.txn.Steps[:stepCount]
	pre := make([]api.PreState, 0, stepCount)
	steps := make([]api.StepResult, 0, stepCount)
	for i := range stepCount {
		captured, err := filecontent.New().Capture(ctx, f.transport, f.txn.Steps[i].Params)
		if err != nil {
			t.Fatal(err)
		}
		captured.StepIndex = i
		pre = append(pre, *captured)
		if err := os.WriteFile(f.files[i], []byte(fmt.Sprintf("changed-%d\n", i)), 0600); err != nil {
			t.Fatal(err)
		}
		steps = append(steps, api.StepResult{
			StepIndex:  i,
			Mechanism:  "file_content",
			Capturable: true,
			Success:    i != stepCount-1,
		})
	}
	now := time.Now().UTC().Add(-time.Second)
	f.txn.StartedAt = now
	if err := f.store.PrepareTransaction(ctx, api.JournalEntry{
		TargetIdentity: engine.FakeObservedIdentity(engine.FakeTargetIdentity), TxnID: f.txn.ID, HostID: f.txn.HostID, RuleID: f.txn.RuleID,
		Transactional: true, Phase: "applying", Cursor: stepCount - 1,
		Intent: f.txn.Steps, CreatedAt: now,
	}, pre); err != nil {
		t.Fatal(err)
	}
	env := &api.EvidenceEnvelope{
		SchemaVersion: "v2", TransactionID: f.txn.ID, HostID: f.txn.HostID,
		RuleID: f.txn.RuleID, Severity: "critical", Decision: api.StatusRollbackFailed,
		StartedAt: now, FinishedAt: now.Add(time.Millisecond), PreStateBundle: pre,
		ApplySteps: steps,
	}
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
	result := &api.TransactionResult{
		TransactionID: f.txn.ID, Status: api.StatusRollbackFailed,
		StartedAt: env.StartedAt, FinishedAt: env.FinishedAt,
		Error: errors.New("failed Apply left an effect"), Steps: steps,
		PreStates: pre, Envelope: env,
	}
	if err := f.store.PersistOutcome(ctx, result, store.Resolution{Pending: []int{stepCount - 1}}); err != nil {
		t.Fatal(err)
	}
	return f
}

func injectPanelDeadman(t *testing.T, f *cancellationFixture, job string) {
	t.Helper()
	db, err := sql.Open("sqlite", f.db)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`UPDATE transaction_resolution SET deadman_fires_at=?,deadman_legs_json=? WHERE txn_id=?`,
		time.Now().Add(time.Hour).UnixNano(), `[{"scheduler":"opaque","job_id":"`+job+`"}]`, f.txn.ID.String()); err != nil {
		t.Fatal(err)
	}
	existing, err := db.Exec(`UPDATE recover_journal SET host_id=host_id WHERE txn_id=?`, f.txn.ID.String())
	if err != nil {
		t.Fatal(err)
	}
	rows, err := existing.RowsAffected()
	if err != nil {
		t.Fatal(err)
	}
	if rows == 0 {
		_, err = db.Exec(`INSERT INTO recover_journal
		(txn_id,host_id,rule_id,transactional,phase,cursor,intent_json,created_at)
		VALUES (?,?,?,?,?,?,?,?)`, f.txn.ID.String(), f.txn.HostID, f.txn.RuleID, 1,
			"terminal", 0, "[]", time.Now().UTC().Format(time.RFC3339Nano))
		if err != nil {
			t.Fatal(err)
		}
	}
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

// A run's pending failed step, which its deadman covered, is restored by
// its manual rollback from the captured pre-state, after any earlier
// successful step, and only then does the record close. When that
// restoration fails, the rollback reports non-success, names the pending
// index, keeps the original status and the pending marker, and never says
// the host is unchanged.
//
// @spec engine-transaction
// @ac AC-48
func TestManualRollbackCannotClosePendingFailedStep(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-48")
	for _, stepCount := range []int{1, 2} {
		for _, fails := range []bool{false, true} {
			t.Run(fmt.Sprintf("steps-%d/restore-fails-%v", stepCount, fails), func(t *testing.T) {
				f := terminalFailedApplyFixture(t, stepCount)
				ctx := context.Background()
				pending := stepCount - 1
				if fails {
					f.transport.target, f.transport.mode = f.files[pending], "partial"
				}
				record, err := f.store.Get(ctx, f.txn.ID)
				if err != nil {
					t.Fatal(err)
				}
				result, err := f.engine.RollbackTransaction(ctx, f.transport, record)
				stored, getErr := f.store.Get(ctx, f.txn.ID)
				marker, markerErr := f.store.LoadResolution(ctx, f.txn.ID)
				if getErr != nil || markerErr != nil {
					t.Fatal(getErr, markerErr)
				}
				if !fails {
					if err != nil || result == nil || !result.Success {
						t.Fatalf("the pending failed step was not restored: result=%+v error=%v", result, err)
					}
					for i := 0; i < stepCount; i++ {
						f.expectFile(t, i, true)
					}
					if stored.Status != api.StatusRolledBack || marker == nil || !marker.Resolved || len(marker.Pending) != 0 {
						t.Fatalf("the restored record did not close: %+v %+v", stored.Status, marker)
					}
					return
				}
				if err != nil || result == nil || result.Success || result.StepIndex != pending ||
					strings.Contains(result.Detail, "host unchanged") {
					t.Fatalf("pending failed step closed or misreported: result=%+v error=%v", result, err)
				}
				if stored.Status != api.StatusRollbackFailed {
					t.Fatalf("terminal status changed with pending work: %+v", stored.Status)
				}
				if marker == nil || marker.Resolved || len(marker.Pending) != 1 || marker.Pending[0] != pending {
					t.Fatalf("pending marker closed: %+v", marker)
				}
			})
		}
	}
}

// @spec engine-transaction
// @ac AC-49
func TestRetainedTimerGatesManualRollbackAndRecovery(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49")
	t.Run("manual-rollback", func(t *testing.T) {
		f := terminalFileFixture(t)
		injectPanelDeadman(t, f, "manual")
		record, err := f.store.Get(context.Background(), f.txn.ID)
		if err != nil {
			t.Fatal(err)
		}
		result, err := f.engine.RollbackTransaction(context.Background(), f.transport, record)
		if err == nil || result != nil || !strings.Contains(err.Error(), "deadman") {
			t.Fatalf("manual rollback crossed retained timer: result=%+v error=%v", result, err)
		}
		f.expectFile(t, 0, false)
	})

	t.Run("manual-acknowledged", func(t *testing.T) {
		f := terminalFileFixture(t)
		injectPanelDeadman(t, f, "acknowledged")
		if err := f.store.AcknowledgeQuiescence(context.Background(), f.txn.ID, f.txn.HostID); err != nil {
			t.Fatalf("timer acknowledgment failed: %v", err)
		}
		record, err := f.store.Get(context.Background(), f.txn.ID)
		if err != nil {
			t.Fatal(err)
		}
		result, err := f.engine.RollbackTransaction(context.Background(), f.transport, record)
		if err != nil || result == nil || !result.Success {
			t.Fatalf("acknowledged timer did not release manual rollback: result=%+v error=%v", result, err)
		}
		f.expectFile(t, 0, true)
	})

	t.Run("crash-recovery", func(t *testing.T) {
		f := newCancellationFixture(t)
		ctx := context.Background()
		f.txn.Steps = f.txn.Steps[:1]
		pre, err := filecontent.New().Capture(ctx, f.transport, f.txn.Steps[0].Params)
		if err != nil {
			t.Fatal(err)
		}
		pre.StepIndex = 0
		if err = f.store.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: engine.FakeObservedIdentity(engine.FakeTargetIdentity), TxnID: f.txn.ID, HostID: f.txn.HostID, RuleID: f.txn.RuleID, Transactional: true, Phase: "applying", Cursor: 0, Intent: f.txn.Steps, CreatedAt: time.Now().UTC()}, []api.PreState{*pre}); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(f.files[0], []byte("changed-0\n"), 0600); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("sqlite", f.db)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(`UPDATE transaction_resolution SET deadman_fires_at=?,deadman_legs_json='[{"scheduler":"opaque","job_id":"recovery"}]' WHERE txn_id=?`, time.Now().Add(time.Hour).UnixNano(), f.txn.ID.String()); err != nil {
			t.Fatal(err)
		}
		if err = db.Close(); err != nil {
			t.Fatal(err)
		}
		report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
		if err != nil || len(report.Results) != 0 || len(report.Refusals) != 1 {
			t.Fatalf("recovery crossed retained timer: report=%+v error=%v", report, err)
		}
		f.expectFile(t, 0, false)
	})

	t.Run("crash-recovery-acknowledged", func(t *testing.T) {
		// An acknowledgment first cancels the recorded legs over the
		// connection; this host confirms them gone.
		timer := &legsGone{}
		f := newCancellationFixture(t, engine.WithDeadman(timer))
		ctx := context.Background()
		f.txn.Steps = f.txn.Steps[:1]
		pre, err := filecontent.New().Capture(ctx, f.transport, f.txn.Steps[0].Params)
		if err != nil {
			t.Fatal(err)
		}
		pre.StepIndex = 0
		if err = f.store.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: engine.FakeObservedIdentity(engine.FakeTargetIdentity), TxnID: f.txn.ID, HostID: f.txn.HostID, RuleID: f.txn.RuleID, Transactional: true, Phase: "applying", Cursor: 0, Intent: f.txn.Steps, CreatedAt: time.Now().UTC()}, []api.PreState{*pre}); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(f.files[0], []byte("changed-0\n"), 0600); err != nil {
			t.Fatal(err)
		}
		injectPanelDeadman(t, f, "gone")
		report, err := f.engine.RecoverAcknowledged(ctx, f.transport, f.txn.HostID, f.txn.ID)
		if err != nil || len(report.Results) != 1 || len(report.Refusals) != 0 || timer.calls != 1 {
			t.Fatalf("acknowledged timer did not release recovery: report=%+v error=%v", report, err)
		}
		f.expectFile(t, 0, true)
	})
}

// legsGone is a deadman whose host confirms every recorded leg gone.
type legsGone struct{ calls int }

func (*legsGone) Arm(context.Context, api.Transport, uuid.UUID, []api.PreState) (string, int64, error) {
	return "", 0, nil
}
func (*legsGone) Cancel(context.Context, api.Transport, uuid.UUID) error { return nil }
func (d *legsGone) CancelRecorded(context.Context, api.Transport, uuid.UUID, []store.DeadmanLeg) (engine.RecordedCancel, error) {
	d.calls++
	return engine.RecordedCancel{}, nil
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

func terminalRow(t *testing.T, db *sql.DB, id uuid.UUID) string {
	t.Helper()
	var b string
	if err := db.QueryRow(`SELECT json_array(id,rule_id,host_id,fleet_id,status,transactional,severity,started_at,finished_at,committed_at,rolled_back_at,envelope_json,hex(envelope_sig),error_text,session_id) FROM transactions WHERE id=?`, id.String()).Scan(&b); err != nil {
		t.Fatal(err)
	}
	return b
}

// @spec transaction-log
// @ac AC-18
func TestTerminalHistoryRemainsSigned(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-18")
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
	if err != nil || len(report.Results) != 0 {
		t.Fatalf("recover=%+v %v", report, err)
	}
	after := terminalRow(t, db, f.txn.ID)
	if before != after {
		t.Fatalf("original signed history replaced:\nbefore=%s\nafter=%s", before, after)
	}
	var events int
	if err := db.QueryRow(`SELECT count(*) FROM rollback_events WHERE transaction_id=? AND source='recovery'`, f.txn.ID.String()).Scan(&events); err != nil || events != 0 {
		t.Fatalf("terminal recovery event unexpectedly appended: %d %v", events, err)
	}
	f.expectMarker(t, false, false)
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
	if err != nil || len(report.Refusals) != 0 || len(report.Results) != 0 {
		t.Fatalf("armed timer admitted recovery: %+v %v", report, err)
	}
}
