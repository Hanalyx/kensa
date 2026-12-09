package engine_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/store"
)

// @spec recovery-replay
// @ac AC-10
// @ac AC-14
func TestTerminalRecoveryBarrier(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-10")
	for _, arm := range []string{"pam-family", "later-pruned", "later-crash-open"} {
		t.Run(arm, func(t *testing.T) {
			f := terminalFileFixture(t)
			ctx := context.Background()
			db, err := sql.Open("sqlite", f.db)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			before := terminalRow(t, db, f.txn.ID)
			id := uuid.New()
			now := time.Now().UTC()
			pre := api.PreState{StepIndex: 0, Mechanism: "file_content", Capturable: true, CapturedAt: now, Data: map[string]interface{}{"path": f.files[0], "content": "changed-0\n", "file_existed": true, "mode": "0600"}}
			if arm == "pam-family" {
				pre.Mechanism = "pam_module_arg"
				pre.Data = map[string]interface{}{"module": "pam_unix.so", "files_content": map[string]interface{}{f.files[0]: "changed-0\n"}}
			}
			step := api.Step{Index: 0, Mechanism: pre.Mechanism}
			if err := f.store.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: engine.FakeObservedIdentity(engine.FakeTargetIdentity), TxnID: id, HostID: f.txn.HostID, RuleID: "later-other", Intent: []api.Step{step}, CreatedAt: now}, []api.PreState{pre}); err != nil {
				t.Fatal(err)
			}
			if arm != "later-crash-open" {
				env := &api.EvidenceEnvelope{TransactionID: id, RuleID: "later-other", HostID: f.txn.HostID, StartedAt: now, FinishedAt: now, Signature: []byte{}}
				if err := f.store.PersistOutcome(ctx, &api.TransactionResult{TransactionID: id, Status: api.StatusCommitted, StartedAt: now, FinishedAt: now, Envelope: env}, store.Resolution{Resolved: true, Pending: []int{}}); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(f.files[0], []byte("later-B\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if arm == "later-pruned" {
				if _, err := f.store.PruneSessions(ctx, now.Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
			report, err := f.engine.RecoverReport(ctx, f.transport, f.txn.HostID)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range report.Results {
				if r.TransactionID == f.txn.ID {
					t.Fatalf("terminal A replayed over later work: %+v", r)
				}
			}
			if arm != "later-pruned" && terminalRow(t, db, f.txn.ID) != before {
				t.Fatal("original terminal changed")
			}
			body, err := os.ReadFile(f.files[0])
			if err != nil {
				t.Fatal(err)
			}
			want := "later-B\n"
			if arm == "later-crash-open" {
				want = "changed-0\n"
			}
			if string(body) != want {
				t.Fatalf("terminal inverse overwrote later work: %q want %q", body, want)
			}
		})
	}
}

// @spec recovery-replay
// @ac AC-17
// @ac AC-18
func TestTerminalAcknowledgmentDoesNotRestore(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-17\n// @ac AC-18")
	for _, empty := range []bool{false, true} {
		t.Run(fmt.Sprint(empty), func(t *testing.T) {
			f := terminalFileFixture(t)
			ctx := context.Background()
			db, err := sql.Open("sqlite", f.db)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			host := f.txn.HostID
			if empty {
				host = ""
				for _, q := range []string{"UPDATE transactions SET host_id='' WHERE id=?", "UPDATE recover_journal SET host_id='' WHERE txn_id=?"} {
					if _, err := db.Exec(q, f.txn.ID.String()); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := f.store.MarkQuiescenceUnknown(ctx, f.txn.ID, store.Resolution{Pending: []int{0}}); err != nil {
				t.Fatal(err)
			}
			before := terminalRow(t, db, f.txn.ID)
			if !empty {
				if _, err := f.engine.RecoverAcknowledged(ctx, f.transport, "wrong-host", f.txn.ID); err == nil {
					t.Fatal("conflicting host admitted")
				}
				f.expectMarker(t, false, true)
			}
			report, err := f.engine.RecoverAcknowledged(ctx, f.transport, host, f.txn.ID)
			if err != nil {
				t.Fatalf("ID clearance failed: %v", err)
			}
			if len(report.Results) != 0 || len(report.Refusals) != 0 || len(report.Acknowledged) != 1 || report.Acknowledged[0] != f.txn.ID {
				t.Fatalf("clearance restored terminal: %+v", report)
			}
			f.expectFile(t, 0, false)
			f.expectMarker(t, false, false)
			if terminalRow(t, db, f.txn.ID) != before {
				t.Fatal("clearance rewrote signed terminal")
			}
		})
	}
}

// @spec recovery-replay
// @ac AC-18
func TestOpenAcknowledgmentNeedsStoredHost(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-18")
	for _, supplied := range []string{"", "operator-supplied"} {
		t.Run("target="+supplied, func(t *testing.T) {
			f := newCancellationFixture(t)
			ctx := context.Background()
			pre, err := filecontent.New().Capture(ctx, f.transport, f.txn.Steps[0].Params)
			if err != nil {
				t.Fatal(err)
			}
			pre.StepIndex = 0
			err = f.store.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: engine.FakeObservedIdentity(engine.FakeTargetIdentity), TxnID: f.txn.ID, HostID: "", RuleID: f.txn.RuleID, CreatedAt: time.Now().UTC(), Intent: f.txn.Steps[:1]}, []api.PreState{*pre})
			if err != nil {
				t.Fatal(err)
			}
			if err = f.store.MarkQuiescenceUnknown(ctx, f.txn.ID, store.Resolution{Pending: []int{0}}); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(f.files[0], []byte("changed\n"), 0600); err != nil {
				t.Fatal(err)
			}
			report, err := f.engine.RecoverAcknowledged(ctx, f.transport, supplied, f.txn.ID)
			if err == nil && len(report.Refusals) == 0 {
				t.Errorf("empty stored identity admitted: %+v", report)
			}
			if report != nil && (len(report.Acknowledged) > 0 || len(report.Results) > 0) {
				t.Errorf("unknown target dispatched or cleared: %+v", report)
			}
			m, e := f.store.LoadResolution(ctx, f.txn.ID)
			if e != nil || m == nil || !m.QuiescenceUnknown {
				t.Errorf("marker cleared: %+v %v", m, e)
			}
			b, e := os.ReadFile(f.files[0])
			if e != nil || string(b) != "changed\n" {
				t.Errorf("wrong host restored: %q %v", b, e)
			}
		})
	}
}
