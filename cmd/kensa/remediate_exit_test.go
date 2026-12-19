package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// gateRefusedRecord is a real engine record of a rule the retained-deadman
// gate refused: errored, with the host unchanged.
func gateRefusedRecord(t *testing.T) api.TransactionResult {
	t.Helper()
	ctx := context.Background()
	s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := &engine.FakeHandler{HandlerName: "owned", IsCapturable: true}
	reg := handler.NewRegistry()
	reg.Register(h)
	retained := uuid.New()
	pre := []api.PreState{{StepIndex: 0, Mechanism: h.Name(), Capturable: true, Data: map[string]interface{}{"fake": true}}}
	if err := s.PrepareTransaction(ctx, api.JournalEntry{TxnID: retained, HostID: "h", RuleID: "earlier", Transactional: true, Phase: "prepared", Cursor: -1,
		Intent: []api.Step{{Index: 0, Mechanism: h.Name()}}, CreatedAt: time.Now().UTC()}, pre); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordDeadman(ctx, retained, []store.DeadmanLeg{{Scheduler: "at", JobID: "42", Marker: "/m.fired"}}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	e := engine.New(engine.WithStore(s), engine.WithRegistry(reg))
	refused, err := e.Run(ctx, engine.NewFakeTransport(), &api.Transaction{ID: uuid.New(), HostID: "h", RuleID: "gated", Transactional: true,
		Steps: []api.Step{{Index: 0, Mechanism: h.Name()}}}, false)
	if err != nil || refused == nil || refused.Status != api.StatusErrored || !refused.HostUnchanged {
		t.Fatalf("fixture: the gate did not refuse with the host unchanged: %+v, %v", refused, err)
	}
	return *refused
}

// Once its run returned a result, remediate's exit status follows the
// ordered list in remediateOutcome over every combination of a rule left
// unconfirmed, a run error, a write error and a gate refusal, each error a
// runtime or a usage error; every reason that holds reaches stderr.
//
// @spec cli-remediate-exit-code
// @ac AC-04
func TestRemediateExitFollowsTheOrderedList(t *testing.T) {
	gated := gateRefusedRecord(t)
	unconfirmed := api.TransactionResult{TransactionID: uuid.New(), Status: api.StatusRollbackFailed, Error: errors.New("rollback of step 0 failed")}
	ordinary := api.TransactionResult{TransactionID: uuid.New(), Status: api.StatusRolledBack, HostUnchanged: true}
	errs := map[string]error{
		"none":    nil,
		"runtime": errors.New("induced runtime failure"),
		"usage":   NewUsageError("induced usage failure"),
	}
	codeOf := map[string]int{"none": 0, "runtime": 1, "usage": 2}
	for _, unconf := range []bool{false, true} {
		for _, gate := range []bool{false, true} {
			for _, run := range []string{"none", "runtime", "usage"} {
				for _, write := range []string{"none", "runtime", "usage"} {
					result := &api.RemediationResult{HostID: "h", Transactions: []api.TransactionResult{ordinary},
						Outcomes: []api.RuleOutcome{{RuleID: "rule-ordinary"}}}
					if unconf {
						result.Transactions = append(result.Transactions, unconfirmed)
						result.Outcomes = append(result.Outcomes, api.RuleOutcome{RuleID: "rule-unconfirmed"})
					}
					if gate {
						result.Transactions = append(result.Transactions, gated)
						result.Outcomes = append(result.Outcomes, api.RuleOutcome{RuleID: "gated"})
					}
					var want int
					switch {
					case unconf:
						want = 1
					case run != "none":
						want = codeOf[run]
					case write != "none":
						want = codeOf[write]
					case gate:
						want = 1
					}
					name := "cli-remediate-exit-code/AC-04/unconfirmed=" + map[bool]string{true: "yes", false: "no"}[unconf] +
						"/gate=" + map[bool]string{true: "yes", false: "no"}[gate] + "/run=" + run + "/write=" + write
					t.Run(name, func(t *testing.T) {
						var stderr bytes.Buffer
						err := remediateOutcome(&stderr, result, errs[run], errs[write])
						if got := exitCode(err); got != want {
							t.Fatalf("exit %d, want %d (returned %v)\n%s", got, want, err, stderr.String())
						}
						all := stderr.String()
						if err != nil {
							all += err.Error()
						}
						if unconf && !strings.Contains(stderr.String(), "kensa remediate: rule-unconfirmed rollback_failed: Kensa could not confirm the host was restored (transaction "+unconfirmed.TransactionID.String()+")") {
							t.Errorf("stderr does not name the unconfirmed rule:\n%s", stderr.String())
						}
						if strings.Contains(stderr.String(), "rule-ordinary") {
							t.Errorf("stderr names a rule that rolled back cleanly:\n%s", stderr.String())
						}
						if gate && !strings.Contains(stderr.String(), "kensa remediate: gated refused: ") {
							t.Errorf("stderr lacks the gate refusal:\n%s", stderr.String())
						}
						for _, kind := range []string{run, write} {
							if e := errs[kind]; e != nil && !strings.Contains(all, e.Error()) {
								t.Errorf("the %s error %q reached neither stderr nor the returned error:\n%s", kind, e, all)
							}
						}
					})
				}
			}
		}
	}
	t.Run("cli-remediate-exit-code/AC-04/every-other-status-alone", func(t *testing.T) {
		for _, txr := range []api.TransactionResult{
			{Status: api.StatusCommitted},
			{Status: api.StatusCommitted, AlreadyCompliant: true, HostUnchanged: true},
			{Status: api.StatusStaged},
			{Status: api.StatusRolledBack, HostUnchanged: true},
			{Status: api.StatusRefused, HostUnchanged: true},
			{Status: api.StatusErrored, HostUnchanged: true, Error: errors.New("capture failed")},
		} {
			var stderr bytes.Buffer
			if err := remediateOutcome(&stderr, &api.RemediationResult{Transactions: []api.TransactionResult{txr}}, nil, nil); err != nil || stderr.Len() != 0 {
				t.Errorf("%s (HostUnchanged=%v): %v %q, want exit 0 and nothing on stderr", txr.Status, txr.HostUnchanged, err, stderr.String())
			}
		}
		for _, txr := range []api.TransactionResult{
			{Status: api.StatusPartiallyApplied},
			{Status: api.StatusErrored, Error: errors.New("signing failed after apply")},
			{Status: api.StatusRolledBack},
		} {
			var stderr bytes.Buffer
			if err := remediateOutcome(&stderr, &api.RemediationResult{Transactions: []api.TransactionResult{txr}}, nil, nil); exitCode(err) != 1 {
				t.Errorf("%s (HostUnchanged=%v): exit %d, want 1", txr.Status, txr.HostUnchanged, exitCode(err))
			}
		}
	})
	t.Run("cli-remediate-exit-code/AC-04/no-result-or-no-error", func(t *testing.T) {
		if exitCode(nil) != 0 || exitCode(errors.New("x")) != 1 || exitCode(NewUsageError("x")) != 2 {
			t.Fatal("exitCode does not map nil, a runtime error and a usage error to 0, 1 and 2")
		}
	})
}

// failCheck fails every run of the rule's check, so the change never
// validates and the engine rolls it back.
const failCheck = "case \"$last\" in 'grep -qx changed '*) exit 1;; esac\n"

// Through the real engine and CLI: a failed rollback and an apply that fails
// exit 1 with the rule named on stderr and the complete JSON result on stdout;
// a clean rollback and an already compliant rule exit 0.
//
// @spec cli-remediate-exit-code
// @ac AC-05
func TestRemediateExitsOneWhenARollbackFails(t *testing.T) {
	cases := []struct {
		name, hook, status, content string
		want                        int
	}{
		{"rollback-fails", failCheck + "case \"$last\" in *target-a*) case \"$last\" in *\"'changed\"*) ;; *\"> '\"*) exit 1;; esac;; esac\n", "rollback_failed", "changed\n", 1},
		{"apply-fails", "case \"$last\" in *\"'changed\"*target-a*) exit 1;; esac\n", "rollback_failed", "before\n", 1},
		{"clean-rollback", failCheck, "rolled_back", "before\n", 0},
		{"already-compliant", "", "committed", "changed\n", 0},
	}
	for _, tc := range cases {
		t.Run("cli-remediate-exit-code/AC-05/"+tc.name, func(t *testing.T) {
			r := newSessionRig(t, 1, tc.hook)
			if tc.name == "already-compliant" {
				if err := os.WriteFile(r.targets[0], []byte("changed\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			code, out, errOut := runCLICapture(t, r.argv("-o=json")...)
			if code != tc.want {
				t.Fatalf("exit %d, want %d:\n%s", code, tc.want, errOut)
			}
			if got := content(t, r.targets[0]); got != tc.content {
				t.Errorf("target %q, want %q", got, tc.content)
			}
			var doc struct {
				Transactions []struct {
					Status string
				}
				Outcomes []struct {
					RuleID string
				}
			}
			if err := json.Unmarshal([]byte(out), &doc); err != nil {
				t.Fatalf("stdout is not one complete JSON document: %v\n%s", err, out)
			}
			if len(doc.Transactions) != 1 || doc.Transactions[0].Status != tc.status || len(doc.Outcomes) != 1 || doc.Outcomes[0].RuleID != "rule-a" {
				t.Fatalf("result on stdout: %+v, want one rule-a record with status %s", doc, tc.status)
			}
			named := strings.Contains(errOut, "kensa remediate: rule-a "+tc.status+": Kensa could not confirm the host was restored")
			if named != (tc.want == 1) {
				t.Errorf("stderr names the rule: %v, want %v:\n%s", named, tc.want == 1, errOut)
			}
		})
	}
}
