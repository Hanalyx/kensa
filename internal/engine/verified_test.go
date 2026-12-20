package engine_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/evidence"
	"github.com/Hanalyx/kensa/internal/handler"
)

// signedRecheckVerified is the oracle for TransactionResult.Verified, read
// only from the signed record: the transaction committed, the envelope
// records at least one applied step, and its post-apply-recheck entry says
// the rule's check passed after apply. The signature is checked whenever
// the oracle answers true, so a true answer always rests on signed bytes.
func signedRecheckVerified(t *testing.T, signer engine.Signer, res *api.TransactionResult) bool {
	t.Helper()
	env := res.Envelope
	if res.Status != api.StatusCommitted || env == nil || env.Decision != api.StatusCommitted || len(env.ApplySteps) == 0 {
		return false
	}
	vr := recheckValidator(env)
	if vr == nil || !vr.Passed || vr.Detail != "verified: rule check passes after apply" {
		return false
	}
	if signer == nil {
		t.Fatal("a committed transaction with a verified re-check needs a signer to check against")
	}
	if r, err := signer.Verify(env); err != nil || r == nil || !r.Valid {
		t.Fatalf("the record the oracle read is not validly signed: %+v, %v", r, err)
	}
	return true
}

// Verified reports the signed post-apply-recheck result and nothing else:
// for every terminal status the engine can reach through Run, it equals
// what the signed record says. It is true only for a commit whose rule
// check passed after the apply, and stays false when the commit is later
// demoted for a signing or persistence failure. A disabled re-check makes
// every commit unverified.
//
// @spec remediation-outcome
// @ac AC-01
func TestEngine_VerifiedEqualsTheSignedRecheck(t *testing.T) {
	t.Run("remediation-outcome/AC-01", func(t *testing.T) {
		signer, err := evidence.Generate()
		if err != nil {
			t.Fatal(err)
		}
		capturable := func(name string) *engine.FakeHandler {
			return &engine.FakeHandler{HandlerName: name, IsCapturable: true, RollbackResult: &api.RollbackResult{Success: true}}
		}
		withRecheck := func(store engine.Store, sg engine.Signer, recheck bool, h api.Handler) *engine.Engine {
			r := handler.NewRegistry()
			r.Register(h)
			opts := []engine.Option{engine.WithRegistry(r), engine.WithPostApplyRecheck(recheck)}
			if store != nil {
				opts = append(opts, engine.WithStore(store))
			}
			if sg != nil {
				opts = append(opts, engine.WithSigner(sg))
			}
			return engine.New(opts...)
		}
		passing := func() api.Transport {
			tr := engine.NewFakeTransport()
			tr.Results["rc-pass"] = &api.CommandResult{ExitCode: 0}
			return tr
		}
		failing := func() api.Transport {
			tr := engine.NewFakeTransport()
			tr.Results["rc-fail"] = &api.CommandResult{ExitCode: 1}
			return tr
		}
		ambiguous := func() api.Transport {
			tr := engine.NewFakeTransport()
			tr.Results["auditctl -l"] = &api.CommandResult{Stdout: "-w /etc/passwd -p wa -k identity"}
			return tr
		}

		cases := []struct {
			name       string
			eng        *engine.Engine
			signer     engine.Signer
			transport  api.Transport
			txn        func() *api.Transaction
			wantStatus api.TransactionStatus
			want       bool
		}{
			{
				name: "committed, re-check passed", signer: signer,
				eng:       withRecheck(nil, signer, true, capturable("v_ok")),
				transport: passing(), txn: func() *api.Transaction { return checkTxn("v_ok", "rc-pass") },
				wantStatus: api.StatusCommitted, want: true,
			},
			{
				name: "rolled back, re-check could not read the host", signer: signer,
				eng:        withRecheck(nil, signer, true, capturable("v_err")),
				transport:  &erroringTransport{FakeTransport: engine.NewFakeTransport(), errOn: "rc-err"},
				txn:        func() *api.Transaction { return checkTxn("v_err", "rc-err") },
				wantStatus: api.StatusRolledBack,
			},
			{
				name: "committed, re-check read the host and cannot show the result", signer: signer,
				eng:       withRecheck(nil, signer, true, capturable("v_amb")),
				transport: ambiguous(),
				txn: func() *api.Transaction {
					txn := checkTxn("v_amb", "unused")
					txn.Check = api.Check{Method: "audit_rule_exists", Params: api.Params{"rule": "-w /etc/passwd -p wa -k identity"}}
					return txn
				},
				wantStatus: api.StatusCommitted,
			},
			{
				name: "committed, re-check disabled", signer: signer,
				eng:       withRecheck(nil, signer, false, capturable("v_off")),
				transport: passing(), txn: func() *api.Transaction { return checkTxn("v_off", "rc-pass") },
				wantStatus: api.StatusCommitted,
			},
			{
				name: "committed, transaction has no check", signer: signer,
				eng:       withRecheck(nil, signer, true, capturable("v_nochk")),
				transport: passing(),
				txn: func() *api.Transaction {
					txn := checkTxn("v_nochk", "rc-pass")
					txn.Check = api.Check{}
					return txn
				},
				wantStatus: api.StatusCommitted,
			},
			{
				name: "rolled back", signer: signer,
				eng:       withRecheck(nil, signer, true, capturable("v_rb")),
				transport: failing(), txn: func() *api.Transaction { return checkTxn("v_rb", "rc-fail") },
				wantStatus: api.StatusRolledBack,
			},
			{
				name: "rollback failed", signer: signer,
				eng: withRecheck(nil, signer, true, &engine.FakeHandler{
					HandlerName: "v_rbf", IsCapturable: true, RollbackErr: errors.New("induced rollback failure"),
				}),
				transport: failing(), txn: func() *api.Transaction { return checkTxn("v_rbf", "rc-fail") },
				wantStatus: api.StatusRollbackFailed,
			},
			{
				name: "partially applied", signer: signer,
				eng:       withRecheck(nil, signer, true, &engine.FakeHandler{HandlerName: "v_pa"}),
				transport: failing(),
				txn: func() *api.Transaction {
					txn := checkTxn("v_pa", "rc-fail")
					txn.Transactional = false
					return txn
				},
				wantStatus: api.StatusPartiallyApplied,
			},
			{
				name: "staged", signer: signer,
				eng: withRecheck(nil, signer, true, &engine.FakeHandler{
					HandlerName: "v_st", IsCapturable: true,
					ApplyResult: &api.StepResult{Success: true, Staged: true},
				}),
				transport: passing(), txn: func() *api.Transaction { return checkTxn("v_st", "rc-pass") },
				wantStatus: api.StatusStaged,
			},
			{
				name: "errored before apply", signer: signer,
				eng: withRecheck(nil, signer, true, &engine.FakeHandler{
					HandlerName: "v_cap", IsCapturable: true, CaptureErr: errors.New("induced capture failure"),
				}),
				transport: passing(), txn: func() *api.Transaction { return checkTxn("v_cap", "rc-pass") },
				wantStatus: api.StatusErrored,
			},
			{
				name:      "verified commit demoted by a signing failure",
				eng:       withRecheck(nil, signFailSigner{}, true, capturable("v_sign")),
				transport: passing(), txn: func() *api.Transaction { return checkTxn("v_sign", "rc-pass") },
				wantStatus: api.StatusErrored,
			},
			{
				name: "verified commit demoted by a persistence failure", signer: signer,
				eng:       withRecheck(persistFailStore{}, signer, true, capturable("v_persist")),
				transport: passing(), txn: func() *api.Transaction { return checkTxn("v_persist", "rc-pass") },
				wantStatus: api.StatusErrored,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res, err := tc.eng.Run(context.Background(), tc.transport, tc.txn(), false)
				if err != nil {
					t.Fatalf("Run: %v", err)
				}
				if res.Status != tc.wantStatus {
					t.Fatalf("status %s, want %s: the case no longer reaches what it claims (error: %v)", res.Status, tc.wantStatus, res.Error)
				}
				if got := signedRecheckVerified(t, tc.signer, res); res.Verified != got {
					t.Errorf("Verified=%v, the signed record says %v", res.Verified, got)
				}
				if res.Verified != tc.want {
					t.Errorf("Verified=%v, want %v", res.Verified, tc.want)
				}
				// The demoted commits did run a passing re-check: the record
				// says so, and Verified still does not.
				if strings.HasPrefix(tc.name, "verified commit demoted") {
					if vr := recheckValidator(res.Envelope); vr == nil || vr.Detail != "verified: rule check passes after apply" {
						t.Errorf("the demoted commit's record lost its passing re-check: %+v", vr)
					}
				}
			})
		}
	})
}

// The one status Run cannot reach: a transaction recovery restores is
// never verified, since its re-check never ran.
//
// @spec remediation-outcome
// @ac AC-01
func TestEngine_RecoveredIsNeverVerified(t *testing.T) {
	t.Run("remediation-outcome/AC-01", func(t *testing.T) {
		js := newJournalRecorderStore()
		h := &engine.FakeHandler{
			HandlerName:     "v_rec",
			IsCapturable:    true,
			RollbackResult:  &api.RollbackResult{Success: true, Detail: "restored"},
			CapturePreState: crashedPreState(),
		}
		e := durabilityEngine(t, js, nil, h)
		prepareCrashedTxn(t, js, "v_rec", "host-v")
		results, err := e.Recover(context.Background(), engine.NewFakeTransport(), "host-v")
		if err != nil || len(results) != 1 {
			t.Fatalf("Recover: %d results, %v", len(results), err)
		}
		if results[0].Status != api.StatusRecovered {
			t.Fatalf("status %s, want recovered", results[0].Status)
		}
		if got := signedRecheckVerified(t, nil, results[0]); results[0].Verified || got {
			t.Errorf("Verified=%v, signed record says %v; want both false", results[0].Verified, got)
		}
	})
}
