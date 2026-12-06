package api_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/scan"
)

type remediationBackend struct {
	result        *api.RemediationResult
	err           error
	plainCalls    int
	overrideCalls int
	gotOverrides  api.CapabilitySet
	targetCalls   int
	gotTarget     api.RemediationTarget
}

func (b *remediationBackend) Scan(context.Context, api.Transport, []*api.Rule) (*api.ScanResult, error) {
	return nil, errors.New("unexpected Scan call")
}
func (b *remediationBackend) Remediate(context.Context, api.Transport, []*api.Rule) (*api.RemediationResult, error) {
	b.plainCalls++
	return b.result, b.err
}

type overrideRemediationBackend struct{ *remediationBackend }

func (b overrideRemediationBackend) ScanWithOverrides(context.Context, api.Transport, []*api.Rule, api.CapabilitySet) (*api.ScanResult, error) {
	return nil, errors.New("unexpected ScanWithOverrides call")
}
func (b overrideRemediationBackend) RemediateWithOverrides(_ context.Context, _ api.Transport, _ []*api.Rule, caps api.CapabilitySet) (*api.RemediationResult, error) {
	b.overrideCalls++
	b.gotOverrides = caps
	return b.result, b.err
}

type targetRemediationBackend struct{ overrideRemediationBackend }

func (b targetRemediationBackend) RemediateForTarget(_ context.Context, _ api.Transport, target api.RemediationTarget, _ []*api.Rule) (*api.RemediationResult, error) {
	b.targetCalls++
	b.gotTarget = target
	return b.result, b.err
}

type remediationTransport struct{ closes int }

func (*remediationTransport) Run(context.Context, string) (*api.CommandResult, error) {
	return nil, errors.New("unexpected transport command")
}
func (*remediationTransport) Put(context.Context, string, string, fs.FileMode) error {
	return errors.New("unexpected transport upload")
}
func (*remediationTransport) Get(context.Context, string, string) error {
	return errors.New("unexpected transport download")
}
func (*remediationTransport) ControlChannelSensitive() bool { return false }
func (t *remediationTransport) Close() error                { t.closes++; return nil }

type remediationFactory struct {
	transport *remediationTransport
	err       error
	connects  int
}

func (f *remediationFactory) Connect(context.Context, api.HostConfig) (api.Transport, error) {
	f.connects++
	if f.err != nil {
		return nil, f.err
	}
	return f.transport, nil
}

func committedRemediation() *api.RemediationResult {
	id := uuid.MustParse("1f8991ea-d336-4c70-8d67-e1bfc08b127c")
	at := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	steps := []api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: true, Detail: "desired content committed"}}
	pre := []api.PreState{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Data: map[string]interface{}{"content": "before"}, CapturedAt: at}}
	return &api.RemediationResult{
		HostID: "backend-host",
		Transactions: []api.TransactionResult{{
			TransactionID: id, Status: api.StatusCommitted, Steps: steps, PreStates: pre,
			StartedAt: at, FinishedAt: at, CommittedAt: &at,
			Envelope: &api.EvidenceEnvelope{
				SchemaVersion: "v2", TransactionID: id, RuleID: "first-rule", HostID: "evidence-host",
				Decision: api.StatusCommitted, ApplySteps: steps, PreStateBundle: pre,
				SigningKeyID: "fixture-key", Signature: []byte{1, 2, 3},
			},
		}},
	}
}

func remediationAPI(t *testing.T, backend api.ScannerBackend, factory *remediationFactory) *api.Kensa {
	t.Helper()
	k, err := api.New(api.Config{Scanner: backend, TransportFactory: factory})
	if err != nil {
		t.Fatal(err)
	}
	return k
}
func requireRemediationEvidence(t *testing.T, got, supplied *api.RemediationResult, host string) {
	t.Helper()
	if got == nil {
		t.Fatal("partial remediation result was discarded")
	}
	if got != supplied {
		t.Fatal("backend result pointer was replaced")
	}
	if got.HostID != host {
		t.Errorf("HostID = %q, want %q", got.HostID, host)
	}
	if !reflect.DeepEqual(got.Transactions, committedRemediation().Transactions) {
		t.Fatalf("completed transaction steps or evidence changed: %#v", got.Transactions)
	}
}

// @spec remediation-partial-result
// @ac AC-01
func TestRemediatePartialResult(t *testing.T) {
	t.Run("remediation-partial-result/AC-01", func(t *testing.T) {
		partial := committedRemediation()
		wantErr := fmt.Errorf("second rule: %w", api.ErrRecoverActive)
		b := &remediationBackend{result: partial, err: wantErr}
		f := &remediationFactory{transport: &remediationTransport{}}
		got, err := remediationAPI(t, b, f).Remediate(context.Background(), api.HostConfig{Hostname: "target"}, nil)
		requireRemediationEvidence(t, got, partial, "target")
		if err != wantErr || !errors.Is(err, api.ErrRecoverActive) {
			t.Fatalf("error identity: got %v, want exact %v", err, wantErr)
		}
		if f.transport.closes != 1 {
			t.Errorf("transport closes = %d", f.transport.closes)
		}
	})
}

// @spec remediation-partial-result
// @ac AC-02
func TestRemediateScannerPaths(t *testing.T) {
	t.Run("remediation-partial-result/AC-02", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			optional bool
			caps     api.CapabilitySet
			override bool
			target   bool
		}{
			{name: "plain"},
			{name: "optional-nil", optional: true},
			{name: "optional-empty", optional: true, caps: api.CapabilitySet{}},
			{name: "override", optional: true, caps: api.CapabilitySet{"sysctl": true}, override: true},
			{name: "target-nil", target: true},
			{name: "target-override", target: true, caps: api.CapabilitySet{"sysctl": true}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				partial := committedRemediation()
				wantErr := errors.New("backend stopped after a commit")
				b := &remediationBackend{result: partial, err: wantErr}
				var scanner api.ScannerBackend = b
				if tc.optional {
					scanner = overrideRemediationBackend{b}
				}
				if tc.target {
					scanner = targetRemediationBackend{overrideRemediationBackend{b}}
				}
				f := &remediationFactory{transport: &remediationTransport{}}
				got, err := remediationAPI(t, scanner, f).Remediate(context.Background(), api.HostConfig{Hostname: "target", Capabilities: tc.caps}, nil)
				requireRemediationEvidence(t, got, partial, "target")
				if err != wantErr {
					t.Fatalf("error = %v, want exact backend error", err)
				}
				switch {
				case tc.target:
					want := api.RemediationTarget{HostID: "target", Capabilities: tc.caps}
					if b.targetCalls != 1 || b.plainCalls != 0 || b.overrideCalls != 0 || !reflect.DeepEqual(b.gotTarget, want) {
						t.Fatalf("wrong target dispatch: %#v", b)
					}
				case tc.override:
					if b.overrideCalls != 1 || b.plainCalls != 0 || !reflect.DeepEqual(b.gotOverrides, tc.caps) {
						t.Fatalf("wrong override dispatch: %#v", b)
					}
				case b.plainCalls != 1 || b.overrideCalls != 0:
					t.Fatalf("wrong plain dispatch: %#v", b)
				}
			})
		}
	})
}

// @spec remediation-partial-result
// @ac AC-03
func TestRemediateErrorIdentity(t *testing.T) {
	t.Run("remediation-partial-result/AC-03", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			sentinel error
		}{
			{"canceled", context.Canceled}, {"deadline", context.DeadlineExceeded}, {"recover-active", api.ErrRecoverActive},
		} {
			t.Run(tc.name, func(t *testing.T) {
				partial := committedRemediation()
				wantErr := fmt.Errorf("second rule: %w", tc.sentinel)
				b := &remediationBackend{result: partial, err: wantErr}
				f := &remediationFactory{transport: &remediationTransport{}}
				got, err := remediationAPI(t, b, f).Remediate(context.Background(), api.HostConfig{Hostname: "target"}, nil)
				requireRemediationEvidence(t, got, partial, "target")
				if err != wantErr || !errors.Is(err, tc.sentinel) {
					t.Fatalf("error identity lost: got %v, want %v", err, wantErr)
				}
			})
		}
	})
}

// @spec remediation-partial-result
// @ac AC-04
func TestRemediateNilResult(t *testing.T) {
	t.Run("remediation-partial-result/AC-04", func(t *testing.T) {
		t.Run("backend-error", func(t *testing.T) {
			wantErr := errors.New("no backend progress")
			b := &remediationBackend{err: wantErr}
			f := &remediationFactory{transport: &remediationTransport{}}
			got, err := remediationAPI(t, b, f).Remediate(context.Background(), api.HostConfig{Hostname: "target"}, nil)
			if got != nil || err != wantErr {
				t.Fatalf("nil/error pair changed: %v, %v", got, err)
			}
		})
		t.Run("nil-nil", func(t *testing.T) {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("nil/nil backend panicked instead of returning an error: %v", p)
				}
			}()
			f := &remediationFactory{transport: &remediationTransport{}}
			got, err := remediationAPI(t, &remediationBackend{}, f).Remediate(context.Background(), api.HostConfig{Hostname: "target"}, nil)
			if got != nil || err == nil {
				t.Fatalf("nil/nil backend must yield nil result and error: %v, %v", got, err)
			}
		})
		t.Run("target-backend-error", func(t *testing.T) {
			wantErr := errors.New("no target backend progress")
			b := &remediationBackend{err: wantErr}
			f := &remediationFactory{transport: &remediationTransport{}}
			got, err := remediationAPI(t, targetRemediationBackend{overrideRemediationBackend{b}}, f).Remediate(context.Background(), api.HostConfig{Hostname: "target"}, nil)
			if got != nil || err != wantErr {
				t.Fatalf("target nil/error pair changed: %v, %v", got, err)
			}
			if b.targetCalls != 1 || b.plainCalls != 0 || b.overrideCalls != 0 {
				t.Fatalf("wrong target dispatch: %#v", b)
			}
		})
		t.Run("target-nil-nil", func(t *testing.T) {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("nil/nil target backend panicked instead of returning an error: %v", p)
				}
			}()
			b := &remediationBackend{}
			f := &remediationFactory{transport: &remediationTransport{}}
			got, err := remediationAPI(t, targetRemediationBackend{overrideRemediationBackend{b}}, f).Remediate(context.Background(), api.HostConfig{Hostname: "target"}, nil)
			if got != nil || err == nil {
				t.Fatalf("nil/nil target backend must yield nil result and error: %v, %v", got, err)
			}
			if b.targetCalls != 1 || b.plainCalls != 0 || b.overrideCalls != 0 {
				t.Fatalf("wrong target dispatch: %#v", b)
			}
		})
		t.Run("target-runner-refusal", func(t *testing.T) {
			// The shipped runner, built for another host, refuses before any
			// command and returns a nil result with its error.
			runner := scan.New(nil, scan.WithHostID("construction-host"))
			f := &remediationFactory{transport: &remediationTransport{}}
			got, err := remediationAPI(t, runner, f).Remediate(context.Background(), api.HostConfig{Hostname: "target"}, nil)
			if got != nil || err == nil || !strings.Contains(err.Error(), `"target"`) || !strings.Contains(err.Error(), `"construction-host"`) {
				t.Fatalf("runner refusal must yield nil result and an error naming both hosts: %v, %v", got, err)
			}
		})
		t.Run("setup-not-implemented", func(t *testing.T) {
			k, err := api.New(api.Config{})
			if err != nil {
				t.Fatal(err)
			}
			got, err := k.Remediate(context.Background(), api.HostConfig{}, nil)
			if got != nil || err != api.ErrNotYetImplemented {
				t.Fatalf("setup result: %v, %v", got, err)
			}
		})
		t.Run("setup-connect", func(t *testing.T) {
			wantErr := errors.New("connection refused")
			b := &remediationBackend{result: committedRemediation()}
			f := &remediationFactory{err: wantErr}
			got, err := remediationAPI(t, b, f).Remediate(context.Background(), api.HostConfig{Hostname: "target"}, nil)
			if got != nil || err != wantErr || b.plainCalls != 0 {
				t.Fatalf("connection error reached backend: %v, %v", got, err)
			}
		})
		t.Run("setup-overrides", func(t *testing.T) {
			b := &remediationBackend{result: committedRemediation()}
			f := &remediationFactory{transport: &remediationTransport{}}
			got, err := remediationAPI(t, b, f).Remediate(context.Background(), api.HostConfig{Hostname: "target", Capabilities: api.CapabilitySet{"sysctl": true}}, nil)
			if got != nil || err == nil || !strings.Contains(err.Error(), "does not implement ScannerWithOverrides") || b.plainCalls != 0 {
				t.Fatalf("unsupported override reached backend: %v, %v", got, err)
			}
		})
	})
}

// @spec remediation-partial-result
// @ac AC-05
func TestRemediateSuccess(t *testing.T) {
	t.Run("remediation-partial-result/AC-05", func(t *testing.T) {
		result := committedRemediation()
		f := &remediationFactory{transport: &remediationTransport{}}
		got, err := remediationAPI(t, &remediationBackend{result: result}, f).Remediate(context.Background(), api.HostConfig{Hostname: "target"}, nil)
		requireRemediationEvidence(t, got, result, "target")
		if err != nil {
			t.Fatal(err)
		}
	})
}

type remediationRollbackEngine struct {
	api.Engine
	result *api.RollbackResult
	err    error
	got    *api.TransactionRecord
}

func (e *remediationRollbackEngine) RollbackTransaction(_ context.Context, _ api.Transport, record *api.TransactionRecord) (*api.RollbackResult, error) {
	e.got = record
	return e.result, e.err
}

type remediationRollbackLog struct {
	api.LogQuery
	record *api.TransactionRecord
}

func (l remediationRollbackLog) Get(context.Context, uuid.UUID, ...api.GetOption) (*api.TransactionRecord, error) {
	return l.record, nil
}

// @spec remediation-partial-result
// @ac AC-06
func TestRemediateRollbackPassThrough(t *testing.T) {
	t.Run("remediation-partial-result/AC-06", func(t *testing.T) {
		want := &api.RollbackResult{Success: false, PartialRestore: true, Detail: "remaining step refused"}
		wantErr := errors.New("rollback stopped")
		record := &api.TransactionRecord{}
		engine := &remediationRollbackEngine{result: want, err: wantErr}
		f := &remediationFactory{transport: &remediationTransport{}}
		k, err := api.New(api.Config{Engine: engine, Log: remediationRollbackLog{record: record}, TransportFactory: f})
		if err != nil {
			t.Fatal(err)
		}
		got, err := k.Rollback(context.Background(), api.HostConfig{Hostname: "target"}, uuid.New())
		if got != want || err != wantErr || engine.got != record {
			t.Fatalf("Rollback changed its pair or record: %v, %v", got, err)
		}
	})
}
