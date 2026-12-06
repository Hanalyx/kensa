package kensa

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/scan"
	"github.com/Hanalyx/kensa/internal/store"
)

// These tests drive api.Kensa.Remediate exactly as pkg/kensa wires it: the
// real engine, the real SQLite store, the real signer and the real scan
// runner, over the fixture hosts in remediate_target_fixture_test.go.

const (
	targetHostA   = "kn-host-a"
	targetHostB   = "kn-host-b"
	targetFleetID = "kn-fleet-1"
	targetWait    = 10 * time.Second
)

func newTargetService(t *testing.T, tf api.TransportFactory) *Service {
	t.Helper()
	svc, err := DefaultWithTransportFactory(context.Background(), filepath.Join(t.TempDir(), "results.db"), tf)
	if err != nil {
		t.Fatalf("DefaultWithTransportFactory: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	return svc
}

// subscribeAll subscribes before the run. The engine publishes synchronously,
// so every event of a finished Remediate is already buffered when drained.
func subscribeAll(t *testing.T, svc *Service) func() []api.Event {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ch, err := svc.Subscribe(ctx, api.EventFilter{})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	return func() []api.Event {
		var events []api.Event
		for {
			select {
			case ev := <-ch:
				events = append(events, ev)
			default:
				return events
			}
		}
	}
}

func targetHostConfig(name string, caps api.CapabilitySet) api.HostConfig {
	return api.HostConfig{Hostname: name, FleetID: targetFleetID, Capabilities: caps}
}

// requireStamped checks every persisted surface of one committed transaction.
func requireStamped(t *testing.T, svc *Service, txn api.TransactionResult, events []api.Event, host, fleet string) {
	t.Helper()
	if txn.Status != api.StatusCommitted {
		t.Fatalf("status = %s, error = %v; want committed", txn.Status, txn.Error)
	}
	if txn.Envelope == nil {
		t.Fatal("committed transaction has no envelope")
	}
	if txn.Envelope.HostID != host || txn.Envelope.FleetID != fleet {
		t.Errorf("envelope host/fleet = %q/%q, want %q/%q", txn.Envelope.HostID, txn.Envelope.FleetID, host, fleet)
	}
	record, err := svc.store.Get(context.Background(), txn.TransactionID)
	if err != nil {
		t.Fatalf("stored record: %v", err)
	}
	if record.HostID != host || record.FleetID != fleet {
		t.Errorf("stored record host/fleet = %q/%q, want %q/%q", record.HostID, record.FleetID, host, fleet)
	}
	page, err := svc.store.Query(context.Background(), api.LogFilter{HostIDs: []string{host}}, api.Page{Limit: 100})
	if err != nil {
		t.Fatalf("query by host: %v", err)
	}
	found := false
	for _, r := range page.Transactions {
		found = found || r.ID == txn.TransactionID
	}
	if !found {
		t.Errorf("query by host %q does not return transaction %s", host, txn.TransactionID)
	}
	seen := 0
	for _, ev := range events {
		if ev.TxnID == nil || *ev.TxnID != txn.TransactionID {
			continue
		}
		seen++
		if ev.HostID != host {
			t.Errorf("event %s host = %q, want %q", ev.Kind, ev.HostID, host)
		}
	}
	if seen == 0 {
		t.Error("no event for the transaction")
	}
}

func onlyTransaction(t *testing.T, res *api.RemediationResult, err error) api.TransactionResult {
	t.Helper()
	if err != nil {
		t.Fatalf("Remediate: %v", err)
	}
	if res == nil || len(res.Transactions) != 1 {
		t.Fatalf("result = %+v, want one transaction", res)
	}
	return res.Transactions[0]
}

// TestRemediateTargetPlainPath: with no capability overrides, a committed
// transaction carries the host in its record, envelope, log query and events,
// and the fleet in its record and envelope, the only surfaces with a fleet
// field.
//
// @spec remediation-host-id
// @ac AC-04
func TestRemediateTargetPlainPath(t *testing.T) {
	t.Run("remediation-host-id/AC-04", func(t *testing.T) {
		host := newTargetHost(t, targetHostA)
		svc := newTargetService(t, newTargetFleet(t, host))
		drain := subscribeAll(t, svc)

		res, err := svc.Remediate(context.Background(), targetHostConfig(targetHostA, nil), []*api.Rule{targetForwardRule("kn-forward")})
		txn := onlyTransaction(t, res, err)
		requireStamped(t, svc, txn, drain(), targetHostA, targetFleetID)
		if _, ok := host.file(targetDefaultPath); !ok {
			t.Error("default implementation did not write its persist file")
		}
	})
}

// TestRemediateTargetOverridePath: with a capability override, the override
// selects the gated implementation and the transaction carries the host and
// fleet on the same surfaces as the plain path.
//
// @spec remediation-host-id
// @ac AC-05
func TestRemediateTargetOverridePath(t *testing.T) {
	t.Run("remediation-host-id/AC-05", func(t *testing.T) {
		host := newTargetHost(t, targetHostA)
		svc := newTargetService(t, newTargetFleet(t, host))
		drain := subscribeAll(t, svc)

		caps := api.CapabilitySet{"selinux": true}
		res, err := svc.Remediate(context.Background(), targetHostConfig(targetHostA, caps), []*api.Rule{targetForwardRule("kn-forward")})
		txn := onlyTransaction(t, res, err)
		requireStamped(t, svc, txn, drain(), targetHostA, targetFleetID)
		if _, ok := host.file(targetAlternatePath); !ok {
			t.Error("the override did not select the selinux-gated implementation")
		}
		if _, ok := host.file(targetDefaultPath); ok {
			t.Error("the default implementation ran despite the override")
		}
	})
}

// targetChildDB names the store a child process remediates into. The child
// calls os.Exit(137) on its first apply command, standing in for a SIGKILL:
// no defer runs and no terminal record is written.
const targetChildDB = "KENSA_TEST_REMEDIATE_TARGET_CHILD_DB"

// TestRemediateTargetInterruptedChild is the child half of
// TestRemediateTargetInterruptedRecovery. It does nothing in a normal run.
func TestRemediateTargetInterruptedChild(t *testing.T) {
	path := os.Getenv(targetChildDB)
	if path == "" {
		t.Skip("child process only")
	}
	host := newTargetHost(t, targetHostA)
	host.onFirstApply = func() { os.Exit(137) }
	svc, err := DefaultWithTransportFactory(context.Background(), path, newTargetFleet(t, host))
	if err != nil {
		t.Fatalf("DefaultWithTransportFactory: %v", err)
	}
	_, _ = svc.Remediate(context.Background(), targetHostConfig(targetHostA, nil), []*api.Rule{targetForwardRule("kn-forward")})
	t.Fatal("the child reached the end of Remediate; it should have exited on apply")
}

// TestRemediateTargetInterruptedRecovery: a process that exits during apply
// leaves an open journal entry that carries the host, and recovery scoped to
// that host finds it and restores the host from its post-apply state to its
// pre-state, with status recovered. The journal entry has no fleet field, so
// the recovered record keeps the host and has an empty fleet: a stated limit,
// pinned here.
//
// @spec remediation-host-id
// @ac AC-06
func TestRemediateTargetInterruptedRecovery(t *testing.T) {
	t.Run("remediation-host-id/AC-06", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "results.db")
		child := exec.Command(os.Args[0], "-test.run=^TestRemediateTargetInterruptedChild$", "-test.count=1")
		child.Env = append(os.Environ(), targetChildDB+"="+path)
		out, err := child.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 137 {
			t.Fatalf("child did not exit 137 on apply: err=%v\n%s", err, out)
		}

		s, err := store.OpenSQLite(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		entries, err := s.LoadOpenJournalEntries(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 {
			t.Fatalf("open journal entries = %d, want 1", len(entries))
		}
		if entries[0].HostID != targetHostA {
			t.Fatalf("open journal entry host = %q, want %q", entries[0].HostID, targetHostA)
		}

		// The child exited just before its first apply command. Recovery must
		// restore whatever the apply left, so start it from the state a
		// completed apply leaves: the runtime value set and the persist file
		// written.
		host := newTargetHost(t, targetHostA)
		host.sysctl[targetForwardKey] = "0"
		host.files[targetDefaultPath] = targetPersistContent(targetForwardKey, "0")
		eng := engine.New(engine.WithStore(storeAdapter{s}))

		other, err := eng.RecoverReport(context.Background(), newTargetHost(t, targetHostB), targetHostB)
		if err != nil {
			t.Fatal(err)
		}
		if len(other.Results) != 0 || len(other.Refusals) != 0 {
			t.Fatalf("recovery for %s acted on %s's entry: %+v", targetHostB, targetHostA, other)
		}

		report, err := eng.RecoverReport(context.Background(), host, targetHostA)
		if err != nil {
			t.Fatal(err)
		}
		if len(report.Refusals) != 0 {
			t.Fatalf("recovery refused: %+v", report.Refusals)
		}
		if len(report.Results) != 1 || report.Results[0].TransactionID != entries[0].TxnID {
			t.Fatalf("recovery for %s did not restore the interrupted transaction: %+v", targetHostA, report.Results)
		}
		if report.Results[0].Status != api.StatusRecovered {
			t.Errorf("recovered transaction status = %s, want %s", report.Results[0].Status, api.StatusRecovered)
		}
		if host.value(targetForwardKey) != "1" {
			t.Errorf("runtime value after recovery = %q, want the pre-state 1", host.value(targetForwardKey))
		}
		if _, ok := host.file(targetDefaultPath); ok {
			t.Error("persist file exists after recovery; the pre-state had none")
		}

		record, err := s.Get(context.Background(), entries[0].TxnID)
		if err != nil {
			t.Fatalf("recovered record: %v", err)
		}
		if record.HostID != targetHostA || record.FleetID != "" {
			t.Errorf("recovered record host/fleet = %q/%q, want %q/\"\" (the journal carries no fleet)",
				record.HostID, record.FleetID, targetHostA)
		}
	})
}

// holdFirstApply makes the host block on its first apply until release is
// closed, and closes entered when it gets there.
func holdFirstApply(h *targetHost) (entered, release chan struct{}) {
	entered, release = make(chan struct{}), make(chan struct{})
	h.onFirstApply = func() {
		close(entered)
		<-release
	}
	return entered, release
}

type targetRun struct {
	res *api.RemediationResult
	err error
}

func startRemediate(svc *Service, host string) <-chan targetRun {
	done := make(chan targetRun, 1)
	go func() {
		res, err := svc.Remediate(context.Background(), targetHostConfig(host, nil), []*api.Rule{targetForwardRule("kn-forward")})
		done <- targetRun{res, err}
	}()
	return done
}

func waitFor[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(targetWait):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

// TestRemediateTargetConcurrentHosts: two hosts remediated at the same time
// through one api.Kensa take different per-host locks, so host B commits
// while host A is held inside apply.
//
// @spec remediation-host-id
// @ac AC-07
func TestRemediateTargetConcurrentHosts(t *testing.T) {
	t.Run("remediation-host-id/AC-07", func(t *testing.T) {
		hostA, hostB := newTargetHost(t, targetHostA), newTargetHost(t, targetHostB)
		svc := newTargetService(t, newTargetFleet(t, hostA, hostB))
		entered, release := holdFirstApply(hostA)

		doneA := startRemediate(svc, targetHostA)
		waitFor(t, entered, "host A to reach apply")

		doneB := startRemediate(svc, targetHostB)
		var runB targetRun
		select {
		case runB = <-doneB:
		case <-time.After(targetWait):
			close(release)
			<-doneA
			<-doneB
			t.Fatal("host B waited for host A's lock: both hosts share one lock key")
		}
		if got := hostA.value(targetForwardKey); got != "1" {
			t.Errorf("host A applied before release: %q", got)
		}
		close(release)
		runA := waitFor(t, doneA, "host A to finish")

		for name, run := range map[string]targetRun{targetHostA: runA, targetHostB: runB} {
			txn := onlyTransaction(t, run.res, run.err)
			if txn.Status != api.StatusCommitted || txn.Envelope == nil || txn.Envelope.HostID != name {
				t.Errorf("%s: status %s, envelope %+v", name, txn.Status, txn.Envelope)
			}
		}
	})
}

// TestRemediateTargetSameHostSerializes is a control: two remediations of the
// same host through one api.Kensa still take the same lock, so the second
// does not capture while the first is inside apply.
//
// @spec remediation-host-id
// @ac AC-08
func TestRemediateTargetSameHostSerializes(t *testing.T) {
	t.Run("remediation-host-id/AC-08", func(t *testing.T) {
		host := newTargetHost(t, targetHostA)
		svc := newTargetService(t, newTargetFleet(t, host))
		entered, release := holdFirstApply(host)
		captureRead := "if [ -e '" + targetDefaultPath + "' ]; then base64 '" + targetDefaultPath + "'; else printf '%s' '__KENSA_ABSENT__'; fi"

		first := startRemediate(svc, targetHostA)
		waitFor(t, entered, "the first run to reach apply")
		second := startRemediate(svc, targetHostA)

		// Give the second run time to pass its check and reach the engine.
		time.Sleep(300 * time.Millisecond)
		captures := 0
		for _, cmd := range host.commandLog() {
			if cmd == captureRead {
				captures++
			}
		}
		select {
		case <-second:
			t.Error("the second run finished while the first held the host")
		default:
		}
		if captures != 1 {
			t.Errorf("capture reads while the first run is held = %d, want 1", captures)
		}
		close(release)
		for i, run := range []targetRun{waitFor(t, first, "first run"), waitFor(t, second, "second run")} {
			txn := onlyTransaction(t, run.res, run.err)
			if txn.Status != api.StatusCommitted {
				t.Errorf("run %d: status %s, error %v", i+1, txn.Status, txn.Error)
			}
		}
	})
}

// legacyScanner exposes only the methods a scanner had before
// RemediateForTarget, so api.Kensa.Remediate takes the path it replaces.
type legacyScanner struct{ inner *scan.Runner }

func (l legacyScanner) Scan(ctx context.Context, tr api.Transport, rules []*api.Rule) (*api.ScanResult, error) {
	return l.inner.Scan(ctx, tr, rules)
}

func (l legacyScanner) Remediate(ctx context.Context, tr api.Transport, rules []*api.Rule) (*api.RemediationResult, error) {
	return l.inner.Remediate(ctx, tr, rules)
}

func (l legacyScanner) ScanWithOverrides(ctx context.Context, tr api.Transport, rules []*api.Rule, caps api.CapabilitySet) (*api.ScanResult, error) {
	return l.inner.ScanWithOverrides(ctx, tr, rules, caps)
}

func (l legacyScanner) RemediateWithOverrides(ctx context.Context, tr api.Transport, rules []*api.Rule, caps api.CapabilitySet) (*api.RemediationResult, error) {
	return l.inner.RemediateWithOverrides(ctx, tr, rules, caps)
}

// targetVolatile are result fields that differ between any two runs, or are
// the host and fleet stamps the compared paths are expected to differ in.
var targetVolatile = map[string]bool{
	"TransactionID": true, "transaction_id": true,
	"StartedAt": true, "FinishedAt": true, "CommittedAt": true, "RolledBackAt": true,
	"started_at": true, "finished_at": true, "CapturedAt": true, "captured_at": true,
	"Signature": true, "signature": true, "SigningKeyID": true, "signing_key_id": true,
	"host_id": true, "fleet_id": true, "HostID": true, "FleetID": true,
}

func scrub(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, inner := range x {
			if targetVolatile[k] {
				delete(x, k)
				continue
			}
			x[k] = scrub(inner)
		}
	case []any:
		for i := range x {
			x[i] = scrub(x[i])
		}
	}
	return v
}

// comparable turns a result into scrubbed JSON plus each transaction's error
// text, which JSON does not carry.
func comparableResult(t *testing.T, res *api.RemediationResult) (any, []string) {
	t.Helper()
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var errs []string
	for _, txn := range res.Transactions {
		if txn.Error != nil {
			errs = append(errs, txn.Error.Error())
		} else {
			errs = append(errs, "")
		}
	}
	return scrub(v), errs
}

// TestRemediateTargetParity: the same rules through RemediateForTarget and
// through the path it replaces send the same commands and return the same
// results apart from the host and fleet stamps, with and without overrides.
//
// @spec remediation-host-id
// @ac AC-11
func TestRemediateTargetParity(t *testing.T) {
	t.Run("remediation-host-id/AC-11", func(t *testing.T) {
		rules := func() []*api.Rule {
			return []*api.Rule{
				targetCompliantRule("kn-compliant"),
				targetForwardRule("kn-forward"),
				targetOtherPlatformRule("kn-other-platform"),
				targetSELinuxOnlyRule("kn-selinux-only"),
			}
		}
		for name, caps := range map[string]api.CapabilitySet{
			"nil":      nil,
			"empty":    {},
			"override": {"selinux": true},
		} {
			t.Run(name, func(t *testing.T) {
				nativeHost, legacyHost := newTargetHost(t, targetHostA), newTargetHost(t, targetHostA)
				svc := newTargetService(t, newTargetFleet(t, nativeHost))
				legacy, err := api.New(api.Config{
					Engine:           svc.eng,
					TransportFactory: newTargetFleet(t, legacyHost),
					Log:              svc.store,
					Scanner:          legacyScanner{scan.New(svc.eng)},
				})
				if err != nil {
					t.Fatal(err)
				}

				native, nativeErr := svc.Remediate(context.Background(), targetHostConfig(targetHostA, caps), rules())
				old, oldErr := legacy.Remediate(context.Background(), targetHostConfig(targetHostA, caps), rules())
				if nativeErr != nil || oldErr != nil {
					t.Fatalf("errors: native %v, replaced path %v", nativeErr, oldErr)
				}
				if got, want := nativeHost.commandLog(), legacyHost.commandLog(); !reflect.DeepEqual(got, want) {
					t.Errorf("commands differ:\nnative:   %q\nreplaced: %q", got, want)
				}
				gotV, gotErrs := comparableResult(t, native)
				wantV, wantErrs := comparableResult(t, old)
				if !reflect.DeepEqual(gotV, wantV) || !reflect.DeepEqual(gotErrs, wantErrs) {
					g, _ := json.MarshalIndent(gotV, "", " ")
					w, _ := json.MarshalIndent(wantV, "", " ")
					t.Errorf("results differ:\nnative:   %s %q\nreplaced: %s %q", g, gotErrs, w, wantErrs)
				}
				if len(native.Transactions) != 4 {
					t.Errorf("transactions = %d, want one per rule", len(native.Transactions))
				}
			})
		}
	})
}
