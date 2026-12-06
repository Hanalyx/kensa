package kensa

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

const deadmanGateHost = "kn-deadman-gate-host"

// The buffered path used by `kensa remediate -o json` and the streamed text
// path must use one host key. A retained restorer recorded by either path has
// to gate the other before Apply.
//
// @spec engine-transaction
// @ac AC-49
// @spec remediation-host-id
// @ac AC-04
func TestRemediatePathsShareRetainedDeadmanHostGate(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-49\n// @spec remediation-host-id\n// @ac AC-04")
	read := installTargetSSH(t, deadmanGateHost)
	svc, err := DefaultWithEngineOptions(context.Background(), filepath.Join(t.TempDir(), "results.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })

	blocker := uuid.New()
	if err := svc.store.PrepareTransaction(context.Background(), api.JournalEntry{
		TxnID: blocker, HostID: deadmanGateHost, RuleID: "retained", Phase: "prepared", Cursor: -1, CreatedAt: time.Now().UTC(),
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := svc.store.RecordDeadman(context.Background(), blocker,
		[]store.DeadmanLeg{{Scheduler: "opaque", JobID: "retained"}}, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	assertRefused := func(path string, result *api.RemediationResult, callErr error) {
		t.Helper()
		if callErr != nil {
			t.Fatalf("%s path: %v", path, callErr)
		}
		if result == nil || len(result.Transactions) != 1 {
			t.Fatalf("%s path result=%+v, want one transaction", path, result)
		}
		txn := result.Transactions[0]
		if result.HostID != deadmanGateHost || txn.Envelope == nil || txn.Envelope.HostID != deadmanGateHost {
			t.Errorf("%s path host keys: result=%q envelope=%v", path, result.HostID, txn.Envelope)
		}
		if txn.Status != api.StatusErrored || !txn.HostUnchanged || txn.Error == nil ||
			!strings.Contains(txn.Error.Error(), blocker.String()) {
			t.Errorf("%s path crossed retained gate: %+v", path, txn)
		}
	}

	host := api.HostConfig{Hostname: deadmanGateHost}
	streamed, streamErr := svc.RemediateWithProgress(context.Background(), host, []*api.Rule{targetForwardRule("text-path")}, nil)
	assertRefused("text", streamed, streamErr)
	buffered, bufferedErr := svc.Remediate(context.Background(), host, []*api.Rule{targetForwardRule("json-path")})
	assertRefused("json", buffered, bufferedErr)

	state := read()
	if state.Sysctl[targetForwardKey] != "1" {
		t.Fatalf("a gated path changed the fixture host: %+v", state)
	}
}
