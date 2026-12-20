package kensa

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/internal/check"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/shellword"
)

// Through the library, as an embedding caller runs it: a run whose caller
// canceled it mid-apply leaves its completion unknown and holds the host.
// The next Remediate on that host is errored with a hold the caller reads
// with errors.As, naming the holder and the host it recorded.
//
// @spec pkg-held-host-integration
// @ac AC-09
// @ac AC-12
func TestALibraryCallerReadsAHoldWithErrorsAs(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-09\n// @ac AC-12")
	t.Run("pkg-held-host-integration/AC-09", func(t *testing.T) {})
	t.Run("pkg-held-host-integration/AC-12", func(t *testing.T) {})
	caller, cancel := context.WithCancel(context.Background())
	defer cancel()
	root := t.TempDir()
	path := filepath.Join(root, "target")
	if err := os.WriteFile(path, []byte("before\n"), 0600); err != nil {
		t.Fatal(err)
	}
	h := &libraryCanceledFile{path: path, cancel: cancel}
	reg := handler.NewRegistry()
	reg.Register(h)
	tf := &fakeFactory{results: map[string]api.CommandResult{check.SysctlReadCommand("net.ipv4.ip_forward"): {Stdout: "1"}}}
	dbPath := filepath.Join(root, "kensa store", "remediation.db")
	svc, err := DefaultWithTransportFactory(context.Background(), dbPath, tf, engine.WithRegistry(reg))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	rule := &api.Rule{ID: "library-canceled", Transactional: true, Implementations: []api.Implementation{{Default: true, Check: api.Check{Method: "sysctl_value", Params: api.Params{"key": "net.ipv4.ip_forward", "expected": "0"}}, Remediation: api.Remediation{Mechanism: h.Name()}}}}
	host := api.HostConfig{Hostname: "10.0.0.7", FleetID: "host-uuid-1"}
	first, err := svc.Remediate(caller, host, []*api.Rule{rule})
	// The caller's context ended during the only rule, which did not
	// commit, so the call returns the context's error with the result.
	if !errors.Is(err, context.Canceled) || first == nil || len(first.Transactions) != 1 {
		t.Fatalf("fixture run: %+v %v", first, err)
	}
	holder := first.Transactions[0].TransactionID
	next, err := svc.Remediate(context.Background(), host, []*api.Rule{rule})
	if err != nil || next == nil || len(next.Transactions) != 1 {
		t.Fatalf("second run: %+v %v", next, err)
	}
	r := next.Transactions[0]
	var held *api.HostHeldError
	if r.Status != api.StatusErrored || !errors.Is(r.Error, api.ErrHostHeld) || !errors.As(r.Error, &held) {
		t.Fatalf("the second run is not a hold a library caller can read: %+v", r)
	}
	if held.Kind != api.HoldUnfinished || len(held.Holders) != 1 || held.Holders[0].TransactionID != holder || held.Holders[0].Host != "10.0.0.7" {
		t.Fatalf("hold: %+v", held)
	}
	// The route names the store the service was opened on, quoted, so the
	// command runs against it as printed.
	route := "kensa --db " + shellword.Quote(dbPath) + " recover --host 10.0.0.7 --txn " + holder.String() + " --acknowledge-quiescence"
	if !strings.Contains(held.Detail, route) {
		t.Fatalf("the refusal does not name the store in its route %q:\n%s", route, held.Detail)
	}
}
