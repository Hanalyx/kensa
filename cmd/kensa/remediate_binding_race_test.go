package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/internal/targetid"
)

// raceOnPrepare runs race once, just before the marker write reaches the
// target, as another run recording work on the host at that moment.
type raceOnPrepare struct {
	api.Transport
	race func()
	done bool
}

func (r *raceOnPrepare) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if !r.done && strings.Contains(cmd, targetid.ProbeTag+" prepare") {
		r.done = true
		r.race()
	}
	return r.Transport.Run(ctx, cmd)
}

// Work recorded on the host between the first admission check and the
// marker write is caught by the second check, on the marked observation.
// Its refusal says the marker was written, so nothing outside
// /var/lib/kensa changed, and never that nothing was changed.
//
// @spec target-identity
// @ac AC-26
func TestCLIRemediateSecondAdmissionCheckAfterARaceNamesTheMarkerWrite(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-26")
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "store.db")
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(dbPath)
	rules := filepath.Join(dir, "rules")
	if err := os.MkdirAll(rules, 0o700); err != nil {
		t.Fatal(err)
	}
	writeMinimalRule(t, rules, "a.yml", "rule-a")
	r := newMarkRoute(t, dir, "plain", unmarkedFixture())
	installMarkRoutes(t, dir, r, r)
	raced := false
	race := func() {
		raced = true
		other, err := store.OpenSQLite(ctx, dbPath)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = other.Close() }()
		step := api.Step{Index: 0, Mechanism: "file_content", Params: api.Params{"path": filepath.Join(dir, "x"), "content": "y\n"}}
		pre := api.PreState{StepIndex: 0, Mechanism: "file_content", Data: map[string]any{"path": filepath.Join(dir, "x"), "existed": false}}
		if err := other.PrepareTransaction(ctx, api.JournalEntry{TxnID: uuid.New(), HostID: "fixture.invalid", RuleID: "race", Transactional: true, Phase: "applying", Intent: []api.Step{step}, CreatedAt: time.Now().UTC()}, []api.PreState{pre}); err != nil {
			t.Error(err)
		}
	}
	orig := connectIdentity
	t.Cleanup(func() { connectIdentity = orig })
	connectIdentity = func(ctx context.Context, hostCfg api.HostConfig) (api.Transport, error) {
		tr, err := orig(ctx, hostCfg)
		if err != nil {
			return nil, err
		}
		return &raceOnPrepare{Transport: tr, race: race}, nil
	}
	code, _, errOut := runCLICapture(t, "--db", dbPath, "remediate", "--host", "fixture.invalid", "--user", "fixture", "--rules-dir", rules)
	if !raced {
		t.Fatalf("the marker write was never sent:\n%s", errOut)
	}
	if code == 0 || !strings.Contains(errOut, "This refuses the whole remediation") || !strings.Contains(errOut, remediateAfterMark) || strings.Contains(errOut, remediateNotStarted) {
		t.Fatalf("the second check did not refuse, or its refusal does not name the marker write:\n%s", errOut)
	}
	if r.markerValue(t) == "" || len(r.preparesSent(t)) != 1 {
		t.Fatalf("want exactly one marker write and a marker: prepares %d", len(r.preparesSent(t)))
	}
	noCommands(t, r.commands)
}
