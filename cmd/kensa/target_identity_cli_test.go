package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"github.com/Hanalyx/kensa/internal/targetid"
	"github.com/Hanalyx/kensa/internal/transport/sshtest"
)

// execShim is an ssh stand-in that answers the target-identity probe with
// probeCase and runs every other remote command on this machine. Master
// setup, checks and the closing "-O exit" succeed without running anything. Use it only
// for fixtures without recorded deadman legs: their files live under the
// test's temporary directory.
func execShim(probeCase string) string {
	return "#!/bin/sh\n" + sshtest.MasterShell + "kensa_master \"$@\"\nfor arg do last=$arg; done\nkensa_unwrap\n" + probeCase + "exec sh -c \"$last\"\n"
}

// recordingShim is an ssh stand-in that answers the target-identity probe
// with probeCase, appends every other remote command to logPath and fails it
// without running it. Fixtures with recorded deadman legs use it, so no leg
// command ever reaches this machine.
func recordingShim(probeCase, logPath string) string {
	if strings.ContainsAny(logPath, "'\"$`\\") {
		panic("log path needs quoting: " + logPath)
	}
	return "#!/bin/sh\n" + sshtest.MasterShell + "kensa_master \"$@\"\nfor arg do last=$arg; done\nkensa_unwrap\n" + probeCase +
		"printf '%s\\n' \"$last\" >> '" + logPath + "'\nexit 97\n"
}

// noCommands fails when a recording stand-in logged any command other than
// the identity probe.
func noCommands(t *testing.T, log string) {
	t.Helper()
	b, err := os.ReadFile(log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(b) != 0 {
		t.Fatalf("commands other than the identity probe were sent:\n%s", b)
	}
}

// installShim writes body as the ssh on PATH for this test.
func installShim(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	t.Setenv("KENSA_NO_AGENT", "1")
	t.Setenv("KENSA_SIGNING_KEY", "")
}

// committedFixture records committed file_content transactions on host
// fixture.invalid, one per identity, reached through a stand-in that answers
// as cliFixtureIdentity. A nil identity records none. No transaction has
// recorded deadman legs.
func committedFixture(t *testing.T, identities []*api.TargetIdentity, session bool) (dbPath string, paths []string, ids []uuid.UUID, sessID uuid.UUID) {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	dbPath = filepath.Join(dir, "store.db")
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if session {
		sessID = uuid.New()
		if err := s.CreateSession(ctx, &store.Session{ID: sessID, StartedAt: now, Hostname: "fixture.invalid", Subcommand: "remediate", TxnTotal: len(identities), TxnCommitted: len(identities)}); err != nil {
			t.Fatal(err)
		}
	}
	for i, identity := range identities {
		path := filepath.Join(dir, fmt.Sprintf("target-%d", i))
		if err := os.WriteFile(path, []byte(fmt.Sprintf("before-%d\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		step := api.Step{Index: 0, Mechanism: "file_content", Params: api.Params{"path": path, "content": fmt.Sprintf("changed-%d\n", i)}}
		pre, err := filecontent.New().Capture(ctx, local.New(), step.Params)
		if err != nil {
			t.Fatal(err)
		}
		pre.StepIndex = 0
		id := uuid.New()
		// Each transaction starts a second after the one before it, so
		// "newest first" names one order.
		at := now.Add(time.Duration(i) * time.Second)
		if err := s.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: identity, TxnID: id, HostID: "fixture.invalid", RuleID: fmt.Sprintf("rule-%d", i), Transactional: true, Phase: "applying", Cursor: 0, Intent: []api.Step{step}, CreatedAt: at}, []api.PreState{*pre}); err != nil {
			t.Fatal(err)
		}
		results := []api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: true}}
		result := &api.TransactionResult{TransactionID: id, Status: api.StatusCommitted, Steps: results, StartedAt: at, FinishedAt: at, CommittedAt: &at,
			Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: id, HostID: "fixture.invalid", RuleID: fmt.Sprintf("rule-%d", i), Decision: api.StatusCommitted, StartedAt: at, FinishedAt: at, ApplySteps: results, Signature: []byte{}}}
		if err := s.PersistOutcome(ctx, result, store.Resolution{Resolved: true, Pending: []int{}}); err != nil {
			t.Fatal(err)
		}
		if session {
			if err := s.AttachTransaction(ctx, id, sessID); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(path, []byte(fmt.Sprintf("changed-%d\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
		ids = append(ids, id)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	installShim(t, dir, execShim(cliProbeCase()))
	return dbPath, paths, ids, sessID
}

// interruptedFixture records open (interrupted) file_content journal
// entries on host fixture.invalid, one per identity, oldest first, each
// target changed, reached through a stand-in that answers as
// cliFixtureIdentity. With gate, each entry is also marked quiescence
// unknown with a recorded deadman leg, and the stand-in runs nothing but the
// probe: it logs every other command to the returned log and fails it.
func interruptedFixture(t *testing.T, identities []*api.TargetIdentity, gate bool) (dbPath string, paths []string, ids []uuid.UUID, log string) {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	dbPath = filepath.Join(dir, "store.db")
	log = filepath.Join(dir, "commands.log")
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Add(-time.Minute)
	for i, identity := range identities {
		path := filepath.Join(dir, fmt.Sprintf("target-%d", i))
		if err := os.WriteFile(path, []byte(fmt.Sprintf("before-%d\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		step := api.Step{Index: 0, Mechanism: "file_content", Params: api.Params{"path": path, "content": fmt.Sprintf("changed-%d\n", i)}}
		pre, err := filecontent.New().Capture(ctx, local.New(), step.Params)
		if err != nil {
			t.Fatal(err)
		}
		pre.StepIndex = 0
		id := uuid.New()
		if err := s.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: identity, TxnID: id, HostID: "fixture.invalid", RuleID: fmt.Sprintf("rule-%d", i), Transactional: true, Phase: "applying", Cursor: 0, Intent: []api.Step{step}, CreatedAt: base.Add(time.Duration(i) * time.Second)}, []api.PreState{*pre}); err != nil {
			t.Fatal(err)
		}
		if gate {
			if err := s.MarkQuiescenceUnknown(ctx, id, store.Resolution{QuiescenceUnknown: true, WorkQuiescenceUnknown: true, Pending: []int{0}}); err != nil {
				t.Fatal(err)
			}
			if err := s.RecordDeadman(ctx, id, []store.DeadmanLeg{{Scheduler: "systemd-run", JobID: "kensa-rollback-cli"}}, time.Time{}); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(path, []byte(fmt.Sprintf("changed-%d\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
		ids = append(ids, id)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	body := execShim(cliProbeCase())
	if gate {
		body = recordingShim(cliProbeCase(), log)
	}
	installShim(t, dir, body)
	return dbPath, paths, ids, log
}

// otherMachine is the fixture machine with another instance marker: the
// probe can tell it is not the machine the stand-in answers as.
func otherMachine() *api.TargetIdentity {
	id := *cliFixtureIdentity()
	id.InstanceID = "0dd0dd00-0000-4000-8000-0000000000b2"
	return &id
}

// replacementMachine differs from the fixture machine in every part, so a
// gate clearance can tell the two apart.
func replacementMachine() api.TargetIdentity {
	return api.TargetIdentity{
		InstanceID:     "0dd0dd00-0000-4000-8000-0000000000c3",
		MachineID:      "0123456789abcdef0123456789abcdef", // pragma: allowlist secret
		HostKeysSHA256: "replaced",
	}
}

func expectFiles(t *testing.T, paths []string, prefix string) {
	t.Helper()
	for i, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil || string(b) != fmt.Sprintf("%s-%d\n", prefix, i) {
			t.Fatalf("%s: %q %v, want %s-%d", p, b, err, prefix, i)
		}
	}
}

func statuses(t *testing.T, dbPath string, ids []uuid.UUID) []api.TransactionStatus {
	t.Helper()
	s, err := store.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var out []api.TransactionStatus
	for _, id := range ids {
		rec, err := s.Get(context.Background(), id, api.WithoutPreStates())
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, rec.Status)
	}
	return out
}

// captureStderr runs fn with os.Stderr redirected to a temporary file and
// returns what it wrote.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = f
	defer func() { os.Stderr = old }()
	fn()
	_ = f.Close()
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// @spec target-identity
// @ac AC-15
func TestCLIRollbackStartRefusesWholeSessionOnIdentity(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-15")
	dbPath, paths, ids, sessID := committedFixture(t, []*api.TargetIdentity{cliFixtureIdentity(), otherMachine()}, true)
	var err error
	stderr := captureStderr(t, func() {
		err = runRollback(context.Background(), dbPath, []string{"--start", sessID.String(), "--host", "fixture.invalid", "--user", "fixture", "--quiet"})
	})
	if err == nil || !strings.Contains(err.Error(), "1 of 2 transaction(s) in the session failed the target-identity check") {
		t.Fatalf("session with a mismatched transaction was not refused: %v", err)
	}
	if !strings.Contains(stderr, "target_mismatch "+ids[1].String()) || strings.Contains(stderr, ids[0].String()) {
		t.Fatalf("the refusal does not name only the mismatched transaction:\n%s", stderr)
	}
	expectFiles(t, paths, "changed")
	for _, st := range statuses(t, dbPath, ids) {
		if st != api.StatusCommitted {
			t.Fatalf("store changed by a refused session: %v", st)
		}
	}
	// The matching session alone proceeds.
	dbPath, paths, _, sessID = committedFixture(t, []*api.TargetIdentity{cliFixtureIdentity(), cliFixtureIdentity()}, true)
	if err := runRollback(context.Background(), dbPath, []string{"--start", sessID.String(), "--host", "fixture.invalid", "--user", "fixture", "--quiet"}); err != nil {
		t.Fatalf("matching session refused: %v", err)
	}
	expectFiles(t, paths, "before")
}

// @spec target-identity
// @ac AC-03
// @ac AC-04
func TestCLIRollbackTxnRefusesAndAcceptsToken(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-03\n// @ac AC-04")
	ctx := context.Background()
	dbPath, paths, ids, _ := committedFixture(t, []*api.TargetIdentity{otherMachine(), nil}, false)
	args := func(i int, extra ...string) []string {
		return append([]string{"--txn", ids[i].String(), "--host", "fixture.invalid", "--user", "fixture", "--quiet"}, extra...)
	}
	// A different machine: refused, no token.
	var err error
	stderr := captureStderr(t, func() { err = runRollback(ctx, dbPath, args(0)) })
	var tie *api.TargetIdentityError
	if !errors.As(err, &tie) || tie.Class != api.TargetMismatch || tie.Token != "" {
		t.Fatalf("mismatch: %v", err)
	}
	if !strings.Contains(stderr, "no override is available for this finding") {
		t.Fatalf("the mismatch does not say no override applies:\n%s", stderr)
	}
	// No recorded identity: refused with a token, which a wrong value does
	// not satisfy and the printed command does.
	stderr = captureStderr(t, func() { err = runRollback(ctx, dbPath, args(1)) })
	if !errors.As(err, &tie) || tie.Class != api.TargetUnverified || tie.Token == "" {
		t.Fatalf("legacy: %v", err)
	}
	if want := "kensa --db " + shellWord(dbPath) + " rollback --host fixture.invalid --user fixture --txn " + ids[1].String() + " --accept-target " + tie.Token; !strings.Contains(stderr, want) {
		t.Fatalf("the refusal does not print %q:\n%s", want, stderr)
	}
	if err := runRollback(ctx, dbPath, args(1, "--accept-target", "kt1-ffffffffffffffffffffffffffffffff")); !errors.As(err, &tie) {
		t.Fatalf("wrong token accepted: %v", err)
	}
	expectFiles(t, paths, "changed")
	if err := runRollback(ctx, dbPath, args(1, "--accept-target", tie.Token)); err != nil {
		t.Fatalf("printed token refused: %v", err)
	}
	if b, _ := os.ReadFile(paths[1]); string(b) != "before-1\n" {
		t.Fatalf("accepted rollback did not restore: %q", b)
	}
	if b, _ := os.ReadFile(paths[0]); string(b) != "changed-0\n" {
		t.Fatalf("refused transaction's target changed: %q", b)
	}
}

// @spec recovery-replay
// @ac AC-13
func TestTargetFlagPairingBeforeOpen(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-13")
	cases := map[string]struct {
		run  func(context.Context, string, []string) error
		args []string
	}{
		"recover accept without txn":  {runRecover, []string{"--host", "h.invalid", "--accept-target", "kt1-x"}},
		"recover txn alone":           {runRecover, []string{"--host", "h.invalid", "--txn", uuid.NewString()}},
		"recover empty token":         {runRecover, []string{"--host", "h.invalid", "--txn", uuid.NewString(), "--accept-target", ""}},
		"rollback accept with start":  {runRollback, []string{"--host", "h.invalid", "--start", uuid.NewString(), "--accept-target", "kt1-x"}},
		"rollback accept without txn": {runRollback, []string{"--host", "h.invalid", "--list", "--accept-target", "kt1-x"}},
		"rollback empty token":        {runRollback, []string{"--host", "h.invalid", "--txn", uuid.NewString(), "--accept-target", ""}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			err := c.run(context.Background(), filepath.Join(dir, "must-not-open.db"), c.args)
			if err == nil || !IsUsageError(err) {
				t.Fatalf("not a usage error: %v", err)
			}
			if files, _ := os.ReadDir(dir); len(files) != 0 {
				t.Fatalf("opened files: %v", files)
			}
		})
	}
	// A token with --txn is a complete request on its own, for both
	// commands: the run goes on to the store, which has no such
	// transaction.
	for name, c := range map[string]struct {
		run  func(context.Context, string, []string) error
		args []string
	}{
		"recover txn with only a token": {runRecover, []string{"--host", "h.invalid", "--txn", uuid.NewString(), "--accept-target", "kt1-x"}},
		"rollback txn with a token":     {runRollback, []string{"--host", "h.invalid", "--txn", uuid.NewString(), "--accept-target", "kt1-x"}},
	} {
		t.Run(name, func(t *testing.T) {
			err := c.run(context.Background(), filepath.Join(t.TempDir(), "store.db"), c.args)
			if err == nil || IsUsageError(err) {
				t.Fatalf("want the store's refusal of an unknown transaction, got %v", err)
			}
		})
	}
}

// @spec target-identity
// @ac AC-20
func TestCheckAgentChannelRefusesOtherMachine(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-20")
	ctx := context.Background()
	restoration := engine.NewFakeTransport()
	outcome, observed, err := targetid.Probe(ctx, restoration, false)
	if err != nil {
		t.Fatal(err)
	}
	same := engine.NewFakeTransport()
	if err := checkAgentChannel(ctx, same, outcome, observed); err != nil {
		t.Fatalf("same machine refused: %v", err)
	}
	other := engine.NewFakeTransport()
	o := engine.FakeTargetIdentity
	o.InstanceID = "0dd0dd00-0000-4000-8000-0000000000b2"
	other.Identity = &o
	if err := checkAgentChannel(ctx, other, outcome, observed); err == nil || !strings.Contains(err.Error(), "different machine") || !strings.Contains(err.Error(), "nothing was restored and the agent was not started") {
		t.Fatalf("other machine admitted: %v", err)
	}
	sameMarkerOtherMachineID := engine.NewFakeTransport()
	m := engine.FakeTargetIdentity
	m.MachineID = "0dd0dd000dd0dd000dd0dd000dd0dd00"
	sameMarkerOtherMachineID.Identity = &m
	if err := checkAgentChannel(ctx, sameMarkerOtherMachineID, outcome, observed); err == nil {
		t.Fatal("same marker with another machine-id admitted")
	}
	// Two empty markers never match.
	noMarker := engine.FakeTargetIdentity
	noMarker.InstanceID = ""
	empty := engine.NewFakeTransport()
	empty.Identity = &noMarker
	_, emptyObserved, _ := targetid.Probe(ctx, empty, false)
	if err := checkAgentChannel(ctx, empty, targetid.Observed, emptyObserved); err == nil || !strings.Contains(err.Error(), "without an instance marker") {
		t.Fatalf("two empty instance markers admitted: %v", err)
	}
	broken := engine.NewFakeTransport()
	broken.IdentityResult = &api.CommandResult{ExitCode: 255}
	if err := checkAgentChannel(ctx, broken, outcome, observed); err == nil {
		t.Fatal("unknown bootstrap identity admitted")
	}
	if err := checkAgentChannel(ctx, same, targetid.Unknown, nil); err == nil {
		t.Fatal("unknown restoration identity admitted")
	}
	for _, tr := range []*engine.FakeTransport{same, other, broken, sameMarkerOtherMachineID, empty} {
		if len(tr.Runs) != 0 {
			t.Fatalf("non-probe commands sent: %q", tr.Runs)
		}
	}
}

// agentWorthStarting reads the entries the run acts on: for default
// recovery, open entries and finished ones whose restoration did not finish.
//
// @spec target-identity
// @ac AC-20
func TestAgentStartDecisions(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-20")
	ctx := context.Background()
	seen := cliFixtureIdentity()
	dbPath, _, ids, _ := interruptedFixture(t, []*api.TargetIdentity{seen}, false)
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		host     string
		selected uuid.UUID
		accept   string
		outcome  targetid.Outcome
		observed *api.TargetIdentity
		want     bool
	}{
		"matching entry":          {"fixture.invalid", uuid.Nil, "", targetid.Observed, seen, true},
		"no entries on the host":  {"nobody.invalid", uuid.Nil, "", targetid.Observed, seen, false},
		"other machine":           {"fixture.invalid", uuid.Nil, "", targetid.Observed, otherMachine(), false},
		"unknown identity":        {"fixture.invalid", uuid.Nil, "", targetid.Unknown, nil, true},
		"selected matching entry": {"fixture.invalid", ids[0], "", targetid.Observed, seen, true},
		"selected, wrong token":   {"fixture.invalid", ids[0], "kt1-x", targetid.Observed, otherMachine(), false},
		"selected, no override":   {"fixture.invalid", ids[0], "", targetid.Observed, otherMachine(), false},
	} {
		if start, err := agentWorthStarting(ctx, s, c.host, c.selected, c.accept, c.outcome, c.observed); start != c.want || err != nil {
			t.Fatalf("%s: start=%v err=%v, want %v", name, start, err, c.want)
		}
	}
	_ = s.Close()
	if _, err := agentWorthStarting(ctx, s, "fixture.invalid", ids[0], "", targetid.Observed, seen); err == nil {
		t.Fatal("store read error did not refuse")
	}

	// A legacy entry's token starts the agent for that entry only.
	dbPath, _, ids, _ = interruptedFixture(t, []*api.TargetIdentity{nil}, false)
	s, err = store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	refusal := targetid.Compare(ids[0], nil, targetid.Observed, seen)
	if refusal == nil || refusal.Token == "" {
		t.Fatalf("legacy entry offers no token: %+v", refusal)
	}
	if start, err := agentWorthStarting(ctx, s, "fixture.invalid", ids[0], refusal.Token, targetid.Observed, seen); !start || err != nil {
		t.Fatalf("accepted token: %v %v", start, err)
	}
	if start, err := agentWorthStarting(ctx, s, "fixture.invalid", uuid.Nil, refusal.Token, targetid.Observed, seen); start || err != nil {
		t.Fatalf("a token started the agent for default recovery: %v %v", start, err)
	}

	// A finished transaction whose restoration did not finish is restored
	// by default recovery, so it is worth the agent.
	dbPath, _, id := resumableFixture(t, cliFixtureIdentity())
	s2, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if open, _ := s2.LoadOpenJournalEntries(ctx); len(open) != 0 {
		t.Fatalf("fixture has open entries: %+v", open)
	}
	if start, err := agentWorthStarting(ctx, s2, "fixture.invalid", uuid.Nil, "", targetid.Observed, seen); !start || err != nil {
		t.Fatalf("resumable restoration %s: %v %v", id, start, err)
	}
}

// resumableFixture records a finished transaction on fixture.invalid whose
// restoration was cut off with its one step pending, with no quiescence
// flag and no recorded legs, reached through a stand-in that answers as
// cliFixtureIdentity.
func resumableFixture(t *testing.T, identity *api.TargetIdentity) (dbPath, path string, id uuid.UUID) {
	t.Helper()
	dir := t.TempDir()
	path = filepath.Join(dir, "target")
	if err := os.WriteFile(path, []byte("before\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	pre, err := filecontent.New().Capture(ctx, local.New(), api.Params{"path": path, "content": "changed\n"})
	if err != nil {
		t.Fatal(err)
	}
	pre.StepIndex = 0
	dbPath = filepath.Join(dir, "store.db")
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	id = uuid.New()
	now := time.Now().UTC()
	if err := s.PrepareTransaction(ctx, api.JournalEntry{TargetIdentity: identity, TxnID: id, HostID: "fixture.invalid", RuleID: "fixture", Transactional: true, CreatedAt: now, Intent: []api.Step{{Index: 0, Mechanism: "file_content", Params: api.Params{"path": path, "content": "changed\n"}}}}, []api.PreState{*pre}); err != nil {
		t.Fatal(err)
	}
	rollbacks := []api.RollbackResult{{StepIndex: 0, Mechanism: "file_content", Source: "recovery", Detail: "completion lost"}}
	result := &api.TransactionResult{TransactionID: id, Status: api.StatusErrored, RollbackResults: rollbacks, StartedAt: now, FinishedAt: now,
		Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: id, HostID: "fixture.invalid", RuleID: "fixture", Decision: api.StatusErrored, StartedAt: now, FinishedAt: now, RollbackResults: rollbacks, Signature: []byte{}}}
	if err := s.PersistOutcome(ctx, result, store.Resolution{Pending: []int{0}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	installShim(t, dir, execShim(cliProbeCase()))
	return dbPath, path, id
}

// recover --txn with only --accept-target is refused for a finished
// transaction before anything connects or is stored: a token overrides a
// restoration's identity check, and a finished transaction has no
// restoration to run.
//
// @spec target-identity
// @ac AC-27
func TestCLIRecoverTerminalEntryNeverStoresAcknowledgmentWithoutTheFlag(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-27")
	ctx := context.Background()
	dbPath, _, ids, log := interruptedFixture(t, []*api.TargetIdentity{cliFixtureIdentity()}, true)
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	results := []api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: true}}
	if err := s.PersistOutcome(ctx, &api.TransactionResult{TransactionID: ids[0], Status: api.StatusRollbackFailed, Steps: results, StartedAt: now, FinishedAt: now,
		Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: ids[0], HostID: "fixture.invalid", RuleID: "rule-0", Decision: api.StatusRollbackFailed, StartedAt: now, FinishedAt: now, ApplySteps: results, Signature: []byte{}}},
		store.Resolution{QuiescenceUnknown: true, Pending: []int{0}}); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	before := storeRows(t, dbPath)
	err = runRecover(ctx, dbPath, []string{"--host", "fixture.invalid", "--txn", ids[0].String(), "--accept-target", "kt1-00000000000000000000000000000000", "--quiet"})
	if err == nil || IsUsageError(err) || !strings.Contains(err.Error(), "already has a terminal outcome") || !strings.Contains(err.Error(), "kensa rollback --txn") {
		t.Fatalf("terminal entry without --acknowledge-quiescence: %v", err)
	}
	if after := storeRows(t, dbPath); after != before {
		t.Fatalf("the refusal changed the store:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	noCommands(t, log)
}

// A finished transaction whose restoration did not finish is resumed by
// recover, so the token its refusal prints is accepted there: the printed
// command resumes it.
//
// @spec target-identity
// @ac AC-04
func TestCLIRecoverTokenResumesAnUnfinishedRestoration(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-04")
	ctx := context.Background()
	dbPath, path, id := resumableFixture(t, nil)
	var err error
	stderr := captureStderr(t, func() {
		err = runRecover(ctx, dbPath, []string{"--host", "fixture.invalid", "--user", "fixture", "--quiet"})
	})
	if err == nil || !strings.Contains(stderr, "target_unverified "+id.String()) {
		t.Fatalf("the legacy restoration was not refused on identity: %v\n%s", err, stderr)
	}
	if strings.Contains(err.Error(), "cannot be decoded") || strings.Contains(stderr, "restore by hand") {
		t.Fatalf("an identity refusal is routed to restoring by hand: %v\n%s", err, stderr)
	}
	if b, _ := os.ReadFile(path); string(b) != "changed\n" {
		t.Fatalf("the refused restoration changed the target: %q", b)
	}
	prefix := "kensa --db " + shellWord(dbPath) + " recover --host fixture.invalid --user fixture --txn " + id.String() + " --accept-target "
	at := strings.Index(stderr, prefix)
	if at < 0 {
		t.Fatalf("the refusal does not print %q:\n%s", prefix, stderr)
	}
	token := strings.Fields(stderr[at+len(prefix):])[0]
	if err := runRecover(ctx, dbPath, []string{"--host", "fixture.invalid", "--user", "fixture", "--txn", id.String(), "--accept-target", token, "--quiet"}); err != nil {
		t.Fatalf("the printed command did not resume the restoration: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "before\n" {
		t.Fatalf("the accepted restoration did not restore: %q", b)
	}
}

// @spec target-identity
// @ac AC-16
func TestCLIBulkRecoverRecoversMatchingAndExitsNonzero(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-16")
	ctx := context.Background()
	// The refused entry is the older one: entries on one host restore
	// newest first, and an older entry never holds back a newer one.
	dbPath, paths, ids, _ := interruptedFixture(t, []*api.TargetIdentity{otherMachine(), cliFixtureIdentity()}, false)
	var err error
	stderr := captureStderr(t, func() {
		err = runRecover(ctx, dbPath, []string{"--host", "fixture.invalid", "--user", "fixture", "--quiet"})
	})
	if err == nil || !strings.Contains(err.Error(), "refused 1 interrupted transaction") {
		t.Fatalf("bulk recover with a refused entry: %v\n%s", err, stderr)
	}
	for _, want := range []string{"target_mismatch " + ids[0].String(), "recorded: " + describeIdentity(otherMachine()), "observed: " + describeIdentity(cliFixtureIdentity()), "no override is available for this finding"} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("the refusal lacks %q:\n%s", want, stderr)
		}
	}
	if b, _ := os.ReadFile(paths[1]); string(b) != "before-1\n" {
		t.Fatalf("matching entry not recovered: %q", b)
	}
	if b, _ := os.ReadFile(paths[0]); string(b) != "changed-0\n" {
		t.Fatalf("refused entry's target changed: %q", b)
	}
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	open, _ := s.LoadOpenJournalEntries(ctx)
	if len(open) != 1 || open[0].TxnID != ids[0] {
		t.Fatalf("open entries %+v, want only the refused one", open)
	}
}

// An acknowledgment on a machine the identity check tells apart from the
// recorded one records a gate clearance for that machine, says so, and
// runs nothing on it but the identity probe.
//
// @spec target-identity
// @ac AC-22
func TestCLIRecoverAcknowledgmentOnRefusedTargetPrintsClearedGate(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	ctx := context.Background()
	dbPath, paths, ids, log := interruptedFixture(t, []*api.TargetIdentity{cliFixtureIdentity()}, true)
	// The name now reaches a replacement machine.
	installShim(t, filepath.Dir(dbPath), recordingShim(cliProbeCaseAs(replacementMachine()), log))
	var err error
	stderr := captureStderr(t, func() {
		err = runRecover(ctx, dbPath, []string{"--host", "fixture.invalid", "--user", "fixture", "--txn", ids[0].String(), "--acknowledge-quiescence"})
	})
	if err == nil || strings.Contains(err.Error(), "cannot be decoded") {
		t.Fatalf("the clearance is reported as %v", err)
	}
	for _, want := range []string{
		"gate clearance recorded for " + ids[0].String() + " for the connected machine; nothing was restored",
		"target_mismatch " + ids[0].String(),
		"recorded a gate clearance for this machine",
		"nothing was canceled, restored or resolved for it",
		"no override is available for this finding",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("output lacks %q:\n%s", want, stderr)
		}
	}
	if strings.Contains(stderr, "operator quiescence acknowledgment recorded") {
		t.Fatalf("a clearance is reported as an acknowledgment:\n%s", stderr)
	}
	expectFiles(t, paths, "changed")
	noCommands(t, log)
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := s.LoadResolution(ctx, ids[0])
	if err != nil || m == nil || !m.QuiescenceUnknown || len(m.DeadmanLegs) != 1 {
		t.Fatalf("the clearance changed the transaction's flags or legs: %+v %v", m, err)
	}
}

// A report's identity refusals print their own command, and with an
// acknowledgment the command repeats it; a report whose only refusals are
// identity refusals is not routed to restoring by hand.
//
// @spec target-identity
// @ac AC-07
func TestRecoverReportPrintsIdentityRefusals(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-07")
	id, cleared := uuid.New(), uuid.New()
	tie := &api.TargetIdentityError{TransactionID: id, Class: api.TargetUnverified, Token: "kt1-abc", Reason: "no identity was recorded"}
	report := &engine.RecoveryReport{
		Refusals: []engine.RecoveryRefusal{
			{TransactionID: id, HostID: "h", RuleID: "r", Target: tie, Findings: []engine.RecoveryFinding{{Code: engine.FindingTargetUnverified, StepIndex: -1, Detail: tie.Reason}}},
		},
	}
	cc := commandContext{Host: api.HostConfig{Hostname: "h", User: "ops"}, DBPath: defaultDBPath}
	var out, errOut bytes.Buffer
	err := renderRecoverReportFor(&out, &errOut, report, cc)
	if err == nil || strings.Contains(err.Error(), "cannot be decoded") || !strings.Contains(err.Error(), "inspect the identity") {
		t.Fatalf("identity refusals reported as %v", err)
	}
	if want := "kensa recover --host h --user ops --txn " + id.String() + " --accept-target kt1-abc"; !strings.Contains(errOut.String(), want) {
		t.Fatalf("no %q in:\n%s", want, errOut.String())
	}
	// The acknowledgment is repeated only for an entry it applies to.
	errOut.Reset()
	_ = renderAcknowledgedReportFor(&out, &errOut, report, id, cc)
	if want := "kensa recover --host h --user ops --txn " + id.String() + " --accept-target kt1-abc"; !strings.Contains(errOut.String(), want) || strings.Contains(errOut.String(), "--acknowledge-quiescence --accept-target") {
		t.Fatalf("an unflagged entry's command must not repeat the acknowledgment; want %q in:\n%s", want, errOut.String())
	}
	errOut.Reset()
	report.Refusals[0].Acknowledgeable = true
	report.ClearedWithoutRestore = []uuid.UUID{cleared}
	_ = renderAcknowledgedReportFor(&out, &errOut, report, id, cc)
	if want := "kensa recover --host h --user ops --txn " + id.String() + " --acknowledge-quiescence --accept-target kt1-abc"; !strings.Contains(errOut.String(), want) {
		t.Fatalf("no %q in:\n%s", want, errOut.String())
	}
	if want := "gate clearance recorded for " + cleared.String() + " for the connected machine; nothing was restored"; !strings.Contains(errOut.String(), want) {
		t.Fatalf("no %q in:\n%s", want, errOut.String())
	}
	errOut.Reset()
	printLegLines(&errOut, &engine.RecoveryReport{LegsCanceled: []uuid.UUID{id}})
	if strings.Contains(errOut.String(), "does not check") || !strings.Contains(errOut.String(), "passed the target-identity check, or was accepted by --accept-target, before any leg was canceled") {
		t.Fatalf("leg line: %s", errOut.String())
	}
}

// @spec target-identity
// @ac AC-07
func TestTargetCommandRepeatsNonSecretFlags(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-07")
	id := uuid.New()
	cc := commandContext{DBPath: "/srv/kensa store.db", Host: api.HostConfig{Hostname: "h.example", Port: 2222, User: "ops", KeyPath: "/home/ops/.ssh/id key", Sudo: true, StrictHostKeys: true, Password: "pw-secret", SudoPassword: "sudo-secret"}}
	cmd := targetCommand("rollback", cc, id, "kt1-abc")
	want := "kensa --db '/srv/kensa store.db' rollback --host h.example --port 2222 --user ops --key '/home/ops/.ssh/id key' --sudo --strict-host-keys --txn " + id.String() + " --accept-target kt1-abc"
	if cmd != want {
		t.Fatalf("command\n %s\nwant\n %s", cmd, want)
	}
	var b strings.Builder
	printTargetRefusal(&b, &api.TargetIdentityError{TransactionID: id, Class: api.TargetUnverified, Token: "kt1-abc"}, "rollback", cc)
	if strings.Contains(b.String(), "secret") || !strings.Contains(b.String(), "passwords are not printed") {
		t.Fatalf("password handling:\n%s", b.String())
	}
	if got := targetCommand("recover", commandContext{DBPath: defaultDBPath, Host: api.HostConfig{Hostname: "h", Port: 22}}, id, "kt1-x"); got != "kensa recover --host h --txn "+id.String()+" --accept-target kt1-x" {
		t.Fatalf("defaults repeated: %s", got)
	}
	if got := shellWord("it's"); got != `'it'\''s'` {
		t.Fatalf("quote: %s", got)
	}
}

// installSplitRoute replaces the fixture's ssh so the agent's master, whose
// ControlPath carries the "agent" socket tag, reaches the machine agent while
// every other master reaches plain. Neither route runs anything but the
// identity probe: every other command is logged to that route's log and
// fails, and so is every scp, which only the agent's bootstrap uses.
func installSplitRoute(t *testing.T, dir string, plain, agent api.TargetIdentity) (plainLog, agentLog string) {
	t.Helper()
	plainLog, agentLog = filepath.Join(dir, "plain.log"), filepath.Join(dir, "agent.log")
	for _, p := range []string{plainLog, agentLog} {
		if strings.ContainsAny(p, "'\"$`\\") {
			panic("log path needs quoting: " + p)
		}
		_ = os.Remove(p)
	}
	body := "#!/bin/sh\n" + sshtest.MasterShell + "kensa_master \"$@\"\nfor arg do last=$arg; done\nkensa_unwrap\n" +
		"case \"$*\" in *'/m-agent '*)\n" + cliProbeCaseAs(agent) + "printf '%s\\n' \"$last\" >> '" + agentLog + "'; exit 97;;\nesac\n" +
		cliProbeCaseAs(plain) + "printf '%s\\n' \"$last\" >> '" + plainLog + "'\nexit 97\n"
	installShim(t, dir, body)
	if err := os.WriteFile(filepath.Join(dir, "scp"), []byte("#!/bin/sh\nprintf 'scp %s\\n' \"$*\" >> '"+agentLog+"'\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KENSA_NO_AGENT", "")
	return plainLog, agentLog
}

// agentStarted reports whether the agent's route received any command other
// than the identity probe: the agent bootstrap was reached.
func agentStarted(t *testing.T, log string) bool {
	t.Helper()
	b, err := os.ReadFile(log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return len(b) != 0
}

// In agent mode the agent's own connection resolves the host name again. When
// it reaches another machine than the one recover checked, recover refuses
// before the agent starts, names both machines, and changes nothing; when it
// reaches the same machine, the check passes and the run goes on to start
// the agent.
//
// @spec target-identity
// @ac AC-20
func TestCLIRecoverRefusesAnAgentConnectionToAnotherMachine(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-20")
	ctx := context.Background()
	dbPath, paths, ids, _ := interruptedFixture(t, []*api.TargetIdentity{cliFixtureIdentity()}, false)
	dir := filepath.Dir(dbPath)
	before := storeRows(t, dbPath)
	args := []string{"--host", "fixture.invalid", "--user", "fixture", "--quiet"}

	plainLog, agentLog := installSplitRoute(t, dir, engine.FakeTargetIdentity, replacementMachine())
	err := runRecover(ctx, dbPath, args)
	if err == nil || !strings.Contains(err.Error(), "different machine") || !strings.Contains(err.Error(), "nothing was restored and the agent was not started") {
		t.Fatalf("an agent connection to another machine was not refused: %v", err)
	}
	for _, id := range []*api.TargetIdentity{cliFixtureIdentity(), engine.FakeObservedIdentity(replacementMachine())} {
		if !strings.Contains(err.Error(), targetid.Describe(id)) {
			t.Fatalf("the refusal does not name %s: %v", targetid.Describe(id), err)
		}
	}
	if agentStarted(t, agentLog) {
		t.Fatal("the agent bootstrap ran on the other machine")
	}
	noCommands(t, plainLog)
	expectFiles(t, paths, "changed")
	if after := storeRows(t, dbPath); after != before {
		t.Fatalf("the refusal changed the store:\nbefore:\n%s\nafter:\n%s", before, after)
	}

	// Both connections reach the recorded machine: the check passes, and
	// the run reaches the agent bootstrap, which this stand-in fails.
	plainLog, agentLog = installSplitRoute(t, dir, engine.FakeTargetIdentity, engine.FakeTargetIdentity)
	err = runRecover(ctx, dbPath, args)
	if err == nil || strings.Contains(err.Error(), "different machine") || !strings.Contains(err.Error(), "agent mode:") {
		t.Fatalf("matched connections: %v", err)
	}
	if !agentStarted(t, agentLog) {
		t.Fatal("matched connections did not reach the agent bootstrap")
	}
	noCommands(t, plainLog)
	expectFiles(t, paths, "changed")
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if open, _ := s.LoadOpenJournalEntries(ctx); len(open) != 1 || open[0].TxnID != ids[0] {
		t.Fatalf("the entry is no longer open: %+v", open)
	}
}

// kensa rollback --txn checks the agent's own connection against the
// machine its precheck read, before the agent starts.
//
// @spec target-identity
// @ac AC-20
func TestCLIRollbackRefusesAnAgentConnectionToAnotherMachine(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-20")
	ctx := context.Background()
	dbPath, paths, ids, _ := committedFixture(t, []*api.TargetIdentity{cliFixtureIdentity()}, false)
	dir := filepath.Dir(dbPath)
	before := storeRows(t, dbPath)
	args := []string{"--txn", ids[0].String(), "--host", "fixture.invalid", "--user", "fixture", "--quiet"}

	plainLog, agentLog := installSplitRoute(t, dir, engine.FakeTargetIdentity, replacementMachine())
	err := runRollback(ctx, dbPath, args)
	if err == nil || !strings.Contains(err.Error(), "different machine") || !strings.Contains(err.Error(), "nothing was restored and the agent was not started") {
		t.Fatalf("an agent connection to another machine was not refused: %v", err)
	}
	for _, id := range []*api.TargetIdentity{cliFixtureIdentity(), engine.FakeObservedIdentity(replacementMachine())} {
		if !strings.Contains(err.Error(), targetid.Describe(id)) {
			t.Fatalf("the refusal does not name %s: %v", targetid.Describe(id), err)
		}
	}
	if agentStarted(t, agentLog) {
		t.Fatal("the agent bootstrap ran on the other machine")
	}
	noCommands(t, plainLog)
	expectFiles(t, paths, "changed")
	if st := statuses(t, dbPath, ids); st[0] != api.StatusCommitted {
		t.Fatalf("the refusal changed the record's status: %v", st)
	}
	if after := storeRows(t, dbPath); after != before {
		t.Fatalf("the refusal changed the store:\nbefore:\n%s\nafter:\n%s", before, after)
	}

	plainLog, agentLog = installSplitRoute(t, dir, engine.FakeTargetIdentity, engine.FakeTargetIdentity)
	err = runRollback(ctx, dbPath, args)
	if err == nil || strings.Contains(err.Error(), "different machine") || !strings.Contains(err.Error(), "agent mode:") {
		t.Fatalf("matched connections: %v", err)
	}
	if !agentStarted(t, agentLog) {
		t.Fatal("matched connections did not reach the agent bootstrap")
	}
	noCommands(t, plainLog)
	expectFiles(t, paths, "changed")
	if st := statuses(t, dbPath, ids); st[0] != api.StatusCommitted {
		t.Fatalf("the record's status changed: %v", st)
	}
}
