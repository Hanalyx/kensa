package engine_test

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/internal/targetid"
)

// The fake target reports host keys it could not read the way a real probe
// does, so fixtures built on it reach the unreadable-keys paths.
//
// @spec target-identity
// @ac AC-22
func TestFakeProbeReportsUnreadableHostKeys(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	id := engine.FakeTargetIdentity
	id.HostKeysSHA256, id.HostKeysUnreadable = "", true
	got := engine.FakeObservedIdentity(id)
	if got == nil || !got.HostKeysUnreadable || got.HostKeysSHA256 != "" || got.MachineID != id.MachineID {
		t.Fatalf("fake observation: %+v", got)
	}
	rec := engine.FakeObservedIdentity(engine.FakeTargetIdentity)
	if rec == nil || rec.HostKeysUnreadable || rec.HostKeysSHA256 == "" {
		t.Fatalf("fake complete read: %+v", rec)
	}
}

// machine is a target reached through a real local sh. Every absolute path
// under /etc/, /var/lib/ and /srv/ is rebased under root, so two machines can
// share one hostname and the same file paths while staying separate. The
// target-identity probe scripts run unmodified against that tree.
type machine struct {
	root string
	mu   sync.Mutex
	runs []string
}

const fixtureFile = "/srv/fixture/x"

// newMachine builds a target with the given fixture content. Like containers
// from one image, every machine shares the same machine-id and host keys.
func newMachine(t *testing.T, content string) *machine {
	t.Helper()
	m := &machine{root: t.TempDir()}
	for _, d := range []string{"etc/ssh", "var/lib", "srv/fixture"} {
		if err := os.MkdirAll(filepath.Join(m.root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	m.write(t, "/etc/machine-id", "d3b07384d113edec49eaa6238ad5ff00\n")
	m.write(t, "/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 root@buildkitsandbox\n")
	m.write(t, fixtureFile, content)
	return m
}

func (m *machine) path(p string) string { return filepath.Join(m.root, p) }

func (m *machine) write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(m.path(p), []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (m *machine) read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(m.path(p))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "<absent>"
		}
		t.Fatal(err)
	}
	return string(b)
}

func (m *machine) rebase(cmd string) string {
	for _, p := range []string{"/etc/", "/var/lib/", "/srv/"} {
		cmd = strings.ReplaceAll(cmd, p, m.root+p)
	}
	return cmd
}

func (m *machine) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	m.mu.Lock()
	m.runs = append(m.runs, cmd)
	m.mu.Unlock()
	c := exec.CommandContext(ctx, "/bin/sh", "-c", m.rebase(cmd))
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return nil, err
		}
		code = ee.ExitCode()
	}
	return &api.CommandResult{ExitCode: code, Stdout: strings.TrimSuffix(out.String(), "\n"), Stderr: errb.String()}, nil
}
func (*machine) Put(context.Context, string, string, fs.FileMode) error {
	return errors.New("unexpected fixture Put")
}
func (*machine) Get(context.Context, string, string) error {
	return errors.New("unexpected fixture Get")
}
func (*machine) ControlChannelSensitive() bool { return false }
func (*machine) Close() error                  { return nil }

func (m *machine) hostRuns() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, r := range m.runs {
		if !strings.Contains(r, targetid.ProbeTag) {
			out = append(out, r)
		}
	}
	return out
}

func identityTxn(host string) *api.Transaction {
	return &api.Transaction{
		ID: uuid.New(), RuleID: "target-identity-fixture", HostID: host, Transactional: true,
		Steps: []api.Step{{Index: 0, Mechanism: "file_content", Params: api.Params{"path": fixtureFile, "content": "changed\n", "mode": "0644"}}},
	}
}

type identityFixture struct {
	sqlite *store.SQLite
	store  *interruptStore
	engine *engine.Engine
}

// interruptStore loses the terminal commit once, as a crash after apply
// would: the host is changed and the journal entry stays open.
type interruptStore struct {
	*store.SQLite
	mu        sync.Mutex
	interrupt bool
}

func (s *interruptStore) PersistOutcome(ctx context.Context, r *api.TransactionResult, m store.Resolution) error {
	s.mu.Lock()
	cut := s.interrupt
	s.interrupt = false
	s.mu.Unlock()
	if cut {
		return errors.New("fixture: controller died before the terminal commit")
	}
	return s.SQLite.PersistOutcome(ctx, r, m)
}

func newIdentityFixture(t *testing.T) *identityFixture {
	t.Helper()
	s, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	r := handler.NewRegistry()
	r.Register(filecontent.New())
	is := &interruptStore{SQLite: s}
	return &identityFixture{sqlite: s, store: is, engine: engine.New(engine.WithStore(is), engine.WithRegistry(r))}
}

func (f *identityFixture) remediate(t *testing.T, m *machine, host string) *api.TransactionRecord {
	t.Helper()
	txn := identityTxn(host)
	res, err := f.engine.Run(context.Background(), m, txn, false)
	if err != nil || res.Status != api.StatusCommitted {
		t.Fatalf("remediate: %+v %v", res, err)
	}
	rec, err := f.sqlite.Get(context.Background(), txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// remediateInterrupted changes m and leaves the transaction's journal entry
// open, as the observed killed remediation did.
func (f *identityFixture) remediateInterrupted(t *testing.T, m *machine, host string) uuid.UUID {
	t.Helper()
	f.store.interrupt = true
	txn := identityTxn(host)
	if _, err := f.engine.Run(context.Background(), m, txn, false); err != nil {
		t.Fatal(err)
	}
	if got := m.read(t, fixtureFile); got != "changed\n" {
		t.Fatalf("fixture apply did not change the target: %q", got)
	}
	entry, err := f.sqlite.LoadJournalEntry(context.Background(), txn.ID)
	if err != nil {
		t.Fatalf("interrupted entry not open: %v", err)
	}
	if entry.TargetIdentity == nil || entry.TargetIdentity.InstanceID != strings.TrimSpace(m.read(t, targetid.MarkerPath)) {
		t.Fatalf("PREPARE did not record the target's instance marker: %+v", entry.TargetIdentity)
	}
	return txn.ID
}

func (f *identityFixture) assertOpen(t *testing.T, id uuid.UUID) {
	t.Helper()
	open, err := f.sqlite.LoadOpenJournalEntries(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range open {
		if e.TxnID == id {
			if _, err := f.sqlite.Get(context.Background(), id); err == nil {
				t.Fatal("refused entry gained a terminal row")
			}
			return
		}
	}
	t.Fatal("refused entry is no longer open")
}

func targetRefusal(t *testing.T, report *engine.RecoveryReport, id uuid.UUID) *api.TargetIdentityError {
	t.Helper()
	for _, r := range report.Refusals {
		if r.TransactionID == id {
			if r.Target == nil {
				t.Fatalf("refusal for %s carries no target identity error: %+v", id, r)
			}
			return r.Target
		}
	}
	t.Fatalf("no refusal for %s: %+v", id, report)
	return nil
}

func checked(t *testing.T, e *engine.Engine) api.TargetCheckedRollbacker {
	t.Helper()
	var x any = e
	c, ok := x.(api.TargetCheckedRollbacker)
	if !ok {
		t.Fatal("engine does not implement api.TargetCheckedRollbacker")
	}
	return c
}

// @spec target-identity
// @ac AC-03
func TestTargetIdentity_AC03_CheckedRollbackRefusesOtherMachine(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-03")
	f := newIdentityFixture(t)
	a, b := newMachine(t, "a-before\n"), newMachine(t, "b-state\n")
	rec := f.remediate(t, a, "127.0.0.1")
	if rec.TargetIdentity == nil {
		t.Fatal("committed record carries no identity")
	}
	_, err := checked(t, f.engine).RollbackTransactionChecked(context.Background(), b, rec, api.RollbackTargetOptions{})
	var tie *api.TargetIdentityError
	if !errors.Is(err, api.ErrTargetMismatch) || !errors.As(err, &tie) || tie.Token != "" {
		t.Fatalf("rollback against B: %v", err)
	}
	if got := b.read(t, fixtureFile); got != "b-state\n" || len(b.hostRuns()) != 0 {
		t.Fatalf("B touched: %q %q", got, b.hostRuns())
	}
	if got := b.read(t, targetid.MarkerPath); got != "<absent>" {
		t.Fatalf("the compensation probe created a marker on B: %q", got)
	}
	after, _ := f.sqlite.Get(context.Background(), rec.ID)
	if after.Status != api.StatusCommitted {
		t.Fatalf("record changed by a refused rollback: %s", after.Status)
	}
	res, err := checked(t, f.engine).RollbackTransactionChecked(context.Background(), a, rec, api.RollbackTargetOptions{})
	if err != nil || !res.Success || a.read(t, fixtureFile) != "a-before\n" {
		t.Fatalf("rollback against A: %+v %v %q", res, err, a.read(t, fixtureFile))
	}
}

// @spec target-identity
// @ac AC-10
func TestTargetIdentity_AC10_CannotHoldProceedsAndRollbackNeedsToken(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-10")
	if os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop root")
	}
	f := newIdentityFixture(t)
	a := newMachine(t, "a-before\n")
	if err := os.Chmod(a.path("/var/lib"), 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(a.path("/var/lib"), 0o755) })
	rec := f.remediate(t, a, "127.0.0.1")
	if rec.TargetIdentity != nil {
		t.Fatalf("identity recorded on a target that cannot hold one: %+v", rec.TargetIdentity)
	}
	c := checked(t, f.engine)
	_, err := c.RollbackTransactionChecked(context.Background(), a, rec, api.RollbackTargetOptions{})
	var tie *api.TargetIdentityError
	if !errors.As(err, &tie) || tie.Class != api.TargetUnverified || tie.Token == "" {
		t.Fatalf("rollback without identity: %v", err)
	}
	if got := a.read(t, fixtureFile); got != "changed\n" {
		t.Fatalf("a refused rollback changed the target: %q", got)
	}
	if res, err := c.RollbackTransactionChecked(context.Background(), a, rec, api.RollbackTargetOptions{AcceptTarget: tie.Token}); err != nil || !res.Success {
		t.Fatalf("accepted rollback: %+v %v", res, err)
	}
	if got := a.read(t, fixtureFile); got != "a-before\n" {
		t.Fatalf("not restored: %q", got)
	}
}

// identityBlockingHandler holds Run inside Apply until released, so the host lock
// stays held.
type identityBlockingHandler struct {
	*engine.FakeHandler
	entered chan struct{}
	release chan struct{}
}

func (h *identityBlockingHandler) Apply(ctx context.Context, t api.Transport, p api.Params, pre *api.PreState) (*api.StepResult, error) {
	close(h.entered)
	<-h.release
	return h.FakeHandler.Apply(ctx, t, p, pre)
}

// @spec target-identity
// @ac AC-19
func TestTargetIdentity_AC19_RollbackLockWaitHonorsContext(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-19")
	s, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := &identityBlockingHandler{FakeHandler: &engine.FakeHandler{HandlerName: "blocker", IsCapturable: true}, entered: make(chan struct{}), release: make(chan struct{})}
	e := durabilityEngine(t, s, nil, h)
	busy := engine.NewFakeTransport()
	done := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(h.release) }) })
	go func() {
		defer close(done)
		_, _ = e.Run(context.Background(), busy, &api.Transaction{ID: uuid.New(), RuleID: "r", HostID: "locked-host", Transactional: true, Steps: []api.Step{{Index: 0, Mechanism: "blocker"}}}, false)
	}()
	<-h.entered
	rb := engine.NewFakeTransport()
	rec := &api.TransactionRecord{ID: uuid.New(), HostID: "locked-host", Status: api.StatusCommitted, TargetIdentity: engine.FakeObservedIdentity(engine.FakeTargetIdentity)}
	// Each call gets its own fresh deadline, so a call that never waits for
	// the lock cannot borrow an earlier call's expired context.
	for name, call := range map[string]func(context.Context) error{
		"checked": func(ctx context.Context) error {
			_, err := checked(t, e).RollbackTransactionChecked(ctx, rb, rec, api.RollbackTargetOptions{})
			return err
		},
		"unchecked": func(ctx context.Context) error { _, err := e.RollbackTransaction(ctx, rb, rec); return err },
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		start := time.Now()
		got := make(chan error, 1)
		go func() { got <- call(ctx) }()
		var err error
		select {
		case err = <-got:
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatalf("%s: rollback still waiting 5s after its 50ms context ended", name)
		}
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) < 40*time.Millisecond {
			t.Fatalf("%s: rollback returned %v after %v, want the context error after waiting for the lock", name, err, time.Since(start))
		}
	}
	if len(rb.Runs) != 0 || len(rb.ProbeRuns) != 0 {
		t.Fatalf("host work before the lock: %q %q", rb.Runs, rb.ProbeRuns)
	}
	releaseOnce.Do(func() { close(h.release) })
	<-done
}

// @spec target-identity
// @ac AC-09
func TestTargetIdentity_AC09_UnknownPrepareProbeRefusesBeforeJournal(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-09")
	cases := map[string]func(*engine.FakeTransport){
		"transport error": func(f *engine.FakeTransport) { f.IdentityErr = errors.New("connection reset") },
		"exit -1":         func(f *engine.FakeTransport) { f.IdentityResult = &api.CommandResult{ExitCode: -1} },
		"exit 255":        func(f *engine.FakeTransport) { f.IdentityResult = &api.CommandResult{ExitCode: 255} },
	}
	for name, program := range cases {
		t.Run(name, func(t *testing.T) {
			s, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "s.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			h := &engine.FakeHandler{HandlerName: "fake_ok", IsCapturable: true}
			e := durabilityEngine(t, s, nil, h)
			tr := engine.NewFakeTransport()
			program(tr)
			txn := &api.Transaction{ID: uuid.New(), RuleID: "r", HostID: "h", Transactional: true, Steps: []api.Step{{Index: 0, Mechanism: "fake_ok"}}}
			res, err := e.Run(context.Background(), tr, txn, false)
			if err != nil {
				t.Fatal(err)
			}
			if res.Status != api.StatusErrored {
				t.Fatalf("status %s, want errored", res.Status)
			}
			if h.ApplyCalls != 0 {
				t.Fatalf("Apply dispatched %d times after an unknown probe", h.ApplyCalls)
			}
			if _, err := s.LoadJournalEntry(context.Background(), txn.ID); err == nil {
				if entries, _ := s.LoadOpenJournalEntries(context.Background()); len(entries) != 0 {
					t.Fatalf("journal row written after an unknown probe: %+v", entries)
				}
			}
			if pre, _ := s.LoadPreStates(context.Background(), txn.ID); len(pre) != 0 {
				t.Fatalf("pre-states written after an unknown probe: %+v", pre)
			}
		})
	}
}

// failPrepare stands in for a controller that dies after the PREPARE probe
// and before the journal commit: nothing reaches the store.
type failPrepare struct{ *store.SQLite }

func (failPrepare) PrepareTransaction(context.Context, api.JournalEntry, []api.PreState) error {
	return errors.New("fixture: controller died before the journal commit")
}

func (failPrepare) PrepareAdmitted(context.Context, api.JournalEntry, []api.PreState, []string) error {
	return errors.New("fixture: controller died before the journal commit")
}

// @spec target-identity
// @ac AC-12
func TestTargetIdentity_AC12_CutAfterProbeLeavesOnlyMarker(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-12")
	s, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r := handler.NewRegistry()
	r.Register(filecontent.New())
	e := engine.New(engine.WithStore(failPrepare{s}), engine.WithRegistry(r))
	a := newMachine(t, "a-before\n")
	txn := identityTxn("h")
	if _, err := e.Run(context.Background(), a, txn, false); err != nil {
		t.Fatal(err)
	}
	if got := a.read(t, fixtureFile); got != "a-before\n" {
		t.Fatalf("host mutated: %q", got)
	}
	if got := a.read(t, targetid.MarkerPath); got == "<absent>" {
		t.Fatal("the PREPARE probe did not run before the journal commit")
	}
	entries, _ := os.ReadDir(a.path("/var/lib/kensa"))
	if len(entries) != 1 {
		t.Fatalf("more than the marker left on the host: %v", entries)
	}
	if open, _ := s.LoadOpenJournalEntries(context.Background()); len(open) != 0 {
		t.Fatalf("store row after the cut: %+v", open)
	}
}

// @spec target-identity
// @ac AC-24
func TestTargetIdentity_AC24_PrepareWithoutIdentityProceeds(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-24")
	for name, res := range map[string]*api.CommandResult{
		"exit 127":     {ExitCode: 127},
		"exit 0 empty": {},
		"no end line":  {Stdout: "instance_id=" + uuid.NewString() + "\nmachine_id=m"},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "s.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			h := &engine.FakeHandler{HandlerName: "fake_ok", IsCapturable: true}
			e := durabilityEngine(t, s, nil, h)
			tr := engine.NewFakeTransport()
			tr.IdentityResult = res
			txn := &api.Transaction{ID: uuid.New(), RuleID: "r", HostID: "h", Transactional: true, Steps: []api.Step{{Index: 0, Mechanism: "fake_ok"}}}
			out, err := e.Run(context.Background(), tr, txn, false)
			if err != nil || out.Status != api.StatusCommitted {
				t.Fatalf("a target without identity was refused: %+v %v", out, err)
			}
			rec, err := s.Get(context.Background(), txn.ID)
			if err != nil || rec.TargetIdentity != nil {
				t.Fatalf("identity recorded from a non-identity result: %+v %v", rec, err)
			}
		})
	}
}

// admittedDuringProbe admits another transaction on the same host while
// this transaction's PREPARE probe runs, as a second process could between
// the admission read and PREPARE.
type admittedDuringProbe struct {
	*machine
	store *store.SQLite
	other uuid.UUID
	once  sync.Once
}

func (a *admittedDuringProbe) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if strings.Contains(cmd, targetid.ProbeTag) {
		var err error
		a.once.Do(func() {
			err = a.store.PrepareTransaction(ctx, api.JournalEntry{TxnID: a.other, HostID: "h", RuleID: "other", Transactional: true, Phase: "prepared", Cursor: -1, CreatedAt: time.Now().UTC()}, nil)
		})
		if err != nil {
			return nil, err
		}
	}
	return a.machine.Run(ctx, cmd)
}

// The admission check inside PREPARE runs after the PREPARE probe, which may
// have created the instance marker. Its refusal says so and does not claim
// that nothing was changed.
//
// @spec target-identity
// @ac AC-12
func TestTargetIdentity_AdmissionRefusedAfterTheProbeNamesTheMarker(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-12")
	s, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r := handler.NewRegistry()
	r.Register(filecontent.New())
	e := engine.New(engine.WithStore(s), engine.WithRegistry(r))
	m := &admittedDuringProbe{machine: newMachine(t, "a-before\n"), store: s, other: uuid.New()}
	txn := identityTxn("h")
	res, err := e.Run(context.Background(), m, txn, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != api.StatusErrored {
		t.Fatalf("status %s, want errored", res.Status)
	}
	if got := m.read(t, fixtureFile); got != "a-before\n" {
		t.Fatalf("host mutated: %q", got)
	}
	if got := m.read(t, targetid.MarkerPath); got == "<absent>" {
		t.Fatal("the PREPARE probe did not run before the admission check inside PREPARE")
	}
	if res.Error == nil {
		t.Fatal("errored result carries no error")
	}
	msg := res.Error.Error()
	if !strings.Contains(msg, m.other.String()) {
		t.Fatalf("refusal does not name the transaction admitted first: %q", msg)
	}
	if strings.Contains(msg, "nothing was changed") {
		t.Fatalf("refusal after the probe claims nothing was changed: %q", msg)
	}
	if !strings.Contains(msg, targetid.MarkerPath) {
		t.Fatalf("refusal after the probe does not name the instance marker: %q", msg)
	}
	open, err := s.LoadOpenJournalEntries(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range open {
		if o.TxnID == txn.ID {
			t.Fatal("refused transaction wrote a journal entry")
		}
	}
}

// @spec target-identity
// @ac AC-01
// @ac AC-02
// @ac AC-23
func TestTargetIdentity_AC01_AC02_RecoveryRefusesOtherMachineAndRestoresOwn(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-01\n// @ac AC-02")
	f := newIdentityFixture(t)
	a, b := newMachine(t, "a-before\n"), newMachine(t, "b-state\n")
	id := f.remediateInterrupted(t, a, "127.0.0.1")

	report, err := f.engine.RecoverReport(context.Background(), b, "127.0.0.1")
	if err != nil {
		t.Fatalf("recover against B: %v", err)
	}
	if len(report.Results) != 0 {
		t.Fatalf("recovery recorded a result against the wrong machine: %+v", report.Results)
	}
	tie := targetRefusal(t, report, id)
	if tie.Class != api.TargetMismatch || tie.Token != "" {
		t.Fatalf("refusal %s token %q, want target_mismatch with no token", tie.Class, tie.Token)
	}
	// The replaced-machine limit is stated, and no nonexistent command is
	// suggested (target-identity AC-23).
	if !strings.Contains(tie.Reason, "stays open") || !strings.Contains(tie.Reason, "exits nonzero while it remains") || !strings.Contains(tie.Reason, "no command that restores it on another machine or resolves it without restoring") || strings.Contains(tie.Reason, "--abandon") {
		t.Fatalf("refusal does not state the limit: %q", tie.Reason)
	}
	if got := b.read(t, fixtureFile); got != "b-state\n" {
		t.Fatalf("B was overwritten: %q", got)
	}
	if got := b.read(t, targetid.MarkerPath); got != "<absent>" {
		t.Fatalf("the compensation probe created a marker on B: %q", got)
	}
	if runs := b.hostRuns(); len(runs) != 0 {
		t.Fatalf("host commands reached B before the refusal: %q", runs)
	}
	f.assertOpen(t, id)

	report, err = f.engine.RecoverReport(context.Background(), a, "127.0.0.1")
	if err != nil || len(report.Results) != 1 || report.Results[0].Status != api.StatusRecovered {
		t.Fatalf("recover against A: %+v %v", report, err)
	}
	if got := a.read(t, fixtureFile); got != "a-before\n" {
		t.Fatalf("A not restored byte for byte: %q", got)
	}
	rec, err := f.sqlite.Get(context.Background(), id)
	if err != nil || rec.TargetIdentity == nil || rec.TargetIdentity.InstanceID != strings.TrimSpace(a.read(t, targetid.MarkerPath)) {
		t.Fatalf("recovered record lacks the recorded identity: %+v %v", rec, err)
	}
	// Reached only when every assertion above held.
	t.Run("target-identity/AC-02", func(*testing.T) {})
	t.Run("target-identity/AC-23", func(*testing.T) {})
}

// @spec target-identity
// @ac AC-04
// @ac AC-05
func TestTargetIdentity_AC04_AC05_LegacyEntryNeedsBoundToken(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-04\n// @ac AC-05")
	f := newIdentityFixture(t)
	a := newMachine(t, "a-before\n")
	rec := f.remediate(t, a, "127.0.0.1")
	other := f.remediate(t, a, "127.0.0.1")
	legacy := *rec
	legacy.TargetIdentity = nil
	c := checked(t, f.engine)
	_, err := c.RollbackTransactionChecked(context.Background(), a, &legacy, api.RollbackTargetOptions{})
	var tie *api.TargetIdentityError
	if !errors.Is(err, api.ErrTargetUnverified) || !errors.As(err, &tie) || tie.Token == "" {
		t.Fatalf("legacy rollback: %v", err)
	}
	// A token for another transaction does not transfer.
	otherLegacy := *other
	otherLegacy.TargetIdentity = nil
	if _, err := c.RollbackTransactionChecked(context.Background(), a, &otherLegacy, api.RollbackTargetOptions{AcceptTarget: tie.Token}); !errors.Is(err, api.ErrTargetUnverified) {
		t.Fatalf("token accepted for another transaction: %v", err)
	}
	if got := a.read(t, fixtureFile); got != "changed\n" {
		t.Fatalf("refused rollback changed A: %q", got)
	}
	res, err := c.RollbackTransactionChecked(context.Background(), a, &legacy, api.RollbackTargetOptions{AcceptTarget: tie.Token})
	if err != nil || !res.Success {
		t.Fatalf("accepted legacy rollback: %+v %v", res, err)
	}
}

// @spec target-identity
// @ac AC-05
// @ac AC-07
func TestTargetIdentity_AC07_RotatedHostKeysTokenBindsObservation(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-05\n// @ac AC-07")
	f := newIdentityFixture(t)
	a := newMachine(t, "a-before\n")
	rec := f.remediate(t, a, "127.0.0.1")
	a.write(t, "/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519 AAAArotated root@a\n")
	c := checked(t, f.engine)
	_, err := c.RollbackTransactionChecked(context.Background(), a, rec, api.RollbackTargetOptions{})
	var tie *api.TargetIdentityError
	if !errors.As(err, &tie) || tie.Class != api.TargetMismatch || tie.Token == "" {
		t.Fatalf("rotated keys: %v", err)
	}
	// The target changes again after the refusal: the old token no longer binds.
	a.write(t, "/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519 AAAArotatedagain root@a\n")
	if _, err := c.RollbackTransactionChecked(context.Background(), a, rec, api.RollbackTargetOptions{AcceptTarget: tie.Token}); !errors.Is(err, api.ErrTargetMismatch) {
		t.Fatalf("stale token accepted: %v", err)
	}
	if got := a.read(t, fixtureFile); got != "changed\n" {
		t.Fatalf("refused rollback changed A: %q", got)
	}
	_, err = c.RollbackTransactionChecked(context.Background(), a, rec, api.RollbackTargetOptions{})
	if !errors.As(err, &tie) {
		t.Fatal(err)
	}
	if res, err := c.RollbackTransactionChecked(context.Background(), a, rec, api.RollbackTargetOptions{AcceptTarget: tie.Token}); err != nil || !res.Success {
		t.Fatalf("current token refused: %+v %v", res, err)
	}
	t.Run("target-identity/AC-07", func(*testing.T) {})
}

// @spec target-identity
// @ac AC-06
func TestTargetIdentity_AC06_InstanceMarkerGoneIsNotOverridable(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-06")
	f := newIdentityFixture(t)
	a := newMachine(t, "a-before\n")
	rec := f.remediate(t, a, "127.0.0.1")
	// An already-absent marker is the condition under test, not a setup
	// failure: a build that never wrote one must fail on the refusal below.
	if err := os.Remove(a.path(targetid.MarkerPath)); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	_, err := checked(t, f.engine).RollbackTransactionChecked(context.Background(), a, rec, api.RollbackTargetOptions{AcceptTarget: "kt1-00000000000000000000000000000000"})
	var tie *api.TargetIdentityError
	if !errors.As(err, &tie) || tie.Class != api.TargetMismatch || tie.Token != "" || !strings.Contains(tie.Reason, "recorded instance marker "+targetid.MarkerPath+" is absent on this target") {
		t.Fatalf("absent marker: %v", err)
	}
	if got := a.read(t, targetid.MarkerPath); got != "<absent>" {
		t.Fatalf("compensation probe recreated the marker: %q", got)
	}
}

// @spec target-identity
// @ac AC-08
func TestTargetIdentity_AC08_UnreadableMachineIDIsUnverifiedWithGuidance(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-08")
	f := newIdentityFixture(t)
	a := newMachine(t, "a-before\n")
	rec := f.remediate(t, a, "127.0.0.1")
	if err := os.Remove(a.path("/etc/machine-id")); err != nil {
		t.Fatal(err)
	}
	_, err := checked(t, f.engine).RollbackTransactionChecked(context.Background(), a, rec, api.RollbackTargetOptions{})
	var tie *api.TargetIdentityError
	if !errors.As(err, &tie) || tie.Class != api.TargetUnverified || tie.Token == "" ||
		!strings.Contains(tie.Reason, "/etc/machine-id permissions") || !strings.Contains(tie.Reason, "template") {
		t.Fatalf("unreadable machine-id: %v", err)
	}
}

// @spec target-identity
// @ac AC-14
func TestTargetIdentity_AC14_TokenDoesNotClearQuiescence(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-14")
	f := newIdentityFixture(t)
	a := newMachine(t, "a-before\n")
	id := f.remediateInterrupted(t, a, "127.0.0.1")
	if err := f.sqlite.MarkQuiescenceUnknown(context.Background(), id, store.Resolution{QuiescenceUnknown: true, WorkQuiescenceUnknown: true}); err != nil {
		t.Fatal(err)
	}
	// Make identity unverified so a token is on offer, then present it
	// without acknowledging quiescence.
	if err := os.Remove(a.path("/etc/machine-id")); err != nil {
		t.Fatal(err)
	}
	report, err := f.engine.RecoverSelected(context.Background(), a, "127.0.0.1", id, engine.RecoverOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tie := targetRefusal(t, report, id)
	report, err = f.engine.RecoverSelected(context.Background(), a, "127.0.0.1", id, engine.RecoverOptions{AcceptTarget: tie.Token})
	if err == nil && len(report.Results) != 0 {
		t.Fatalf("token cleared quiescence: %+v", report)
	}
	if got := a.read(t, fixtureFile); got != "changed\n" {
		t.Fatalf("host restored without a quiescence acknowledgment: %q", got)
	}
	marker, err := f.sqlite.LoadResolution(context.Background(), id)
	if err != nil || marker == nil || !marker.QuiescenceUnknown {
		t.Fatalf("quiescence marker changed: %+v %v", marker, err)
	}
	f.assertOpen(t, id)
}

// @spec target-identity
// @ac AC-16
func TestTargetIdentity_AC16_BulkRecoveryRefusesOneRecoversOther(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-16")
	f := newIdentityFixture(t)
	a, b := newMachine(t, "a-before\n"), newMachine(t, "b-before\n")
	// One unfinished transaction per host name: the two entries carry their
	// own names, and one bulk run over every host meets both through A.
	onA := f.remediateInterrupted(t, a, "shared-a")
	onB := f.remediateInterrupted(t, b, "shared-b")
	report, err := f.engine.RecoverReport(context.Background(), a, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Results) != 1 || report.Results[0].TransactionID != onA {
		t.Fatalf("A's entry not recovered: %+v", report.Results)
	}
	if tie := targetRefusal(t, report, onB); tie.Class != api.TargetMismatch {
		t.Fatalf("B's entry: %s", tie.Class)
	}
	f.assertOpen(t, onB)
	if a.read(t, fixtureFile) != "a-before\n" || b.read(t, fixtureFile) != "changed\n" {
		t.Fatalf("wrong host state: A %q B %q", a.read(t, fixtureFile), b.read(t, fixtureFile))
	}
}

// otherFakeMachine is a fake target whose probe reports a different machine
// from the one fake transactions record.
func otherFakeMachine() *engine.FakeTransport {
	tr := engine.NewFakeTransport()
	other := engine.FakeTargetIdentity
	other.InstanceID = uuid.NewString()
	tr.Identity = &other
	return tr
}

// fakeIdentityEngine runs fake_ok transactions on an interruptible store.
func fakeIdentityEngine(t *testing.T) (*engine.Engine, *interruptStore) {
	t.Helper()
	s, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	r := handler.NewRegistry()
	r.Register(&engine.FakeHandler{HandlerName: "fake_ok", IsCapturable: true})
	is := &interruptStore{SQLite: s}
	return engine.New(engine.WithStore(is), engine.WithRegistry(r)), is
}

func fakeTxn() *api.Transaction {
	return &api.Transaction{ID: uuid.New(), RuleID: "r", HostID: "h", Transactional: true, Steps: []api.Step{{Index: 0, Mechanism: "fake_ok"}}}
}

// Recovery cancels an entry's recorded legs over the connection only after
// the connection is shown to reach the machine the entry changed. On
// another machine no command is sent and the legs stay recorded, so they
// are never reported gone from a machine that was not checked.
//
// @spec target-identity
// @ac AC-01
func TestTargetIdentity_RecoveryChecksTheTargetBeforeCancelingLegs(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-01")
	ctx := context.Background()
	e, is := fakeIdentityEngine(t)
	is.interrupt = true
	txn := fakeTxn()
	if _, err := e.Run(ctx, engine.NewFakeTransport(), txn, false); err != nil {
		t.Fatal(err)
	}
	legs := []store.DeadmanLeg{{Scheduler: "systemd-run", JobID: "kensa-rollback-" + txn.ID.String()}}
	if err := is.RecordDeadman(ctx, txn.ID, legs, time.Time{}); err != nil {
		t.Fatal(err)
	}
	b := otherFakeMachine()
	report, err := e.RecoverReport(ctx, b, "h")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Refusals) != 1 || report.Refusals[0].Target == nil || report.Refusals[0].Target.Class != api.TargetMismatch {
		t.Fatalf("recovery on another machine was not refused for identity: %+v", report)
	}
	if len(b.Runs) != 0 {
		t.Fatalf("commands reached the other machine before the identity refusal: %q", b.Runs)
	}
	marker, err := is.LoadResolution(ctx, txn.ID)
	if err != nil || marker == nil || len(marker.DeadmanLegs) != 1 {
		t.Fatalf("the recorded legs changed: %+v %v", marker, err)
	}
	if !strings.Contains(report.Refusals[0].Findings[0].Detail, "nothing was canceled, restored or recorded") {
		t.Fatalf("the refusal does not say what it left: %q", report.Refusals[0].Findings[0].Detail)
	}
}

// An acknowledgment of a finished transaction cancels its recorded legs over
// the connection, so it is checked too: on another machine nothing is sent,
// the legs stay recorded and the acknowledgment is not stored.
//
// @spec target-identity
// @ac AC-01
func TestTargetIdentity_AcknowledgmentWithLegsChecksTheTarget(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-01")
	ctx := context.Background()
	e, is := fakeIdentityEngine(t)
	is.interrupt = true
	txn := fakeTxn()
	if _, err := e.Run(ctx, engine.NewFakeTransport(), txn, false); err != nil {
		t.Fatal(err)
	}
	// The run's own outcome: finished, with its completion unknown and a
	// retained leg, as a run cut after apply records it.
	pres, err := is.LoadPreStates(ctx, txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	legs := []store.DeadmanLeg{{Scheduler: "systemd-run", JobID: "kensa-rollback-" + txn.ID.String()}}
	result := &api.TransactionResult{TransactionID: txn.ID, Status: api.StatusErrored, StartedAt: now, FinishedAt: now, PreStates: pres,
		Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: txn.ID, RuleID: txn.RuleID, HostID: txn.HostID,
			Decision: api.StatusErrored, StartedAt: now, FinishedAt: now, Signature: []byte{}}}
	if err := is.SQLite.PersistOutcome(ctx, result, store.Resolution{QuiescenceUnknown: true, WorkQuiescenceUnknown: true, DeadmanLegs: legs}); err != nil {
		t.Fatal(err)
	}
	if rec, err := is.Get(ctx, txn.ID); err != nil || rec.TargetIdentity == nil {
		t.Fatalf("the finished record carries no identity: %+v %v", rec, err)
	}
	b := otherFakeMachine()
	report, err := e.RecoverAcknowledged(ctx, b, "h", txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Refusals) != 1 || report.Refusals[0].Target == nil || len(report.Acknowledged) != 0 {
		t.Fatalf("the acknowledgment on another machine was not refused for identity: %+v", report)
	}
	if len(b.Runs) != 0 {
		t.Fatalf("commands reached the other machine before the identity refusal: %q", b.Runs)
	}
	marker, err := is.LoadResolution(ctx, txn.ID)
	if err != nil || marker == nil || !marker.QuiescenceUnknown || len(marker.DeadmanLegs) != 1 {
		t.Fatalf("the refused acknowledgment changed the safety record: %+v %v", marker, err)
	}
	if strings.Contains(report.Refusals[0].Findings[0].Detail, "interrupted entry stays open") {
		t.Fatalf("a finished transaction is described as an interrupted entry: %q", report.Refusals[0].Findings[0].Detail)
	}
}

// otherProbeAnswer answers the identity probe as another machine and runs
// every other command through the wrapped transport.
type otherProbeAnswer struct {
	api.Transport
	mu   sync.Mutex
	runs []string
}

func (o *otherProbeAnswer) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if strings.Contains(cmd, targetid.ProbeTag) {
		other := engine.FakeTargetIdentity
		other.InstanceID = "00000000-0000-4000-8000-000000000001"
		return engine.FakeProbeResult(cmd, &other), nil
	}
	o.mu.Lock()
	o.runs = append(o.runs, cmd)
	o.mu.Unlock()
	return o.Transport.Run(ctx, cmd)
}

// A restoration that did not finish resumes only on the machine it
// started on: resuming it is a restoration, so it is checked like one.
//
// @spec target-identity
// @ac AC-01
func TestTargetIdentity_ResumedRestorationChecksTheTarget(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-01")
	ctx := context.Background()
	f, _ := cutRecovery(t, engine.WithDeadman(&legsGone{}))
	before, err := os.ReadFile(f.files[0])
	if err != nil {
		t.Fatal(err)
	}
	// Default recovery meets the resumable entry first. A cut recovery
	// records its restoration gate as a leg, so the acknowledged resume
	// below is also checked for that reason; this one is checked only
	// because it resumes a restoration.
	other := &otherProbeAnswer{Transport: f.transport}
	report, err := f.engine.RecoverReport(ctx, other, f.txn.HostID)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Results) != 0 || len(report.Refusals) != 1 || report.Refusals[0].Target == nil || report.Refusals[0].Target.Class != api.TargetMismatch {
		t.Fatalf("default recovery of the resumable entry on another machine was not refused for identity: %+v", report)
	}
	report, err = f.engine.RecoverAcknowledged(ctx, other, f.txn.HostID, f.txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Results) != 0 || len(report.Refusals) != 1 || report.Refusals[0].Target == nil || report.Refusals[0].Target.Class != api.TargetMismatch {
		t.Fatalf("the resume on another machine was not refused for identity: %+v", report)
	}
	if len(other.runs) != 0 {
		t.Fatalf("commands reached the other machine before the identity refusal: %q", other.runs)
	}
	if after, _ := os.ReadFile(f.files[0]); string(after) != string(before) {
		t.Fatalf("the refused resume wrote the pending step: %q", after)
	}
	marker, err := f.store.LoadResolution(ctx, f.txn.ID)
	if err != nil || marker == nil || marker.Resolved || len(marker.Pending) == 0 {
		t.Fatalf("the refused resume changed the pending restoration: %+v %v", marker, err)
	}
}
