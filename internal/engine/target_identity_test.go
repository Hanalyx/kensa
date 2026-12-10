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

// replacementMachineID and replacementHostKey are the machine-id and host
// key a replacement built from the same image regenerated.
const (
	replacementMachineID = "0123456789abcdef0123456789abcdef\n"
	replacementHostKey   = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5cmVwbGFjZW1lbnQ root@replacement\n"
)

// newReplacement is a machine from the same image with a regenerated
// machine-id and host keys and no instance marker yet.
func newReplacement(t *testing.T, content string) *machine {
	t.Helper()
	m := newMachine(t, content)
	m.write(t, "/etc/machine-id", replacementMachineID)
	m.write(t, "/etc/ssh/ssh_host_ed25519_key.pub", replacementHostKey)
	return m
}

// hasMarker reports whether m holds Kensa's instance marker.
func (m *machine) hasMarker() bool {
	_, err := os.Stat(m.path(targetid.MarkerPath))
	return err == nil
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

// journalIdentity is the identity id's journal entry recorded.
func (f *identityFixture) journalIdentity(t *testing.T, id uuid.UUID) *api.TargetIdentity {
	t.Helper()
	entry, err := f.sqlite.LoadJournalEntry(context.Background(), id)
	if err != nil || entry.TargetIdentity == nil {
		t.Fatalf("journal identity of %s: %+v %v", id, entry, err)
	}
	return entry.TargetIdentity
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

func (failPrepare) PrepareAdmitted(context.Context, api.JournalEntry, []api.PreState, store.HostKeys) error {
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
	// rec is the newer, so no newer transaction on the host holds its
	// rollback back.
	other := f.remediate(t, a, "127.0.0.1")
	rec := f.remediate(t, a, "127.0.0.1")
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
func fakeIdentityEngine(t *testing.T, options ...engine.Option) (*engine.Engine, *interruptStore) {
	t.Helper()
	s, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	r := handler.NewRegistry()
	r.Register(&engine.FakeHandler{HandlerName: "fake_ok", IsCapturable: true})
	is := &interruptStore{SQLite: s}
	return engine.New(append([]engine.Option{engine.WithStore(is), engine.WithRegistry(r)}, options...)...), is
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

// A machine that replaced the recorded one under its host name is cleared
// only by an explicit acknowledgment of the one entry there. The clearance
// admits work on that machine alone: the recorded machine and any third
// machine are still refused, with both identities named, and nothing is
// written on a machine the clearance does not admit.
//
// @spec target-identity
// @ac AC-22
func TestTargetIdentity_ClearanceAdmitsOnlyTheClearedMachine(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	ctx := context.Background()
	f := newIdentityFixture(t)
	const host = "shared"
	a, b := newMachine(t, "a-before\n"), newReplacement(t, "b-state\n")
	id := f.remediateInterrupted(t, a, host)

	// Before any clearance: refused, and no command reaches B at all.
	if res, err := f.engine.Run(ctx, b, identityTxn(host), false); err != nil || res.Status == api.StatusCommitted || res.Error == nil ||
		!strings.Contains(res.Error.Error(), "unfinished transaction") {
		t.Fatalf("new work on B was not refused before a clearance: %+v %v", res, err)
	}
	if b.hasMarker() || len(b.runs) != 0 {
		t.Fatalf("a refused run reached B: marker=%v runs=%q", b.hasMarker(), b.runs)
	}
	// Default recovery refuses and names the clearing command.
	report, err := f.engine.RecoverReport(ctx, b, host)
	if err != nil {
		t.Fatal(err)
	}
	if tie := targetRefusal(t, report, id); !strings.Contains(tie.Reason, "kensa recover --host "+host+" --txn "+id.String()+" --acknowledge-quiescence against this machine, with the same connection flags and store (--db) as this run: that records a gate clearance for this machine only") ||
		len(report.ClearedWithoutRestore) != 0 {
		t.Fatalf("default recovery did not name the clearing command, or cleared: %q %+v", tie.Reason, report)
	}
	if m, _ := f.sqlite.LoadResolution(ctx, id); m == nil || m.GateClearance != nil {
		t.Fatalf("default recovery recorded a clearance: %+v", m)
	}

	// The explicit acknowledgment of this entry on B clears it for B.
	report, err = f.engine.RecoverSelected(ctx, b, host, id, engine.RecoverOptions{AcknowledgeQuiescence: true})
	if err != nil {
		t.Fatal(err)
	}
	tie := targetRefusal(t, report, id)
	for _, want := range []string{"created Kensa's instance marker " + targetid.MarkerPath, "recorded a gate clearance for this machine", "nothing was canceled, restored or resolved", "it is still refused here"} {
		if !strings.Contains(tie.Reason, want) {
			t.Fatalf("clearance text lacks %q: %q", want, tie.Reason)
		}
	}
	if len(report.ClearedWithoutRestore) != 1 || report.ClearedWithoutRestore[0] != id || len(report.Results) != 0 || len(report.Acknowledged) != 0 {
		t.Fatalf("clearance report: %+v", report)
	}
	if !b.hasMarker() || b.read(t, fixtureFile) != "b-state\n" || a.read(t, fixtureFile) != "changed\n" {
		t.Fatalf("the clearance changed more than B's marker: marker=%v b=%q a=%q", b.hasMarker(), b.read(t, fixtureFile), a.read(t, fixtureFile))
	}
	_, bID, _ := targetid.Probe(ctx, b, false)
	m, err := f.sqlite.LoadResolution(ctx, id)
	if err != nil || m == nil || m.GateClearance == nil || !targetid.SameMachine(m.GateClearance.Observed, bID) {
		t.Fatalf("the clearance does not record B: %+v %v", m, err)
	}
	for _, want := range []string{targetid.Describe(bID), targetid.Describe(f.journalIdentity(t, id))} {
		if !strings.Contains(tie.Reason, want) {
			t.Fatalf("clearance text does not name %q: %q", want, tie.Reason)
		}
	}
	f.assertOpen(t, id)

	// B is admitted.
	if res, err := f.engine.Run(ctx, b, identityTxn(host), false); err != nil || res.Status != api.StatusCommitted {
		t.Fatalf("new work on the cleared machine was refused: %+v %v", res, err)
	}
	// A, the recorded machine, is still refused, naming both machines.
	_, aID, _ := targetid.Probe(ctx, a, false)
	res, err := f.engine.Run(ctx, a, identityTxn(host), false)
	if err != nil || res.Status == api.StatusCommitted || res.Error == nil ||
		!strings.Contains(res.Error.Error(), "admits work beside it only on the machine with "+targetid.Describe(bID)) ||
		!strings.Contains(res.Error.Error(), "this target has "+targetid.Describe(aID)) {
		t.Fatalf("the recorded machine was not refused with both identities: %+v %v", res, err)
	}
	if a.read(t, fixtureFile) != "changed\n" {
		t.Fatalf("the recorded machine was written: %q", a.read(t, fixtureFile))
	}
	// A third machine without a marker is refused before any write.
	c := newReplacement(t, "c-state\n")
	c.write(t, "/etc/machine-id", "ffffffffffffffff0000000000000000\n")
	if res, err := f.engine.Run(ctx, c, identityTxn(host), false); err != nil || res.Status == api.StatusCommitted || res.Error == nil ||
		!strings.Contains(res.Error.Error(), "only on the machine with "+targetid.Describe(bID)) {
		t.Fatalf("a third machine was not refused: %+v %v", res, err)
	}
	if c.hasMarker() || c.read(t, fixtureFile) != "c-state\n" {
		t.Fatalf("a refused third machine was written: marker=%v", c.hasMarker())
	}
	for _, r := range c.hostRuns() {
		t.Fatalf("a refused third machine ran more than the identity read: %q", r)
	}
	// The old entry itself is still refused on B after new work there.
	report, err = f.engine.RecoverReport(ctx, b, host)
	if err != nil {
		t.Fatal(err)
	}
	if tie := targetRefusal(t, report, id); tie.Class != api.TargetMismatch || len(report.Results) != 0 {
		t.Fatalf("the cleared entry was not refused on B after new work: %+v", report)
	} else if !strings.Contains(tie.Reason, "a gate clearance already admits new work on this machine beside it") || strings.Contains(tie.Reason, "to start new work on this machine beside it") {
		t.Fatalf("the refusal on the cleared machine offers the clearing command again: %q", tie.Reason)
	}
	f.assertOpen(t, id)
}

// Machines from one image share the machine-id and host keys, so a
// different marker cannot show that a target is another machine: no
// clearance is recorded, and no marker is written.
//
// @spec target-identity
// @ac AC-22
func TestTargetIdentity_NoClearanceForAMachineThatCannotBeToldApart(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	ctx := context.Background()
	f := newIdentityFixture(t)
	a, twin := newMachine(t, "a-before\n"), newMachine(t, "twin\n")
	id := f.remediateInterrupted(t, a, "shared")
	report, err := f.engine.RecoverSelected(ctx, twin, "shared", id, engine.RecoverOptions{AcknowledgeQuiescence: true})
	if err != nil {
		t.Fatal(err)
	}
	tie := targetRefusal(t, report, id)
	for _, want := range []string{"cannot be told apart from the recorded machine", "regenerate its machine-id", "check first, as root"} {
		if !strings.Contains(tie.Reason, want) {
			t.Fatalf("the refusal of a machine that cannot be told apart does not say %q: %q", want, tie.Reason)
		}
	}
	if len(report.ClearedWithoutRestore) != 0 || strings.Contains(tie.Reason, "recorded a gate clearance") || strings.Contains(tie.Reason, "records a gate clearance") ||
		!strings.Contains(tie.Reason, "nothing was canceled, restored or recorded") {
		t.Fatalf("a machine that cannot be told apart was cleared or offered a clearance: %q %+v", tie.Reason, report)
	}
	if m, _ := f.sqlite.LoadResolution(ctx, id); m == nil || m.GateClearance != nil {
		t.Fatalf("clearance recorded: %+v", m)
	}
	if twin.hasMarker() {
		t.Fatal("a marker was written on a machine that was not cleared")
	}
	f.assertOpen(t, id)
}

// A clearance is recorded only by an acknowledgment without a token. An
// acknowledgment that also carries --accept-target, on a machine refused
// with no override, records none and writes no marker.
//
// @spec target-identity
// @ac AC-22
func TestTargetIdentity_NoClearanceWhenATokenIsGiven(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	ctx := context.Background()
	f := newIdentityFixture(t)
	a := newMachine(t, "a-before\n")
	id := f.remediateInterrupted(t, a, "shared")
	replacement := newReplacement(t, "b-state\n")
	report, err := f.engine.RecoverSelected(ctx, replacement, "shared", id, engine.RecoverOptions{AcknowledgeQuiescence: true, AcceptTarget: "kt1-00000000000000000000000000000000"})
	if err != nil {
		t.Fatal(err)
	}
	tie := targetRefusal(t, report, id)
	if len(report.ClearedWithoutRestore) != 0 || !strings.Contains(tie.Reason, "no gate clearance was recorded: --accept-target was given") {
		t.Fatalf("a clearance was recorded with a token, or the refusal does not say why none was: %q %+v", tie.Reason, report)
	}
	if m, _ := f.sqlite.LoadResolution(ctx, id); m == nil || m.GateClearance != nil {
		t.Fatalf("clearance recorded: %+v", m)
	}
	if replacement.hasMarker() || replacement.read(t, fixtureFile) != "b-state\n" {
		t.Fatal("a machine that was not cleared was written")
	}
	f.assertOpen(t, id)
	// The same acknowledgment without the token clears it.
	report, err = f.engine.RecoverSelected(ctx, replacement, "shared", id, engine.RecoverOptions{AcknowledgeQuiescence: true})
	if err != nil || len(report.ClearedWithoutRestore) != 1 {
		t.Fatalf("acknowledgment without a token: %+v %v", report, err)
	}
}

// replacementFake is a fake target that replaced the recorded one: its
// marker, machine-id and host keys all differ.
func replacementFake() *engine.FakeTransport {
	tr := engine.NewFakeTransport()
	id := api.TargetIdentity{InstanceID: uuid.NewString(), MachineID: "0123456789abcdef0123456789abcdef", HostKeysSHA256: "replacement-keys"}
	tr.Identity = &id
	return tr
}

// finishedWithLeg records, on the default fake machine, a finished
// transaction whose completion is unknown and whose deadman leg is
// retained, as a run cut after apply leaves it.
func finishedWithLeg(t *testing.T, e *engine.Engine, is *interruptStore) *api.Transaction {
	t.Helper()
	ctx := context.Background()
	is.interrupt = true
	txn := fakeTxn()
	if _, err := e.Run(ctx, engine.NewFakeTransport(), txn, false); err != nil {
		t.Fatal(err)
	}
	pres, err := is.LoadPreStates(ctx, txn.ID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	result := &api.TransactionResult{TransactionID: txn.ID, Status: api.StatusErrored, StartedAt: now, FinishedAt: now, PreStates: pres,
		Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: txn.ID, RuleID: txn.RuleID, HostID: txn.HostID,
			Decision: api.StatusErrored, StartedAt: now, FinishedAt: now, Signature: []byte{}}}
	legs := []store.DeadmanLeg{{Scheduler: "systemd-run", JobID: "kensa-rollback-" + txn.ID.String()}}
	if err := is.SQLite.PersistOutcome(ctx, result, store.Resolution{QuiescenceUnknown: true, WorkQuiescenceUnknown: true, DeadmanLegs: legs}); err != nil {
		t.Fatal(err)
	}
	return txn
}

// After a clearance, work started on the cleared machine is rolled back
// and recovered there like any other: the cleared transaction's retained
// leg does not refuse it. The cleared transaction itself stays refused
// there, by recovery and by a checked rollback, with its leg and flags
// kept and no command sent for it.
//
// @spec target-identity
// @ac AC-22
func TestTargetIdentity_WorkOnTheClearedMachineRollsBackAndRecovers(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	ctx := context.Background()
	e, is := fakeIdentityEngine(t)
	old := finishedWithLeg(t, e, is)
	b := replacementFake()

	if res, err := e.Run(ctx, b, fakeTxn(), false); err != nil || res.Status == api.StatusCommitted {
		t.Fatalf("new work on B was not refused before a clearance: %+v %v", res, err)
	}
	report, err := e.RecoverSelected(ctx, b, "h", old.ID, engine.RecoverOptions{AcknowledgeQuiescence: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.ClearedWithoutRestore) != 1 || len(b.Runs) != 0 {
		t.Fatalf("the acknowledgment on B did not clear without host commands: %+v runs=%q", report, b.Runs)
	}

	// New work on B commits, and its checked rollback runs on B.
	first := fakeTxn()
	if res, err := e.Run(ctx, b, first, false); err != nil || res.Status != api.StatusCommitted {
		t.Fatalf("new work on the cleared machine: %+v %v", res, err)
	}
	rec, err := is.Get(ctx, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checked(t, e).RollbackTransactionChecked(ctx, b, rec, api.RollbackTargetOptions{}); err != nil {
		t.Fatalf("a rollback of work on the cleared machine was refused: %v", err)
	}
	// An interrupted run on B is restored by recovery on B.
	is.interrupt = true
	second := fakeTxn()
	if _, err := e.Run(ctx, b, second, false); err != nil {
		t.Fatal(err)
	}
	report, err = e.RecoverReport(ctx, b, "h")
	if err != nil {
		t.Fatal(err)
	}
	restored := false
	for _, r := range report.Results {
		restored = restored || (r.TransactionID == second.ID && r.Status == api.StatusRecovered && r.Error == nil)
	}
	if !restored {
		t.Fatalf("recovery on the cleared machine did not restore its own interrupted run: %+v", report)
	}
	// The cleared transaction is refused by recovery and by a checked
	// rollback on B, and keeps its leg and flags. Default recovery passes
	// over a finished transaction; its explicit acknowledgment is refused.
	report, err = e.RecoverSelected(ctx, b, "h", old.ID, engine.RecoverOptions{AcknowledgeQuiescence: true})
	if err != nil {
		t.Fatal(err)
	}
	if tie := targetRefusal(t, report, old.ID); tie.Class != api.TargetMismatch || len(report.Acknowledged) != 0 {
		t.Fatalf("the acknowledgment of the cleared transaction on B: %+v %+v", tie, report)
	}
	oldRec, err := is.Get(ctx, old.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checked(t, e).RollbackTransactionChecked(ctx, b, oldRec, api.RollbackTargetOptions{}); !errors.Is(err, api.ErrTargetMismatch) {
		t.Fatalf("a checked rollback of the cleared transaction on B: %v", err)
	}
	marker, err := is.LoadResolution(ctx, old.ID)
	if err != nil || marker == nil || !marker.QuiescenceUnknown || len(marker.DeadmanLegs) != 1 || marker.GateClearance == nil {
		t.Fatalf("the cleared transaction's record changed: %+v %v", marker, err)
	}
	for _, r := range b.Runs {
		if strings.Contains(r, old.ID.String()) {
			t.Fatalf("a command for the cleared transaction reached B: %q", r)
		}
	}
	// The recorded machine is still refused new work, by the cleared
	// transaction's retained leg, naming both machines.
	res, err := e.Run(ctx, engine.NewFakeTransport(), fakeTxn(), false)
	if err != nil || res.Status == api.StatusCommitted || res.Error == nil ||
		!strings.Contains(res.Error.Error(), "retained deadman work") ||
		!strings.Contains(res.Error.Error(), "admits work beside it only on the machine with "+targetid.Describe(engine.FakeObservedIdentity(*b.Identity))) ||
		!strings.Contains(res.Error.Error(), "this target has "+targetid.Describe(engine.FakeObservedIdentity(engine.FakeTargetIdentity))) {
		t.Fatalf("the recorded machine was not refused with both machines named: %+v %v", res, err)
	}
}

// An armed run checks retained deadman work again after it arms. On the
// cleared machine that check uses the identity PREPARE recorded, so the
// cleared transaction's retained leg does not refuse it there.
//
// @spec target-identity
// @ac AC-22
func TestTargetIdentity_ArmedRunOnTheClearedMachineIsAdmitted(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	ctx := context.Background()
	e, is := fakeIdentityEngine(t, engine.WithDeadman(&legsGone{}))
	old := finishedWithLeg(t, e, is)
	b := replacementFake()
	if report, err := e.RecoverSelected(ctx, b, "h", old.ID, engine.RecoverOptions{AcknowledgeQuiescence: true}); err != nil || len(report.ClearedWithoutRestore) != 1 {
		t.Fatalf("clearance: %+v %v", report, err)
	}
	plan, err := e.PlanTransaction(ctx, b, multiStepRule([]api.RemediationStep{{Mechanism: "fake_ok"}}))
	if err != nil {
		t.Fatal(err)
	}
	plan.ControlChannelSensitive = true
	plan.HostID = "h"
	res, err := e.ExecutePlan(ctx, b, plan)
	if err != nil || res.Status != api.StatusCommitted {
		t.Fatalf("an armed run on the cleared machine was refused: %+v %v", res, err)
	}
	// On the recorded machine the same plan is refused before it arms.
	plan, err = e.PlanTransaction(ctx, engine.NewFakeTransport(), multiStepRule([]api.RemediationStep{{Mechanism: "fake_ok"}}))
	if err != nil {
		t.Fatal(err)
	}
	plan.ControlChannelSensitive = true
	plan.HostID = "h"
	if res, err := e.ExecutePlan(ctx, engine.NewFakeTransport(), plan); err != nil || res.Status == api.StatusCommitted {
		t.Fatalf("an armed run on the recorded machine was admitted: %+v %v", res, err)
	}
}

// A run whose own rollback left steps pending is finished through a
// rollback of that run, which no machine but the recorded one may perform,
// and no clearance applies to it. On a machine that replaced the recorded
// one under its host name it keeps that name refused: an acknowledgment
// does not clear it, a checked rollback there refuses it, and recovery
// passes over it. The gate is per host name, so the replacement reached
// under another configured name is not held by it; the old name stays
// refused.
//
// @spec target-identity
// @ac AC-22
func TestTargetIdentity_PendingRunOutcomeKeepsTheNameRefusedOnAReplacement(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	ctx := context.Background()
	f := newIdentityFixture(t)
	a, b := newMachine(t, "a-before\n"), newReplacement(t, "b-state\n")
	id := f.remediateInterrupted(t, a, "shared")
	pres, err := f.sqlite.LoadPreStates(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	applied := []api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: true}}
	result := &api.TransactionResult{TransactionID: id, Status: api.StatusRollbackFailed, StartedAt: now, FinishedAt: now, Steps: applied, PreStates: pres,
		RollbackResults: []api.RollbackResult{{StepIndex: 0, Mechanism: "file_content", Detail: "restore failed", Source: "auto", ExecutedAt: now}},
		Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: id, RuleID: "target-identity-fixture", HostID: "shared",
			Decision: api.StatusRollbackFailed, ApplySteps: applied, StartedAt: now, FinishedAt: now, Signature: []byte{}}}
	if err := f.sqlite.PersistOutcome(ctx, result, store.Resolution{Pending: []int{0}}); err != nil {
		t.Fatal(err)
	}
	pendingKept := func(when string) {
		t.Helper()
		m, err := f.sqlite.LoadResolution(ctx, id)
		if err != nil || m == nil || m.Resolved || len(m.Pending) != 1 || m.GateClearance != nil {
			t.Fatalf("%s: the pending run outcome changed: %+v %v", when, m, err)
		}
	}

	if res, err := f.engine.Run(ctx, b, identityTxn("shared"), false); err != nil || res.Status == api.StatusCommitted {
		t.Fatalf("the replacement was admitted under the held name: %+v %v", res, err)
	}
	// An acknowledgment does not clear it, through the engine or the store.
	if report, err := f.engine.RecoverAcknowledged(ctx, b, "shared", id); err == nil && (len(report.Acknowledged) != 0 || len(report.ClearedWithoutRestore) != 0) {
		t.Fatalf("an acknowledgment cleared the pending run outcome: %+v", report)
	}
	if err := f.sqlite.AcknowledgeQuiescence(ctx, id, "shared"); err == nil {
		t.Fatal("the store acknowledged a pending run outcome")
	}
	pendingKept("after the acknowledgments")
	// Recovery passes over it; a checked rollback on the replacement refuses it.
	report, err := f.engine.RecoverReport(ctx, b, "shared")
	if err != nil || len(report.Results)+len(report.Refusals)+len(report.ClearedWithoutRestore) != 0 {
		t.Fatalf("recovery acted on the pending run outcome: %+v %v", report, err)
	}
	rec, err := f.sqlite.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checked(t, f.engine).RollbackTransactionChecked(ctx, b, rec, api.RollbackTargetOptions{}); !errors.Is(err, api.ErrTargetMismatch) {
		t.Fatalf("a checked rollback on the replacement: %v", err)
	}
	if b.read(t, fixtureFile) != "b-state\n" {
		t.Fatalf("the replacement was written: %q", b.read(t, fixtureFile))
	}
	pendingKept("after recovery and rollback")
	// Under another configured name the replacement is not held by it; the
	// held name stays refused.
	if res, err := f.engine.Run(ctx, b, identityTxn("192.0.2.10"), false); err != nil || res.Status != api.StatusCommitted {
		t.Fatalf("the replacement under another name was refused: %+v %v", res, err)
	}
	if res, err := f.engine.Run(ctx, b, identityTxn("shared"), false); err != nil || res.Status == api.StatusCommitted {
		t.Fatalf("the held name was admitted after work under another name: %+v %v", res, err)
	}
	pendingKept("at the end")
}

// switchingProbe answers the read-only identity probe as one machine and
// the marker-writing probe as another, as a connection that reaches a
// different machine between the two would.
type switchingProbe struct {
	*machine
	read, prepare *api.TargetIdentity
}

func (s *switchingProbe) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	switch {
	case strings.Contains(cmd, targetid.ProbeTag+" read"):
		return engine.FakeProbeResult(cmd, s.read), nil
	case strings.Contains(cmd, targetid.ProbeTag+" prepare"):
		return engine.FakeProbeResult(cmd, s.prepare), nil
	}
	return s.machine.Run(ctx, cmd)
}

// When the replacement has no marker, the acknowledgment writes one and
// reads the machine again. A machine that no longer has the machine-id and
// host keys first observed is not the one the operator cleared, so no
// clearance is recorded.
//
// @spec target-identity
// @ac AC-22
func TestTargetIdentity_ClearanceRefusesAMachineThatChangedWhileMarked(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	ctx := context.Background()
	f := newIdentityFixture(t)
	id := f.remediateInterrupted(t, newMachine(t, "a-before\n"), "shared")
	unmarked := &api.TargetIdentity{MachineID: "0123456789abcdef0123456789abcdef", HostKeysSHA256: "replacement-keys"}                      // pragma: allowlist secret (a test machine-id)
	other := &api.TargetIdentity{InstanceID: uuid.NewString(), MachineID: "ffffffffffffffff0000000000000000", HostKeysSHA256: "third-keys"} // pragma: allowlist secret (a test machine-id)
	tr := &switchingProbe{machine: newReplacement(t, "b-state\n"), read: unmarked, prepare: other}
	report, err := f.engine.RecoverSelected(ctx, tr, "shared", id, engine.RecoverOptions{AcknowledgeQuiescence: true})
	if err != nil {
		t.Fatal(err)
	}
	tie := targetRefusal(t, report, id)
	if len(report.ClearedWithoutRestore) != 0 || !strings.Contains(tie.Reason, "no gate clearance was recorded") {
		t.Fatalf("a machine that changed while marked was cleared: %q %+v", tie.Reason, report)
	}
	if m, _ := f.sqlite.LoadResolution(ctx, id); m == nil || m.GateClearance != nil {
		t.Fatalf("clearance recorded: %+v", m)
	}
	f.assertOpen(t, id)
}

// Beside a gate clearance a host name holds two unfinished transactions: the
// cleared entry on its machine and the run the clearance admitted on the
// replacement. When that run ends with a step to restore, recovery of the
// cleared entry is refused and says the run's checked rollback on the
// replacement is admitted; that rollback succeeds there, and the cleared
// entry then recovers on its own machine.
//
// @spec recovery-replay
// @ac AC-27
func TestTargetIdentity_ClearedEntryRecoversAfterTheAdmittedRunIsRolledBack(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-27")
	ctx := context.Background()
	f := newIdentityFixture(t)
	const host = "shared"
	a, b := newMachine(t, "a-before\n"), newReplacement(t, "b-state\n")
	x := f.remediateInterrupted(t, a, host)
	if report, err := f.engine.RecoverSelected(ctx, b, host, x, engine.RecoverOptions{AcknowledgeQuiescence: true}); err != nil || len(report.ClearedWithoutRestore) != 1 {
		t.Fatalf("no gate clearance for B: %+v %v", report, err)
	}
	// The run the clearance admits on B ends with its own rollback failed
	// and a step to restore.
	yID := f.remediateInterrupted(t, b, host)
	pres, err := f.sqlite.LoadPreStates(ctx, yID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	applied := []api.StepResult{{StepIndex: 0, Mechanism: "file_content", Capturable: true, Success: true}}
	failed := &api.TransactionResult{TransactionID: yID, Status: api.StatusRollbackFailed, StartedAt: now, FinishedAt: now, Steps: applied, PreStates: pres,
		RollbackResults: []api.RollbackResult{{StepIndex: 0, Mechanism: "file_content", Detail: "restore failed", Source: "auto", ExecutedAt: now}},
		Envelope: &api.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: yID, RuleID: "target-identity-fixture", HostID: host,
			Decision: api.StatusRollbackFailed, ApplySteps: applied, StartedAt: now, FinishedAt: now, Signature: []byte{}}}
	if err := f.sqlite.PersistOutcome(ctx, failed, store.Resolution{Pending: []int{0}}); err != nil {
		t.Fatal(err)
	}

	report, err := f.engine.RecoverReport(ctx, a, host)
	if err != nil || len(report.Results) != 0 || len(report.Refusals) != 1 || report.Refusals[0].TransactionID != x {
		t.Fatalf("recovery of the cleared entry beside the admitted run: %+v %v", report, err)
	}
	if d := report.Refusals[0].Findings[0].Detail; !strings.Contains(d, yID.String()) ||
		!strings.Contains(d, "its checked rollback on that machine is admitted, and this entry recovers after it") {
		t.Fatalf("the refusal does not say the run's checked rollback is admitted on the replacement: %s", d)
	}
	if a.read(t, fixtureFile) != "changed\n" || b.read(t, fixtureFile) != "changed\n" {
		t.Fatalf("a refused recovery wrote a machine: A=%q B=%q", a.read(t, fixtureFile), b.read(t, fixtureFile))
	}
	failedRec, err := f.sqlite.Get(ctx, yID)
	if err != nil {
		t.Fatal(err)
	}
	if rb, err := checked(t, f.engine).RollbackTransactionChecked(ctx, b, failedRec, api.RollbackTargetOptions{}); err != nil || !rb.Success {
		t.Fatalf("the admitted run's checked rollback on B: %+v %v", rb, err)
	}
	if got := b.read(t, fixtureFile); got != "b-state\n" {
		t.Fatalf("B after its rollback: %q", got)
	}
	report, err = f.engine.RecoverReport(ctx, a, host)
	if err != nil || len(report.Refusals) != 0 || len(report.Results) != 1 || report.Results[0].TransactionID != x || report.Results[0].Status != api.StatusRecovered {
		t.Fatalf("the cleared entry did not recover after the run's rollback: %+v %v", report, err)
	}
	if got := a.read(t, fixtureFile); got != "a-before\n" {
		t.Fatalf("A after recovery: %q", got)
	}
}

// A replacement whose instance marker is present but not a valid instance
// id gets no clearance, and the refusal says the marker was left unchanged,
// never that the probe may have created it.
//
// @spec target-identity
// @ac AC-22
func TestTargetIdentity_NoClearanceForAMalformedMarker(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	ctx := context.Background()
	f := newIdentityFixture(t)
	a := newMachine(t, "a-before\n")
	id := f.remediateInterrupted(t, a, "shared")
	replacement := newReplacement(t, "b-state\n")
	if err := os.MkdirAll(replacement.path(targetid.MarkerDir), 0o755); err != nil {
		t.Fatal(err)
	}
	replacement.write(t, targetid.MarkerPath, "not-a-uuid\n")
	report, err := f.engine.RecoverSelected(ctx, replacement, "shared", id, engine.RecoverOptions{AcknowledgeQuiescence: true})
	if err != nil {
		t.Fatal(err)
	}
	tie := targetRefusal(t, report, id)
	if !strings.Contains(tie.Reason, "is present but does not hold a valid instance id, and Kensa left it unchanged") ||
		strings.Contains(tie.Reason, "has no instance marker") || strings.Contains(tie.Reason, "may have created") ||
		len(report.ClearedWithoutRestore) != 0 {
		t.Fatalf("a malformed marker's refusal does not say it was left unchanged, or a clearance was recorded: %q %+v", tie.Reason, report)
	}
	if replacement.read(t, targetid.MarkerPath) != "not-a-uuid\n" || replacement.read(t, fixtureFile) != "b-state\n" {
		t.Fatal("the malformed marker or the replacement's file changed")
	}
	if m, _ := f.sqlite.LoadResolution(ctx, id); m == nil || m.GateClearance != nil {
		t.Fatalf("clearance recorded: %+v", m)
	}
	f.assertOpen(t, id)
}

// NewWorkRefusal admits new work on a gate-cleared machine only through the
// observation it is given: the cleared machine's marked observation is
// admitted, while no observation, or another machine's, is refused. The
// agent-mode binding relies on it to admit a cleared machine.
//
// @spec target-identity
// @ac AC-22
func TestTargetIdentity_NewWorkRefusalAdmitsOnlyTheClearedObservation(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	ctx := context.Background()
	f := newIdentityFixture(t)
	const host = "shared"
	a, b := newMachine(t, "a-before\n"), newReplacement(t, "b-state\n")
	id := f.remediateInterrupted(t, a, host)
	if report, err := f.engine.RecoverSelected(ctx, b, host, id, engine.RecoverOptions{AcknowledgeQuiescence: true}); err != nil || len(report.ClearedWithoutRestore) != 1 {
		t.Fatalf("no clearance for B: %+v %v", report, err)
	}
	outcome, cleared, err := targetid.Probe(ctx, b, false)
	if err != nil || outcome != targetid.Observed || cleared == nil || cleared.InstanceID == "" {
		t.Fatalf("B was not read as a marked machine: %v %+v %v", outcome, cleared, err)
	}
	if err := f.engine.NewWorkRefusal(ctx, b, host, "", cleared); err != nil {
		t.Fatalf("the cleared machine's observation was refused: %v", err)
	}
	if err := f.engine.NewWorkRefusal(ctx, b, host, "", nil); err == nil {
		t.Fatal("new work was admitted with no observation while the entry is unfinished")
	}
	_, other, err := targetid.Probe(ctx, a, false)
	if err != nil || other == nil {
		t.Fatalf("A was not read: %+v %v", other, err)
	}
	if err := f.engine.NewWorkRefusal(ctx, b, host, "", other); err == nil {
		t.Fatal("new work was admitted with the observation of a machine that was not cleared")
	}
}
