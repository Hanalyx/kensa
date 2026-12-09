package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/internal/targetid"
)

// markedOnce fails unless machine r received exactly one PREPARE probe and
// holds the marker that probe carried.
func markedOnce(t *testing.T, r *markRoute) string {
	t.Helper()
	sent := r.preparesSent(t)
	m := r.markerValue(t)
	if len(sent) != 1 || m == "" || !strings.Contains(sent[0], "'\\''"+m+"'\\''") {
		t.Fatalf("want one marker write carrying the marker the machine holds; marker %q, %d write(s):\n%v", m, len(sent), sent)
	}
	if _, err := uuid.Parse(m); err != nil {
		t.Fatalf("the marker is not a UUID: %q", m)
	}
	return m
}

// unmarkedUntouched fails when machine r received a marker write or holds
// a marker.
func unmarkedUntouched(t *testing.T, r *markRoute) {
	t.Helper()
	if sent, m := r.preparesSent(t), r.markerValue(t); len(sent) != 0 || m != "" {
		t.Fatalf("the machine received %d marker write(s) and holds marker %q", len(sent), m)
	}
}

// In agent mode, the command a refusal prints for a transaction recorded
// without identity, on a machine without an instance marker, works as
// printed: it writes Kensa's marker once, the agent connection then shows
// it reaches that machine, and the run restores through the agent. Before
// the write nothing is restored, and the printed refusal writes nothing.
//
// @spec target-identity
// @ac AC-04
// @ac AC-20
func TestCLIAcceptedTokenOnAnUnmarkedMachineWorksInAgentMode(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-04\n// @ac AC-20")
	ctx := context.Background()

	t.Run("recover", func(t *testing.T) {
		dbPath, paths, ids, _ := interruptedFixture(t, []*api.TargetIdentity{nil}, false)
		dir := filepath.Dir(dbPath)
		a := newMarkRoute(t, dir, "a", unmarkedFixture())
		installMarkRoutes(t, dir, a, a)
		agent := installFakeAgent(t)

		out, err := runPrinted(ctx, t, dbPath, []string{"recover", "--host", "fixture.invalid", "--user", "fixture"})
		commands := printedCommands(t, out, dbPath)
		if err == nil || len(commands) != 1 || commands[0][0] != "recover" {
			t.Fatalf("default recovery did not refuse with one printed command: %v\n%s", err, out)
		}
		unmarkedUntouched(t, a)
		if opened, _ := agent.counts(); opened != 0 {
			t.Fatal("the refused run started the agent")
		}
		expectFiles(t, paths, "changed")

		out, err = runPrinted(ctx, t, dbPath, commands[0])
		if err != nil {
			t.Fatalf("the printed command failed in agent mode: %v\n%s", err, out)
		}
		markedOnce(t, a)
		if opened, rollbacks := agent.counts(); opened != 1 || rollbacks != 1 {
			t.Fatalf("want the agent opened once and one restore through it, got %d and %d", opened, rollbacks)
		}
		noCommands(t, a.commands)
		expectFiles(t, paths, "before")
		s, err := store.OpenSQLite(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if rec, err := s.Get(ctx, ids[0]); err != nil || rec.Status != api.StatusRecovered {
			t.Fatalf("the entry was not recorded recovered: %+v %v", rec, err)
		}
	})

	t.Run("rollback", func(t *testing.T) {
		dbPath, paths, ids, _ := committedFixture(t, []*api.TargetIdentity{nil}, false)
		dir := filepath.Dir(dbPath)
		a := newMarkRoute(t, dir, "a", unmarkedFixture())
		installMarkRoutes(t, dir, a, a)
		agent := installFakeAgent(t)

		out, err := runPrinted(ctx, t, dbPath, []string{"rollback", "--txn", ids[0].String(), "--host", "fixture.invalid", "--user", "fixture"})
		commands := printedCommands(t, out, dbPath)
		if !errors.Is(err, api.ErrTargetUnverified) || len(commands) != 1 {
			t.Fatalf("rollback did not refuse with one printed command: %v\n%s", err, out)
		}
		unmarkedUntouched(t, a)

		out, err = runPrinted(ctx, t, dbPath, commands[0])
		if err != nil {
			t.Fatalf("the printed command failed in agent mode: %v\n%s", err, out)
		}
		markedOnce(t, a)
		if opened, rollbacks := agent.counts(); opened != 1 || rollbacks != 1 {
			t.Fatalf("want the agent opened once and one restore through it, got %d and %d", opened, rollbacks)
		}
		noCommands(t, a.commands)
		expectFiles(t, paths, "before")
		if st := statuses(t, dbPath, ids); st[0] != api.StatusRolledBack {
			t.Fatalf("the record was not rolled back: %v", st)
		}
	})
}

// Once a first accepted command has marked machine A, a token printed on A
// accepts only A: on a twin B with the same machine-id and host keys, marked
// or not, it is refused, B gets no marker and nothing runs on it.
//
// @spec target-identity
// @ac AC-05
func TestCLIAcceptedTokenOnAMarkedMachineRefusesItsTwins(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-05")
	ctx := context.Background()
	dbPath, paths, ids, _ := committedFixture(t, []*api.TargetIdentity{nil, nil}, false)
	dir := filepath.Dir(dbPath)
	a := newMarkRoute(t, dir, "a", unmarkedFixture())
	installMarkRoutes(t, dir, a, a)
	agent := installFakeAgent(t)

	// The first accepted command marks A and rolls back transaction 1.
	cmd := []string{"rollback", "--txn", ids[1].String(), "--host", "fixture.invalid", "--user", "fixture", "--accept-target", tokenFor(ids[1], unmarkedFixture())}
	if out, err := runPrinted(ctx, t, dbPath, cmd); err != nil {
		t.Fatalf("the first accepted command: %v\n%s", err, out)
	}
	marker := markedOnce(t, a)
	// A refusal for transaction 0 on marked A prints a token for A.
	out, err := runPrinted(ctx, t, dbPath, []string{"rollback", "--txn", ids[0].String(), "--host", "fixture.invalid", "--user", "fixture"})
	commands := printedCommands(t, out, dbPath)
	if !errors.Is(err, api.ErrTargetUnverified) || len(commands) != 1 || !strings.Contains(strings.Join(commands[0], " "), "--accept-target ") {
		t.Fatalf("no token printed on marked A: %v\n%s", err, out)
	}
	before := storeRows(t, dbPath)

	markedTwin := newMarkRoute(t, dir, "b-marked", unmarkedFixture())
	markedTwin.mark(t, "0dd0dd00-0000-4000-8000-0000000000b2")
	unmarkedTwin := newMarkRoute(t, dir, "b-unmarked", unmarkedFixture())
	for _, b := range []*markRoute{markedTwin, unmarkedTwin} {
		wantMarker := b.markerValue(t)
		installMarkRoutes(t, dir, b, b)
		out, err := runPrinted(ctx, t, dbPath, commands[0])
		if !errors.Is(err, api.ErrTargetUnverified) || !strings.Contains(err.Error(), "the supplied override token does not match") {
			t.Fatalf("a token printed on A was not refused on a twin: %v\n%s", err, out)
		}
		if b.markerValue(t) != wantMarker || len(b.preparesSent(t)) != 0 {
			t.Fatalf("the twin's marker changed or a marker write reached it: %q", b.markerValue(t))
		}
		noCommands(t, b.commands)
		if after := storeRows(t, dbPath); after != before {
			t.Fatalf("the refusal changed the store:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	}
	if b, err := readFile(paths[0]); err != nil || b != "changed-0\n" {
		t.Fatalf("a refused twin run restored transaction 0: %q %v", b, err)
	}
	if a.markerValue(t) != marker {
		t.Fatal("A's marker changed")
	}
	if _, rollbacks := agent.counts(); rollbacks != 1 {
		t.Fatalf("want only the first command's restore, got %d", rollbacks)
	}
}

// rollback --txn writes the marker over the connection its identity check
// used, and the rollback's own connection must then present that marker.
// When that connection reaches another machine, the run is refused before
// any restore, and the other machine never receives a marker write.
//
// @spec target-identity
// @ac AC-03
func TestCLIRollbackMarkerWriteAndWorkingConnectionMustBeOneMachine(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-03")
	ctx := context.Background()
	dbPath, paths, ids, _ := committedFixture(t, []*api.TargetIdentity{nil}, false)
	dir := filepath.Dir(dbPath)
	a := newMarkRoute(t, dir, "a", unmarkedFixture())
	b := newMarkRoute(t, dir, "b", unmarkedFixture())
	// The identity read and the marker write reach A; every later command
	// over a non-agent connection, the rollback's own included, reaches B.
	installCountedRoute(t, dir, a, 2, b, a)
	agent := installFakeAgent(t)
	before := storeRows(t, dbPath)

	out, err := runPrinted(ctx, t, dbPath, []string{"rollback", "--txn", ids[0].String(), "--host", "fixture.invalid", "--user", "fixture", "--accept-target", tokenFor(ids[0], unmarkedFixture())})
	if !errors.Is(err, api.ErrTargetUnverified) || !strings.Contains(err.Error(), "the supplied override token does not match") ||
		!strings.Contains(err.Error(), "Kensa wrote its instance marker "+targetid.MarkerPath+" with the value "+a.markerValue(t)+" to the machine its first identity read reached") ||
		strings.Contains(err.Error(), "to this machine") {
		t.Fatalf("a working connection to another machine was not refused, with the marker note: %v\n%s", err, out)
	}
	markedOnce(t, a)
	unmarkedUntouched(t, b)
	noCommands(t, a.commands)
	noCommands(t, b.commands)
	if _, rollbacks := agent.counts(); rollbacks != 0 {
		t.Fatal("a refused run restored through the agent")
	}
	expectFiles(t, paths, "changed")
	if after := storeRows(t, dbPath); after != before {
		t.Fatalf("the refusal changed the store:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// A target that cannot hold the marker is bound to the agent connection by
// machine-id and a complete host-key digest, keeping the token: the run
// restores when both connections read the same parts, and is refused when
// the agent connection reads another machine-id or digest, or when the
// digest is incomplete.
//
// @spec target-identity
// @ac AC-20
func TestCLIAcceptedTokenOnATargetThatCannotHoldAMarker(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-20")
	ctx := context.Background()
	otherMachineID := unmarkedFixture()
	otherMachineID.MachineID = "0123456789abcdef0123456789abcdef" // pragma: allowlist secret
	otherKeys := unmarkedFixture()
	otherKeys.HostKeysSHA256 = "replaced"
	incomplete := unmarkedFixture()
	incomplete.HostKeysSHA256 = ""
	incomplete.HostKeysUnreadable = true
	for _, tc := range []struct {
		name         string
		plain, agent api.TargetIdentity
		want         string
	}{
		{"agent connection reads another machine-id", unmarkedFixture(), otherMachineID, "reached a different machine"},
		{"agent connection reads other host keys", unmarkedFixture(), otherKeys, "reached a different machine"},
		{"host keys not all readable", incomplete, incomplete, "lacks a machine-id or a complete SSH host-key digest"},
		{"both connections read the same parts", unmarkedFixture(), unmarkedFixture(), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dbPath, paths, ids, _ := committedFixture(t, []*api.TargetIdentity{nil}, false)
			dir := filepath.Dir(dbPath)
			plain, agentRoute := newMarkRoute(t, dir, "plain", tc.plain), newMarkRoute(t, dir, "agent", tc.agent)
			plain.cannotHold, agentRoute.cannotHold = true, true
			installMarkRoutes(t, dir, plain, agentRoute)
			agent := installFakeAgent(t)
			before := storeRows(t, dbPath)
			out, err := runPrinted(ctx, t, dbPath, []string{"rollback", "--txn", ids[0].String(), "--host", "fixture.invalid", "--user", "fixture", "--accept-target", tokenFor(ids[0], tc.plain)})
			if len(plain.preparesSent(t)) != 1 || plain.markerValue(t) != "" {
				t.Fatalf("want one marker write attempt and no marker, got %d", len(plain.preparesSent(t)))
			}
			unmarkedUntouched(t, agentRoute)
			noCommands(t, plain.commands)
			noCommands(t, agentRoute.commands)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("matched parts were refused: %v\n%s", err, out)
				}
				expectFiles(t, paths, "before")
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "nothing was restored and the agent was not started") ||
				!strings.Contains(err.Error(), "the attempt to write Kensa's instance marker "+targetid.MarkerPath+" before this failure, on the machine its first identity read reached") {
				t.Fatalf("want a refusal naming %q: %v\n%s", tc.want, err, out)
			}
			if opened, _ := agent.counts(); opened != 0 {
				t.Fatal("the agent was started")
			}
			expectFiles(t, paths, "changed")
			if after := storeRows(t, dbPath); after != before {
				t.Fatalf("the refusal changed the store:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
	}
}

// Without the agent (KENSA_NO_AGENT=1) an accepted token never writes the
// marker: the PREPARE probe is never sent, and the run restores as before.
//
// @spec target-identity
// @ac AC-04
func TestCLIAcceptedTokenWithoutTheAgentWritesNoMarker(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-04")
	ctx := context.Background()
	t.Run("recover", func(t *testing.T) {
		dbPath, paths, ids, _ := interruptedFixture(t, []*api.TargetIdentity{nil}, false)
		dir := filepath.Dir(dbPath)
		a := newMarkRoute(t, dir, "a", unmarkedFixture())
		a.exec = true
		installMarkRoutes(t, dir, a, a)
		t.Setenv("KENSA_NO_AGENT", "1")
		if out, err := runPrinted(ctx, t, dbPath, []string{"recover", "--txn", ids[0].String(), "--host", "fixture.invalid", "--user", "fixture", "--accept-target", tokenFor(ids[0], unmarkedFixture())}); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		unmarkedUntouched(t, a)
		expectFiles(t, paths, "before")
	})
	t.Run("rollback", func(t *testing.T) {
		dbPath, paths, ids, _ := committedFixture(t, []*api.TargetIdentity{nil}, false)
		dir := filepath.Dir(dbPath)
		a := newMarkRoute(t, dir, "a", unmarkedFixture())
		a.exec = true
		installMarkRoutes(t, dir, a, a)
		t.Setenv("KENSA_NO_AGENT", "1")
		if out, err := runPrinted(ctx, t, dbPath, []string{"rollback", "--txn", ids[0].String(), "--host", "fixture.invalid", "--user", "fixture", "--accept-target", tokenFor(ids[0], unmarkedFixture())}); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		unmarkedUntouched(t, a)
		expectFiles(t, paths, "before")
	})
}

func readFile(p string) (string, error) {
	b, err := os.ReadFile(p)
	return string(b), err
}

// The marker is written only after every refusal the store decides for the
// run: each one below refuses with its own reason, no marker write reaches
// the machine, nothing runs on it, the agent is not started, and the store
// is unchanged.
//
// @spec target-identity
// @ac AC-04
// @ac AC-30
func TestCLIAcceptedTokenRefusesBeforeTheMarkerWrite(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-04\n// @ac AC-30")
	ctx := context.Background()
	type setup func(t *testing.T, dbPath string, ids []uuid.UUID)
	sqlEdit := func(query string, which int) setup {
		return func(t *testing.T, dbPath string, ids []uuid.UUID) { corrupt(t, dbPath, query, ids[which].String()) }
	}
	withStore := func(f func(t *testing.T, s *store.SQLite, ids []uuid.UUID)) setup {
		return func(t *testing.T, dbPath string, ids []uuid.UUID) {
			s, err := store.OpenSQLite(ctx, dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			f(t, s, ids)
		}
	}
	quiescenceUnknown := func(pending []int) setup {
		return withStore(func(t *testing.T, s *store.SQLite, ids []uuid.UUID) {
			if err := s.MarkQuiescenceUnknown(ctx, ids[0], store.Resolution{QuiescenceUnknown: true, WorkQuiescenceUnknown: true, Pending: pending}); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, tc := range []struct {
		name      string
		verb      string
		entries   int // recover: interrupted entries, oldest first; the one acted on is last
		committed int // rollback: committed transactions; the one acted on is the first
		ack       bool
		edit      setup
		want      string
	}{
		{name: "recover: pre-states cannot be loaded", verb: "recover", entries: 1,
			edit: sqlEdit(`UPDATE pre_states SET state_json='{bad' WHERE transaction_id=?`, 0), want: string(engine.FindingPreStatesUnloadable)},
		{name: "recover: journal and pre-states disagree", verb: "recover", entries: 1,
			edit: sqlEdit(`UPDATE recover_journal SET intent_json='[{"Index":0,"Mechanism":"no_such_mechanism"}]' WHERE txn_id=?`, 0), want: "no_such_mechanism"},
		{name: "recover: safety record cannot be read", verb: "recover", entries: 1,
			edit: func(t *testing.T, dbPath string, ids []uuid.UUID) {
				quiescenceUnknown([]int{0})(t, dbPath, ids)
				corrupt(t, dbPath, `UPDATE transaction_resolution SET pending_json='[0,' WHERE txn_id=?`, ids[0].String())
			}, want: "safety record"},
		{name: "recover: pending indices do not match the bundle", verb: "recover", entries: 1,
			edit: quiescenceUnknown([]int{7}), want: "pending restoration indices do not match the captured bundle"},
		{name: "recover: newer entry with steps to restore", verb: "recover", entries: 2,
			edit: func(t *testing.T, dbPath string, ids []uuid.UUID) {}, want: "recover it first, on the machine it recorded, then this one"},
		{name: "recover: another transaction's retained deadman work", verb: "recover", entries: 2,
			edit: withStore(func(t *testing.T, s *store.SQLite, ids []uuid.UUID) {
				// The other entry is the older one, so no newer entry refuses.
				if err := s.RecordDeadman(ctx, ids[1], []store.DeadmanLeg{{Scheduler: "systemd-run", JobID: "kensa-rollback-other"}}, time.Time{}); err != nil {
					t.Fatal(err)
				}
			}), want: "has retained deadman work"},
		{name: "recover: quiescence unknown without the acknowledgment", verb: "recover", entries: 1,
			edit: quiescenceUnknown([]int{0}), want: "remote completion is unknown"},
		{name: "recover: acknowledgment of an entry that is not flagged", verb: "recover", entries: 1, ack: true,
			edit: func(t *testing.T, dbPath string, ids []uuid.UUID) {}, want: "is not marked quiescence unknown"},
		{name: "rollback: another unfinished transaction on the host", verb: "rollback", committed: 1,
			edit: withStore(func(t *testing.T, s *store.SQLite, ids []uuid.UUID) {
				if err := s.PrepareTransaction(ctx, api.JournalEntry{TxnID: uuid.New(), HostID: "fixture.invalid", RuleID: "open", Transactional: true, Phase: "applying", CreatedAt: time.Now().UTC()}, nil); err != nil {
					t.Fatal(err)
				}
			}), want: "unfinished"},
		{name: "rollback: safety record cannot be read", verb: "rollback", committed: 1,
			edit: sqlEdit(`UPDATE transaction_resolution SET pending_json='[0,' WHERE txn_id=?`, 0), want: "load rollback safety"},
		{name: "rollback: quiescence unknown", verb: "rollback", committed: 1,
			edit: sqlEdit(`UPDATE transaction_resolution SET resolved=0, quiescence_unknown=1 WHERE txn_id=?`, 0), want: "remote quiescence unknown"},
		{name: "rollback: pending steps that cannot be restored", verb: "rollback", committed: 1,
			edit: sqlEdit(`UPDATE transaction_resolution SET resolved=0, pending_json='[7]' WHERE txn_id=?`, 0), want: "cannot all be restored by Kensa"},
		{name: "rollback: a newer transaction on the host may hold a change", verb: "rollback", committed: 2,
			edit: func(t *testing.T, dbPath string, ids []uuid.UUID) {}, want: "newer transactions on the same host may still hold changes made over it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dbPath string
			var paths []string
			var ids []uuid.UUID
			var target uuid.UUID
			if tc.verb == "recover" {
				identities := make([]*api.TargetIdentity, tc.entries)
				dbPath, paths, ids, _ = interruptedFixture(t, identities, false)
				// Acted on: the newest entry, except where a newer one must
				// refuse it.
				target = ids[len(ids)-1]
				if strings.Contains(tc.name, "newer entry") {
					target = ids[0]
				}
				if strings.Contains(tc.name, "retained deadman") {
					ids[0], ids[1] = ids[1], ids[0]
				}
			} else {
				dbPath, paths, ids, _ = committedFixture(t, make([]*api.TargetIdentity, tc.committed), false)
				target = ids[0]
			}
			tc.edit(t, dbPath, ids)
			dir := filepath.Dir(dbPath)
			a := newMarkRoute(t, dir, "a", unmarkedFixture())
			installMarkRoutes(t, dir, a, a)
			agent := installFakeAgent(t)
			before := storeRows(t, dbPath)
			args := []string{tc.verb, "--txn", target.String(), "--host", "fixture.invalid", "--user", "fixture", "--accept-target", tokenFor(target, unmarkedFixture())}
			if tc.ack {
				args = append(args, "--acknowledge-quiescence")
			}
			out, err := runPrinted(ctx, t, dbPath, args)
			if err == nil || !strings.Contains(err.Error()+out, tc.want) {
				t.Fatalf("want a refusal naming %q: %v\n%s", tc.want, err, out)
			}
			unmarkedUntouched(t, a)
			noCommands(t, a.commands)
			if opened, _ := agent.counts(); opened != 0 {
				t.Fatal("the agent was started")
			}
			expectFiles(t, paths, "changed")
			if after := storeRows(t, dbPath); after != before {
				t.Fatalf("the refusal changed the store:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
	}
}
