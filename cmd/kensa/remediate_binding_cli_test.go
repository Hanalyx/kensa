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
	"github.com/Hanalyx/kensa/internal/agent/dispatcher"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/store"
)

// Agent-mode remediation binds the agent before any agent file is copied:
// a connection like the transactions' and the agent's own connection must
// reach one machine, and new work must be admitted there. A target with no
// instance marker is marked first, once, by the PREPARE write, and then
// bound by all three parts; a refusal after that write says the marker is
// the only change. Two machines, or two clones of one image, are refused
// with no agent command and the store unchanged; one machine, marked or
// not, with or without a machine-id, reaches the agent's bootstrap. A
// marker that cannot be written refuses, with no unmarked binding.
//
// @spec target-identity
// @ac AC-26
func TestCLIRemediateBindsTheAgentBeforeInstallingIt(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-26")
	ctx := context.Background()
	other := *otherMachine()
	noMachineID := unmarkedFixture()
	noMachineID.MachineID = ""
	marked := cliFixtureIdentity().InstanceID
	for _, tc := range []struct {
		name                         string
		unfinished, retained         bool
		plain, agent                 api.TargetIdentity
		plainMark, agentMk           string
		same                         bool // one machine: both connections reach the same route
		want                         string
		reachesAgent, writesMarker   bool
		noIdentity, unreadableMarker bool
		cannotHold, malformed        bool
		agentNoIdentity              bool
	}{
		{name: "an unfinished entry on a marked host refuses before the agent", unfinished: true,
			plain: unmarkedFixture(), agent: unmarkedFixture(), plainMark: marked, agentMk: marked,
			want: "This refuses the whole remediation, rules that already pass included"},
		{name: "retained deadman work on an unmarked host refuses before the marker write", retained: true, same: true,
			plain: unmarkedFixture(), want: "has retained deadman work"},
		{name: "an unfinished entry on an unmarked host refuses before the marker write", unfinished: true, same: true,
			plain: unmarkedFixture(),
			want:  "This refuses the whole remediation, rules that already pass included"},
		{name: "two machines with markers", plain: unmarkedFixture(), agent: other, plainMark: marked, agentMk: other.InstanceID,
			want: "the agent connection reached a different machine from the one whose identity was checked"},
		{name: "two machines without markers", plain: unmarkedFixture(), agent: other, writesMarker: true,
			want: "the agent connection reached a different machine from the one whose identity was checked"},
		{name: "two clones of one image without markers", plain: unmarkedFixture(), agent: unmarkedFixture(), writesMarker: true,
			want: "the agent connection reached a different machine from the one whose identity was checked"},
		{name: "an agent connection whose identity cannot be read, after the marker write", plain: unmarkedFixture(), agent: unmarkedFixture(), agentNoIdentity: true, writesMarker: true,
			want: "agent mode: the agent connection's target identity is no-identity"},
		{name: "an identity that cannot be read", plain: unmarkedFixture(), agent: unmarkedFixture(), noIdentity: true,
			want: "agent mode: target fixture.invalid cannot be bound to one machine for the agent: its identity could not be read"},
		{name: "a marker that cannot be read", plain: unmarkedFixture(), agent: unmarkedFixture(), unreadableMarker: true,
			want: "agent mode: target fixture.invalid cannot be bound to one machine for the agent: its instance marker /var/lib/kensa/instance-id is present but cannot be read by this account (run it again with --sudo"},
		{name: "a marker that cannot be written", plain: unmarkedFixture(), same: true, cannotHold: true,
			want: "agent mode: target fixture.invalid cannot be bound to one machine for the agent: Kensa could not write and read back its instance marker /var/lib/kensa/instance-id"},
		{name: "a malformed marker", plain: unmarkedFixture(), plainMark: "not-a-uuid", same: true, malformed: true,
			want: "is present but does not hold a valid instance id, and Kensa never replaces it; it was left unchanged; once you have checked it is not another tool's file, remove it by hand, or, if it is this machine's own damaged Kensa marker, write back the instance id its earlier transactions recorded"},
		{name: "one machine with a marker", plain: unmarkedFixture(), plainMark: marked, same: true, reachesAgent: true},
		{name: "one machine without a marker", plain: unmarkedFixture(), same: true, reachesAgent: true, writesMarker: true},
		{name: "one machine without a marker or a machine-id", plain: noMachineID, same: true, reachesAgent: true, writesMarker: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dbPath string
			switch {
			case tc.unfinished:
				dbPath, _, _, _ = interruptedFixture(t, []*api.TargetIdentity{cliFixtureIdentity()}, false)
			case tc.retained:
				var ids []uuid.UUID
				dbPath, _, ids, _ = interruptedFixture(t, []*api.TargetIdentity{cliFixtureIdentity()}, false)
				s, err := store.OpenSQLite(ctx, dbPath)
				if err != nil {
					t.Fatal(err)
				}
				if err := s.RecordDeadman(ctx, ids[0], []store.DeadmanLeg{{Scheduler: "agent", JobID: ids[0].String(), BootID: "b"}}, time.Time{}); err != nil {
					t.Fatal(err)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
			default:
				dbPath = filepath.Join(t.TempDir(), "store.db")
				s, err := store.OpenSQLite(ctx, dbPath)
				if err != nil {
					t.Fatal(err)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
			}
			dir := filepath.Dir(dbPath)
			rules := filepath.Join(dir, "rules")
			if err := os.MkdirAll(rules, 0o700); err != nil {
				t.Fatal(err)
			}
			writeMinimalRule(t, rules, "a.yml", "rule-a")
			plain := newMarkRoute(t, dir, "plain", tc.plain)
			agent := plain
			if !tc.same {
				agent = newMarkRoute(t, dir, "agent", tc.agent)
			}
			if tc.plainMark != "" {
				plain.mark(t, tc.plainMark)
			}
			if tc.agentMk != "" && !tc.same {
				agent.mark(t, tc.agentMk)
			}
			plain.noIdentity = tc.noIdentity
			plain.unreadableMarker = tc.unreadableMarker
			plain.cannotHold = tc.cannotHold
			if !tc.same {
				agent.noIdentity = tc.agentNoIdentity
			}
			installMarkRoutes(t, dir, plain, agent)
			before := storeRows(t, dbPath)

			code, out, errOut := runCLICapture(t, "--db", dbPath, "remediate", "--host", "fixture.invalid", "--user", "fixture", "--rules-dir", rules)
			if code == 0 {
				t.Fatalf("remediation did not stop: %s\n%s", out, errOut)
			}
			done := remediateNotStarted
			if tc.writesMarker || tc.cannotHold {
				done = remediateAfterMark
			}
			if tc.reachesAgent {
				if b, _ := os.ReadFile(agent.commands); len(b) == 0 || strings.Contains(errOut, remediateNotStarted) || strings.Contains(errOut, remediateAfterMark) {
					t.Fatalf("the binding refused one machine; the agent bootstrap was not reached:\n%s\nagent route:\n%s", errOut, b)
				}
			} else {
				if !strings.Contains(errOut, tc.want) || !strings.Contains(errOut, done) ||
					(strings.Contains(tc.want, "cannot be bound") && !strings.Contains(errOut, remediateNoAgentRoute)) {
					t.Fatalf("want a refusal naming %q and %q:\n%s", tc.want, done, errOut)
				}
				if strings.Contains(errOut, "nothing was written") || strings.Contains(errOut, "nothing was restored") || (done == remediateAfterMark && strings.Contains(errOut, remediateNotStarted)) {
					t.Fatalf("a refusal after the marker write says nothing was changed:\n%s", errOut)
				}
				noCommands(t, agent.commands)
				noCommands(t, plain.commands)
			}
			if done == remediateAfterMark && !tc.reachesAgent && !strings.Contains(errOut, "nothing on the host was changed outside Kensa's own directory /var/lib/kensa: only Kensa's instance marker (/var/lib/kensa/instance-id), the directory itself if it was missing, and, if the write was cut off, a temporary /var/lib/kensa/.instance-id.* file") {
				t.Fatalf("a refusal after the marker write does not name the marker's directory:\n%s", errOut)
			}
			if tc.malformed && strings.Contains(errOut, "--sudo") {
				t.Fatalf("a malformed marker's refusal points to --sudo, which cannot help:\n%s", errOut)
			}
			wantWrites := 0
			if tc.writesMarker || tc.cannotHold || tc.malformed {
				wantWrites = 1
			}
			if got := len(plain.preparesSent(t)); got != wantWrites {
				t.Fatalf("want %d marker write(s) over the identity connection, got %d", wantWrites, got)
			}
			if !tc.same && len(agent.preparesSent(t)) != 0 {
				t.Fatal("a marker write reached the agent's connection")
			}
			switch got := plain.markerValue(t); {
			case tc.writesMarker && (got == "" || got == tc.plainMark):
				t.Fatalf("no new marker was written: %q", got)
			case !tc.writesMarker && got != tc.plainMark:
				t.Fatalf("a marker was written: %q", got)
			}
			if !tc.same && agent.markerValue(t) != tc.agentMk {
				t.Fatalf("the agent's machine was marked: %q", agent.markerValue(t))
			}
			if after := storeRows(t, dbPath); after != before {
				t.Fatalf("the store changed:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
	}
}

// Two machines made from one image share their machine-id and SSH host
// keys. Each binding run alone on one of them marks it with its own marker,
// so the two get distinct identities, and a run whose two connections then
// reach one each is refused with no further marker write.
//
// @spec target-identity
// @ac AC-26
func TestCLIRemediateTellsClonesOfOneImageApart(t *testing.T) {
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
	a, b := newMarkRoute(t, dir, "a", unmarkedFixture()), newMarkRoute(t, dir, "b", unmarkedFixture())
	run := func(plain, agent *markRoute) string {
		installMarkRoutes(t, dir, plain, agent)
		_, _, errOut := runCLICapture(t, "--db", dbPath, "remediate", "--host", "fixture.invalid", "--user", "fixture", "--rules-dir", rules)
		return errOut
	}
	for _, m := range []*markRoute{a, b} {
		if errOut := run(m, m); strings.Contains(errOut, remediateAfterMark) || strings.Contains(errOut, remediateNotStarted) {
			t.Fatalf("one clone alone was refused:\n%s", errOut)
		}
	}
	ma, mb := a.markerValue(t), b.markerValue(t)
	if ma == "" || mb == "" || ma == mb {
		t.Fatalf("the clones were not given distinct markers: %q, %q", ma, mb)
	}
	for _, m := range []*markRoute{a, b} {
		if err := os.Remove(m.commands); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	errOut := run(a, b)
	if !strings.Contains(errOut, "the agent connection reached a different machine from the one whose identity was checked") || !strings.Contains(errOut, remediateNotStarted) {
		t.Fatalf("two marked clones were not told apart:\n%s", errOut)
	}
	if a.markerValue(t) != ma || b.markerValue(t) != mb || len(a.preparesSent(t)) != 1 || len(b.preparesSent(t)) != 1 {
		t.Fatal("a marker was written again or replaced")
	}
	noCommands(t, a.commands)
	noCommands(t, b.commands)
}

// captureAgent stands in for the on-host agent in a remediation: it
// captures file_content on this machine and refuses everything else.
type captureAgent struct{ fakeAgent }

func (c *captureAgent) Capture(ctx context.Context, mechanism string, params api.Params) (*api.PreState, error) {
	if mechanism != "file_content" {
		return nil, errors.New("capture agent: unexpected mechanism " + mechanism)
	}
	return filecontent.New().Capture(ctx, local.New(), params)
}

// Each transaction of an agent-mode remediation must reach, at PREPARE, the
// machine the agent was bound to: when the transaction connection resolves
// to another machine after the binding, the transaction is refused before
// its journal write and the target file is unchanged; on the bound machine
// PREPARE goes on.
//
// @spec target-identity
// @ac AC-26
func TestCLIRemediateBindsEachPrepareToTheAgentsMachine(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-26")
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		another bool
	}{{"prepare on another machine", true}, {"prepare on the bound machine", false}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dbPath := filepath.Join(dir, "store.db")
			s, err := store.OpenSQLite(ctx, dbPath)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(dir, "target")
			if err := os.WriteFile(target, []byte("before\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			rules := filepath.Join(dir, "rules")
			if err := os.MkdirAll(rules, 0o700); err != nil {
				t.Fatal(err)
			}
			rule := "id: rule-a\ntitle: binding fixture\ndescription: d\nrationale: r\nseverity: low\ncategory: system\ntags: [test]\n\nplatforms:\n  - family: rhel\n    min_version: 8\n\nimplementations:\n  - default: true\n    check:\n      method: command\n      run: \"false\"\n      expected_exit: 0\n    remediation:\n      mechanism: file_content\n      path: \"" + target + "\"\n      content: \"after\\n\"\n"
			if err := os.WriteFile(filepath.Join(rules, "a.yml"), []byte(rule), 0o600); err != nil {
				t.Fatal(err)
			}
			bound := newMarkRoute(t, dir, "bound", unmarkedFixture())
			bound.mark(t, cliFixtureIdentity().InstanceID)
			rest := bound
			if tc.another {
				o := *otherMachine()
				rest = newMarkRoute(t, dir, "rest", o)
				rest.mark(t, o.InstanceID)
			}
			// The binding's read is the first identity probe over a
			// connection other than the agent's; every later one, PREPARE's
			// included, reaches rest.
			installCountedRoute(t, dir, bound, 1, rest, bound)
			agent := &captureAgent{}
			old := openAgent
			openAgent = func(context.Context, api.Transport, string, dispatcher.Options) (engine.AgentClient, func(), error) {
				return agent, func() {}, nil
			}
			t.Cleanup(func() { openAgent = old })

			_, out, errOut := runCLICapture(t, "--db", dbPath, "remediate", "--host", "fixture.invalid", "--user", "fixture", "--rules-dir", rules)
			refused := strings.Contains(out+errOut, "different machine from the one the agent was bound to")
			if tc.another != refused {
				rc, _ := os.ReadFile(rest.commands)
				bc, _ := os.ReadFile(bound.commands)
				t.Fatalf("binding refusal %v, want %v:\nstdout %d bytes:\n%s\nstderr:\n%s\nrest prepares %d, bound prepares %d\nrest commands:\n%s\nbound commands:\n%s", refused, tc.another, len(out), out, errOut, len(rest.preparesSent(t)), len(bound.preparesSent(t)), rc, bc)
			}
			if len(rest.preparesSent(t)) == 0 {
				t.Fatal("no PREPARE probe reached the transaction connection")
			}
			if b, _ := os.ReadFile(target); string(b) != "before\n" && tc.another {
				t.Fatalf("the target changed: %q", b)
			}
		})
	}
}

// A failed marker write offers --sudo only when the target could not hold
// the marker. Another writer's marker is not fixed by privilege, so that
// refusal names a plain rerun instead.
//
// @spec target-identity
// @ac AC-26
func TestCLIRemediateOffersSudoOnlyWhenTheMarkerWriteWasDenied(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-26")
	ctx := context.Background()
	for _, tc := range []struct {
		name                      string
		cannotHold, anotherWriter bool
		want, notWant             string
	}{
		{name: "denied", cannotHold: true, want: "if the write was denied, run it again with --sudo, or as root"},
		{name: "another writer's marker", anotherWriter: true, want: "found another marker", notWant: "--sudo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			r.cannotHold, r.anotherWriter = tc.cannotHold, tc.anotherWriter
			installMarkRoutes(t, dir, r, r)
			code, _, errOut := runCLICapture(t, "--db", dbPath, "remediate", "--host", "fixture.invalid", "--user", "fixture", "--rules-dir", rules)
			if code == 0 || !strings.Contains(errOut, tc.want) || !strings.Contains(errOut, remediateAfterMark) ||
				(tc.notWant != "" && strings.Contains(errOut, tc.notWant)) {
				t.Fatalf("want a refusal naming %q and not %q:\n%s", tc.want, tc.notWant, errOut)
			}
			noCommands(t, r.commands)
		})
	}
}
