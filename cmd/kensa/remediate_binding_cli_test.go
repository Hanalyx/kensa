package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/dispatcher"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/store"
)

// Agent-mode remediation binds the agent before any agent file is copied:
// a read-only connection like the transactions' and the agent's own
// connection must reach one machine, and new work must be admitted there.
// A gate refusal, two machines with markers, or two machines without one
// refuse the whole run with no agent command, no PREPARE probe, no marker
// written and the store unchanged. One machine, with or without a marker,
// passes the binding and reaches the agent's bootstrap, still with no
// marker written.
//
// @spec target-identity
// @ac AC-26
func TestCLIRemediateBindsTheAgentBeforeInstallingIt(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-26")
	ctx := context.Background()
	other := *otherMachine()
	for _, tc := range []struct {
		name               string
		unfinished         bool
		plain, agent       api.TargetIdentity
		plainMark, agentMk string
		want               string
		reachesAgent       bool
		noIdentity         bool
		unreadableMarker   bool
	}{
		{name: "an unfinished entry on the host refuses before the agent", unfinished: true,
			plain: unmarkedFixture(), agent: unmarkedFixture(), plainMark: cliFixtureIdentity().InstanceID, agentMk: cliFixtureIdentity().InstanceID,
			want: "This refuses the whole remediation, rules that already pass included"},
		{name: "two machines with markers", plain: unmarkedFixture(), agent: other, plainMark: cliFixtureIdentity().InstanceID, agentMk: other.InstanceID,
			want: "the agent connection reached a different machine from the one whose identity was checked"},
		{name: "two machines without markers", plain: unmarkedFixture(), agent: other,
			want: "the agent connection reached a different machine from the one whose identity was checked"},
		{name: "an identity that cannot be read", plain: unmarkedFixture(), agent: unmarkedFixture(), noIdentity: true,
			want: "agent mode: target fixture.invalid cannot be bound to one machine for the agent: its identity could not be read"},
		{name: "a marker that cannot be read", plain: unmarkedFixture(), agent: unmarkedFixture(), unreadableMarker: true,
			want: "agent mode: target fixture.invalid cannot be bound to one machine for the agent: its instance marker /var/lib/kensa/instance-id is present but cannot be read by this account (run it again with --sudo"},
		{name: "no marker and no machine-id", plain: func() api.TargetIdentity { id := unmarkedFixture(); id.MachineID = ""; return id }(), agent: unmarkedFixture(),
			want: "agent mode: target fixture.invalid cannot be bound to one machine for the agent: it has no instance marker yet, and its identity"},
		{name: "one machine with a marker", plain: unmarkedFixture(), agent: unmarkedFixture(), plainMark: cliFixtureIdentity().InstanceID, agentMk: cliFixtureIdentity().InstanceID, reachesAgent: true},
		{name: "one machine without a marker", plain: unmarkedFixture(), agent: unmarkedFixture(), reachesAgent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dbPath string
			if tc.unfinished {
				dbPath, _, _, _ = interruptedFixture(t, []*api.TargetIdentity{cliFixtureIdentity()}, false)
			} else {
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
			plain, agent := newMarkRoute(t, dir, "plain", tc.plain), newMarkRoute(t, dir, "agent", tc.agent)
			if tc.plainMark != "" {
				plain.mark(t, tc.plainMark)
			}
			if tc.agentMk != "" {
				agent.mark(t, tc.agentMk)
			}
			plain.noIdentity = tc.noIdentity
			plain.unreadableMarker = tc.unreadableMarker
			installMarkRoutes(t, dir, plain, agent)
			before := storeRows(t, dbPath)

			code, out, errOut := runCLICapture(t, "--db", dbPath, "remediate", "--host", "fixture.invalid", "--user", "fixture", "--rules-dir", rules)
			if code == 0 {
				t.Fatalf("remediation did not stop: %s\n%s", out, errOut)
			}
			if tc.reachesAgent {
				if b, _ := os.ReadFile(agent.commands); len(b) == 0 || strings.Contains(errOut, remediateNotStarted) {
					t.Fatalf("the binding refused one machine; the agent bootstrap was not reached:\n%s\nagent route:\n%s", errOut, b)
				}
			} else {
				if !strings.Contains(errOut, tc.want) || !strings.Contains(errOut, remediateNotStarted) ||
					(strings.Contains(tc.want, "cannot be bound") && !strings.Contains(errOut, remediateNoAgentRoute)) {
					t.Fatalf("want a refusal naming %q and %q:\n%s", tc.want, remediateNotStarted, errOut)
				}
				noCommands(t, agent.commands)
				noCommands(t, plain.commands)
			}
			if len(plain.preparesSent(t)) != 0 || len(agent.preparesSent(t)) != 0 {
				t.Fatal("a PREPARE probe was sent")
			}
			if plain.markerValue(t) != tc.plainMark || agent.markerValue(t) != tc.agentMk {
				t.Fatalf("a marker was written: plain %q, agent %q", plain.markerValue(t), agent.markerValue(t))
			}
			if after := storeRows(t, dbPath); after != before {
				t.Fatalf("the store changed:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
	}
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
