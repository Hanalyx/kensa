package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/detect"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/internal/targetid"
)

// A target whose capability or OS read is not an answer is refused before
// agent-mode remediation writes its instance marker or opens the agent.
//
// @spec target-identity
// @ac AC-26
func TestCLIRemediateDetectsTheColdTargetBeforeAgentSetup(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-26")
	for _, tc := range []struct {
		name       string
		capability bool
		os         bool
		marked     bool
		command    string
	}{
		{name: "unmarked-capability", capability: true, command: "sshd_config.d"},
		{name: "unmarked-os", os: true, command: "KENSA_OSRELEASE_ABSENT"},
		{name: "marked-capability", capability: true, marked: true, command: "sshd_config.d"},
		{name: "marked-os", os: true, marked: true, command: "KENSA_OSRELEASE_ABSENT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			dbPath := filepath.Join(dir, "store.db")
			s, err := store.OpenSQLite(ctx, dbPath)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			rules := filepath.Join(dir, "rules")
			if err := os.Mkdir(rules, 0o700); err != nil {
				t.Fatal(err)
			}
			targetPath := filepath.Join(dir, "changed-by-rule")
			writeFileRule(t, rules, "detect-before-agent", targetPath, "")
			target := newMarkRoute(t, dir, "target", unmarkedFixture())
			wantMarker := ""
			var wantMarkerBytes []byte
			if tc.marked {
				wantMarker = "44444444-4444-4444-8444-444444444444"
				target.mark(t, wantMarker)
				wantMarkerBytes, err = os.ReadFile(target.marker)
				if err != nil {
					t.Fatal(err)
				}
			}
			target.failCapability = tc.capability
			target.failOS = tc.os
			installMarkRoutes(t, dir, target, target)
			detectBeforeAgent = detectRemediationTarget
			agent := installFakeAgent(t)
			before := storeRows(t, dbPath)

			code, _, stderr := runCLICapture(t, "--db", dbPath, "remediate",
				"--host", "fixture.invalid", "--user", "fixture",
				"--rules-dir", rules)
			if code == 0 || !strings.Contains(stderr, "no rule was checked or changed") {
				t.Fatalf("detection failure did not refuse the remediation: exit %d\n%s", code, stderr)
			}
			if tc.marked {
				gotMarkerBytes, err := os.ReadFile(target.marker)
				if err != nil {
					t.Fatal(err)
				}
				if got := target.markerValue(t); got != wantMarker || !slices.Equal(gotMarkerBytes, wantMarkerBytes) || len(target.preparesSent(t)) != 0 {
					t.Fatalf("detection failure changed the existing marker: got=%q bytes=%q prepares=%d", got, gotMarkerBytes, len(target.preparesSent(t)))
				}
			} else {
				unmarkedUntouched(t, target)
			}
			if opened, rollbacks := agent.counts(); opened != 0 || rollbacks != 0 {
				t.Fatalf("detection failure reached the agent: opened=%d rollbacks=%d", opened, rollbacks)
			}
			if after := storeRows(t, dbPath); after != before {
				t.Fatalf("detection failure changed the store:\nbefore:\n%s\nafter:\n%s", before, after)
			}
			commands, err := os.ReadFile(target.commands)
			if err != nil || !strings.Contains(string(commands), tc.command) {
				t.Fatalf("the intended failed read did not run: %q %v", commands, err)
			}
			if strings.Contains(string(commands), "scp ") {
				t.Fatalf("detection failure attempted an agent install: %q", commands)
			}
			if _, err := os.Stat(targetPath); !os.IsNotExist(err) {
				t.Fatalf("a target change appeared: %v", err)
			}
		})
	}
}

type detectionOrder struct {
	api.Transport
	commands []string
}

func (r *detectionOrder) Run(ctx context.Context, command string) (*api.CommandResult, error) {
	r.commands = append(r.commands, command)
	return r.Transport.Run(ctx, command)
}

// Successful cold-target detection completes on the identity connection
// before the marker write. A later agent-connection mismatch still refuses
// before openAgent.
//
// @spec target-identity
// @ac AC-26
func TestCLIRemediateColdTargetDetectionOrderAndBinding(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-26")
	ctx := context.Background()
	for _, tc := range []struct {
		name        string
		wrongTarget bool
	}{
		{name: "one-machine"},
		{name: "wrong-agent-target", wrongTarget: true},
	} {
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
			rules := filepath.Join(dir, "rules")
			if err := os.Mkdir(rules, 0o700); err != nil {
				t.Fatal(err)
			}
			writeMinimalRule(t, rules, "rule.yml", "detect-order")
			plain := newMarkRoute(t, dir, "plain", unmarkedFixture())
			agentRoute := plain
			if tc.wrongTarget {
				agentRoute = newMarkRoute(t, dir, "agent", *otherMachine())
			}
			installMarkRoutes(t, dir, plain, agentRoute)
			detectBeforeAgent = detectRemediationTarget
			agent := installFakeAgent(t)
			before := storeRows(t, dbPath)

			original := connectIdentity
			var observed *detectionOrder
			connectIdentity = func(ctx context.Context, host api.HostConfig) (api.Transport, error) {
				transport, err := original(ctx, host)
				if err != nil {
					return nil, err
				}
				observed = &detectionOrder{Transport: transport}
				return observed, nil
			}
			t.Cleanup(func() { connectIdentity = original })

			code, _, stderr := runCLICapture(t, "--db", dbPath, "remediate",
				"--host", "fixture.invalid", "--user", "fixture",
				"--rules-dir", rules)
			if observed == nil {
				t.Fatal("identity connection was not opened")
			}
			capability := slices.IndexFunc(observed.commands, func(command string) bool {
				return strings.Contains(command, "/etc/ssh/sshd_config.d")
			})
			osRead := slices.Index(observed.commands, detect.OSReleaseCommand)
			marker := slices.IndexFunc(observed.commands, func(command string) bool {
				return strings.Contains(command, targetid.ProbeTag+" prepare")
			})
			if capability < 0 || osRead <= capability || marker <= osRead {
				t.Fatalf("detection did not precede the marker: capability=%d os=%d marker=%d\n%q", capability, osRead, marker, observed.commands)
			}
			markedOnce(t, plain)
			opened, rollbacks := agent.counts()
			if tc.wrongTarget {
				if code == 0 || !strings.Contains(stderr, "agent connection reached a different machine") {
					t.Fatalf("wrong target was not refused: exit %d\n%s", code, stderr)
				}
				if opened != 0 || rollbacks != 0 {
					t.Fatalf("wrong target opened the agent: opened=%d rollbacks=%d", opened, rollbacks)
				}
				unmarkedUntouched(t, agentRoute)
				if after := storeRows(t, dbPath); after != before {
					t.Fatalf("wrong-target binding changed the store:\nbefore:\n%s\nafter:\n%s", before, after)
				}
			} else if opened != 1 || rollbacks != 0 {
				t.Fatalf("successful binding did not reach one agent open: exit=%d opened=%d rollbacks=%d\n%s", code, opened, rollbacks, stderr)
			}
		})
	}
}
