package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

// Default recovery on a machine without an instance marker, with two
// interrupted entries recorded without identity, prints only the newest
// entry's command and then the recovery to run again: in agent mode that
// command writes the marker, which changes the other entry's token. Run
// literally, the printed output restores both entries, and every printed
// transaction command succeeds.
//
// @spec target-identity
// @ac AC-29
func TestCLIRecoverOnAnUnmarkedMachinePrintsOneTokenCommandAtATime(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-29")
	ctx := context.Background()
	dbPath, paths, ids, _ := interruptedFixture(t, []*api.TargetIdentity{nil, nil}, false)
	dir := filepath.Dir(dbPath)
	a := newMarkRoute(t, dir, "a", unmarkedFixture())
	installMarkRoutes(t, dir, a, a)
	agent := installFakeAgent(t)

	queue := [][]string{{"recover", "--host", "fixture.invalid", "--user", "fixture"}}
	listings := 0
	for steps := 0; len(queue) > 0; steps++ {
		if steps > 10 {
			t.Fatal("the printed output did not lead to an end")
		}
		words := queue[0]
		queue = queue[1:]
		wasMarked := a.markerValue(t) != ""
		out, err := runPrinted(ctx, t, dbPath, words)
		if strings.Contains(" "+strings.Join(words, " ")+" ", " --txn ") {
			if err != nil {
				t.Fatalf("printed command %v failed: %v\n%s", words, err, out)
			}
			continue
		}
		listings++
		if err == nil {
			continue
		}
		commands := printedCommands(t, out, dbPath)
		txns, reruns := 0, 0
		for _, c := range commands {
			if strings.Contains(" "+strings.Join(c, " ")+" ", " --txn ") {
				txns++
			} else {
				reruns++
			}
		}
		if !wasMarked && (txns != 1 || reruns != 1 || !strings.Contains(out, "this machine has no Kensa instance marker")) {
			t.Fatalf("an unmarked machine must print one transaction command, then the recovery to run again: %v\n%s", err, out)
		}
		// The one command printed is the newest entry's.
		if !wasMarked && !strings.Contains(" "+strings.Join(commands[0], " ")+" ", " --txn "+ids[len(ids)-1].String()+" ") {
			t.Fatalf("the command printed on an unmarked machine is not the newest entry's: %v\n%s", commands[0], out)
		}
		queue = append(queue, commands...)
	}
	markedOnce(t, a)
	if opened, rollbacks := agent.counts(); rollbacks != 2 || opened < 1 {
		t.Fatalf("want two restores through the agent, got %d opened and %d restores", opened, rollbacks)
	}
	expectFiles(t, paths, "before")
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, id := range ids {
		if rec, err := s.Get(ctx, id); err != nil || rec.Status != api.StatusRecovered {
			t.Fatalf("entry %s was not recorded recovered: %+v %v", id, rec, err)
		}
	}
	if listings < 2 {
		t.Fatalf("want the recovery listed again after the first command, got %d listings", listings)
	}
}

// An acknowledgment given for an interrupted entry that is not flagged is
// not repeated in the command its identity refusal prints, so that command
// runs as printed instead of failing as "not marked quiescence unknown".
//
// @spec target-identity
// @ac AC-29
func TestCLIRecoverPrintsTheAcknowledgmentOnlyForAFlaggedEntry(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-29")
	ctx := context.Background()
	dbPath, paths, ids, _ := interruptedFixture(t, []*api.TargetIdentity{nil}, false)
	dir := filepath.Dir(dbPath)
	a := newMarkRoute(t, dir, "a", unmarkedFixture())
	installMarkRoutes(t, dir, a, a)
	installFakeAgent(t)

	out, err := runPrinted(ctx, t, dbPath, []string{"recover", "--host", "fixture.invalid", "--user", "fixture", "--txn", ids[0].String(), "--acknowledge-quiescence"})
	commands := printedCommands(t, out, dbPath)
	if err == nil || len(commands) != 1 || strings.Contains(strings.Join(commands[0], " "), "--acknowledge-quiescence") {
		t.Fatalf("want one printed command without the acknowledgment: %v\n%s", err, out)
	}
	if out, err := runPrinted(ctx, t, dbPath, commands[0]); err != nil {
		t.Fatalf("the printed command failed: %v\n%s", err, out)
	}
	expectFiles(t, paths, "before")
}

// On a host that answers the identity read without an identity, rollback
// --start does not say the host has no marker that a command could write:
// nothing can be written there. In agent mode it prints no command, since
// the agent cannot be bound to such a host, and names KENSA_NO_AGENT=1;
// without the agent it lists every transaction's command, newest first.
//
// @spec target-identity
// @ac AC-29
func TestCLIRollbackStartOnAHostWithoutAnIdentity(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-29")
	ctx := context.Background()
	dbPath, _, _, sessID := committedFixture(t, []*api.TargetIdentity{nil, nil}, true)
	dir := filepath.Dir(dbPath)
	a := newMarkRoute(t, dir, "a", unmarkedFixture())
	a.noIdentity = true
	installMarkRoutes(t, dir, a, a)
	agent := installFakeAgent(t)
	start := []string{"rollback", "--start", sessID.String(), "--host", "fixture.invalid", "--user", "fixture"}

	out, err := runPrinted(ctx, t, dbPath, start)
	if err == nil || len(printedCommands(t, out, dbPath)) != 0 || strings.Contains(out, "no Kensa instance marker") ||
		!strings.Contains(out+err.Error(), "answered the identity read without an identity") || !strings.Contains(out+err.Error(), "KENSA_NO_AGENT=1") ||
		!strings.Contains(err.Error(), "/etc/audit/audit.rules.prev") {
		t.Fatalf("agent mode on a host without an identity: %v\n%s", err, out)
	}
	if opened, _ := agent.counts(); opened != 0 {
		t.Fatal("the refused run started the agent")
	}
	unmarkedUntouched(t, a)

	t.Setenv("KENSA_NO_AGENT", "1")
	out, err = runPrinted(ctx, t, dbPath, start)
	commands := printedCommands(t, out, dbPath)
	if err == nil || len(commands) != 2 || strings.Contains(out, "no Kensa instance marker") || !strings.Contains(out, "      KENSA_NO_AGENT=1 kensa ") {
		t.Fatalf("without the agent every command must be listed, with KENSA_NO_AGENT=1: %v\n%s", err, out)
	}
	for _, c := range commands {
		if !strings.Contains(" "+strings.Join(c, " ")+" ", " --txn ") {
			t.Fatalf("a listed command is not a transaction's: %v\n%s", c, out)
		}
	}
	unmarkedUntouched(t, a)
}

// Without the agent no instance marker is written, so no printed command
// changes another entry's token: default recovery on an unmarked machine
// lists every token command, each carrying KENSA_NO_AGENT=1, and following
// them restores every entry with no marker written.
//
// @spec target-identity
// @ac AC-29
func TestCLIRecoverWithoutTheAgentListsEveryTokenCommand(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-29")
	ctx := context.Background()
	dbPath, paths, ids, _ := interruptedFixture(t, []*api.TargetIdentity{nil, nil}, false)
	dir := filepath.Dir(dbPath)
	a := newMarkRoute(t, dir, "a", unmarkedFixture())
	a.exec = true
	installMarkRoutes(t, dir, a, a)
	t.Setenv("KENSA_NO_AGENT", "1")

	out, err := runPrinted(ctx, t, dbPath, []string{"recover", "--host", "fixture.invalid", "--user", "fixture"})
	commands := printedCommands(t, out, dbPath)
	if err == nil || len(commands) != 2 || strings.Contains(out, "Kensa's instance marker first") ||
		!strings.Contains(out, "      KENSA_NO_AGENT=1 kensa ") {
		t.Fatalf("without the agent every token command must be listed with KENSA_NO_AGENT=1: %v\n%s", err, out)
	}
	for _, c := range commands {
		if !strings.Contains(" "+strings.Join(c, " ")+" ", " --txn ") {
			t.Fatalf("a listed command is not a transaction's: %v\n%s", c, out)
		}
		if out, err := runPrinted(ctx, t, dbPath, c); err != nil {
			t.Fatalf("printed command %v failed: %v\n%s", c, err, out)
		}
	}
	unmarkedUntouched(t, a)
	expectFiles(t, paths, "before")
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, id := range ids {
		if rec, err := s.Get(ctx, id); err != nil || rec.Status != api.StatusRecovered {
			t.Fatalf("entry %s was not recorded recovered: %+v %v", id, rec, err)
		}
	}
}

// A token command printed by default recovery for a flagged entry (unknown
// quiescence or recorded deadman legs), in a run without the
// acknowledgment, is refused as printed until the acknowledgment is added;
// the output says so, and running it as printed changes nothing.
//
// @spec target-identity
// @ac AC-29
func TestCLIRecoverSaysAFlaggedEntryNeedsTheAcknowledgment(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-29")
	ctx := context.Background()
	dbPath, paths, _, _ := interruptedFixture(t, []*api.TargetIdentity{nil}, true)
	dir := filepath.Dir(dbPath)
	a := newMarkRoute(t, dir, "a", unmarkedFixture())
	installMarkRoutes(t, dir, a, a)
	agent := installFakeAgent(t)

	out, err := runPrinted(ctx, t, dbPath, []string{"recover", "--host", "fixture.invalid", "--user", "fixture"})
	commands := printedCommands(t, out, dbPath)
	if err == nil || len(commands) != 1 || strings.Contains(strings.Join(commands[0], " "), "--acknowledge-quiescence") ||
		!strings.Contains(out, "recovery refuses this entry without --acknowledge-quiescence") {
		t.Fatalf("a flagged entry's command must come with the acknowledgment line: %v\n%s", err, out)
	}
	out, err = runPrinted(ctx, t, dbPath, commands[0])
	if err == nil || !strings.Contains(err.Error()+out, "--acknowledge-quiescence") {
		t.Fatalf("the command as printed was not refused for the acknowledgment: %v\n%s", err, out)
	}
	unmarkedUntouched(t, a)
	if opened, rollbacks := agent.counts(); opened != 0 || rollbacks != 0 {
		t.Fatalf("a refused command opened the agent (%d) or restored (%d)", opened, rollbacks)
	}
	expectFiles(t, paths, "changed")
}

// An entry restored now whose recorded deadman legs are its only flag
// cancels them first, so recovery needs no acknowledgment for it: its token
// command is printed without --acknowledge-quiescence and without the line
// that says it is refused without it.
//
// @spec target-identity
// @ac AC-29
func TestCLIRecoverDoesNotAskTheAcknowledgmentForLegsAlone(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-29")
	ctx := context.Background()
	dbPath, paths, ids, _ := interruptedFixture(t, []*api.TargetIdentity{nil}, false)
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RecordDeadman(ctx, ids[0], []store.DeadmanLeg{{Scheduler: "systemd-run", JobID: "kensa-rollback-cli"}}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if m, err := s.LoadResolution(ctx, ids[0]); err != nil || m == nil || m.QuiescenceUnknown || len(m.DeadmanLegs) != 1 {
		t.Fatalf("the fixture is not legs only: %+v %v", m, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(dbPath)
	a := newMarkRoute(t, dir, "a", unmarkedFixture())
	installMarkRoutes(t, dir, a, a)
	agent := installFakeAgent(t)

	out, err := runPrinted(ctx, t, dbPath, []string{"recover", "--host", "fixture.invalid", "--user", "fixture"})
	commands := printedCommands(t, out, dbPath)
	if err == nil || len(commands) != 1 || strings.Contains(strings.Join(commands[0], " "), "--acknowledge-quiescence") ||
		strings.Contains(out, "without --acknowledge-quiescence") {
		t.Fatalf("an entry with legs alone was said to need the acknowledgment: %v\n%s", err, out)
	}
	unmarkedUntouched(t, a)
	if opened, rollbacks := agent.counts(); opened != 0 || rollbacks != 0 {
		t.Fatalf("a refused recovery opened the agent (%d) or restored (%d)", opened, rollbacks)
	}
	expectFiles(t, paths, "changed")
}

// An entry whose quiescence is unknown and that has no recorded legs needs
// the acknowledgment too: its token command comes with the line, and run as
// printed it is refused with nothing changed.
//
// @spec target-identity
// @ac AC-29
func TestCLIRecoverAsksTheAcknowledgmentForUnknownQuiescenceWithoutLegs(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-29")
	ctx := context.Background()
	dbPath, paths, ids, _ := interruptedFixture(t, []*api.TargetIdentity{nil}, false)
	s, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkQuiescenceUnknown(ctx, ids[0], store.Resolution{QuiescenceUnknown: true, WorkQuiescenceUnknown: true, Pending: []int{0}}); err != nil {
		t.Fatal(err)
	}
	if m, err := s.LoadResolution(ctx, ids[0]); err != nil || m == nil || !m.QuiescenceUnknown || len(m.DeadmanLegs) != 0 {
		t.Fatalf("the fixture is not unknown quiescence without legs: %+v %v", m, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(dbPath)
	a := newMarkRoute(t, dir, "a", unmarkedFixture())
	installMarkRoutes(t, dir, a, a)
	agent := installFakeAgent(t)

	out, err := runPrinted(ctx, t, dbPath, []string{"recover", "--host", "fixture.invalid", "--user", "fixture"})
	commands := printedCommands(t, out, dbPath)
	if err == nil || len(commands) != 1 || strings.Contains(strings.Join(commands[0], " "), "--acknowledge-quiescence") ||
		!strings.Contains(out, "recovery refuses this entry without --acknowledge-quiescence") {
		t.Fatalf("an entry with unknown quiescence and no legs must come with the acknowledgment line: %v\n%s", err, out)
	}
	out, err = runPrinted(ctx, t, dbPath, commands[0])
	if err == nil || !strings.Contains(err.Error()+out, "--acknowledge-quiescence") {
		t.Fatalf("the command as printed was not refused for the acknowledgment: %v\n%s", err, out)
	}
	unmarkedUntouched(t, a)
	if opened, rollbacks := agent.counts(); opened != 0 || rollbacks != 0 {
		t.Fatalf("a refused command opened the agent (%d) or restored (%d)", opened, rollbacks)
	}
	expectFiles(t, paths, "changed")
}
