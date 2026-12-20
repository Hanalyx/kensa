package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/dispatcher"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
	"github.com/Hanalyx/kensa/internal/targetid"
	"github.com/Hanalyx/kensa/internal/transport/sshtest"
)

// unmarkedFixture is the fixture machine's machine-id and host keys with no
// instance marker.
func unmarkedFixture() api.TargetIdentity {
	id := engine.FakeTargetIdentity
	id.InstanceID = ""
	return id
}

// markRoute is one machine an ssh stand-in reaches. It answers the identity
// probe with its machine-id and host keys and the instance marker kept in
// its marker file, if any. A PREPARE probe is logged, and on a machine
// without a marker it stores the UUID the probe carries, as the real probe
// does; with cannotHold it answers as a target that cannot hold a marker.
// Every other command is logged and fails, or with exec runs on this
// machine (for fixtures whose files live under the test's directory).
type markRoute struct {
	id                         api.TargetIdentity
	marker, prepares, commands string
	cannotHold, exec           bool
	// failCapability and failOS model a lost SSH command during the
	// corresponding read-only detection phase.
	failCapability, failOS bool
	// noIdentity answers every identity probe with exit 1 and no output,
	// as a target that answers without an identity.
	noIdentity bool
	// unreadableMarker answers the read probe as a target whose instance
	// marker exists but this account cannot read.
	unreadableMarker bool
	// anotherWriter answers a marker write as if another writer's marker
	// was already in place: the read back finds a marker Kensa did not
	// write.
	anotherWriter bool
}

func newMarkRoute(t *testing.T, dir, name string, id api.TargetIdentity) *markRoute {
	t.Helper()
	id.InstanceID = ""
	r := &markRoute{id: id, marker: filepath.Join(dir, name+".marker"), prepares: filepath.Join(dir, name+".prepares"), commands: filepath.Join(dir, name+".commands")}
	for _, p := range []string{r.marker, r.prepares, r.commands} {
		if strings.ContainsAny(p, "'\"$`\\") {
			t.Skip("temporary path needs quoting: " + p)
		}
		_ = os.Remove(p)
	}
	return r
}

// mark gives the machine the instance marker m, as an earlier run would.
func (r *markRoute) mark(t *testing.T, m string) {
	t.Helper()
	if err := os.WriteFile(r.marker, []byte(m+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (r *markRoute) fragment() string {
	answer := engine.FakeProbeResult(targetid.ProbeTag+" read", &r.id).Stdout
	if strings.ContainsAny(answer, "'") {
		panic("fixture probe answer needs quoting")
	}
	prepare := "  printf '%s\\n' \"$last\" >> '" + r.prepares + "'\n"
	switch {
	case r.noIdentity:
		prepare += "  echo 'no identity here' >&2; exit 1;;\n"
	case r.cannotHold:
		prepare += "  echo 'cannot write in /var/lib/kensa' >&2; exit " + strconv.Itoa(targetid.CannotHoldExit) + ";;\n"
	case r.anotherWriter:
		prepare += "  if [ ! -s '" + r.marker + "' ]; then echo 99999999-9999-4999-8999-999999999999 > '" + r.marker + "'; fi;;\n"
	default:
		prepare += "  if [ ! -s '" + r.marker + "' ]; then printf '%s' \"$last\" | tr -c '0-9a-f-' '\\n' | awk 'length($0) == 36 && substr($0, 9, 1) == \"-\" && substr($0, 24, 1) == \"-\" { print; exit }' > '" + r.marker + "'; fi;;\n"
	}
	read := "  if [ -s '" + r.marker + "' ]; then printf 'instance_id=%s\\n' \"$(cat '" + r.marker + "')\"; fi\n" +
		"  printf '%s\\n' '" + answer + "'; exit 0;;\n"
	if r.noIdentity {
		read = "  echo 'no identity here' >&2; exit 1;;\n"
	}
	if r.unreadableMarker {
		read = "  printf 'instance_unreadable=1\\n'\n  printf '%s\\n' '" + answer + "'; exit 0;;\n"
	}
	frag := "case \"$last\" in *'" + targetid.ProbeTag + " prepare'*)\n" + prepare + "esac\n" +
		"case \"$last\" in *'" + targetid.ProbeTag + "'*)\n" + read + "esac\n"
	if r.exec {
		return frag + "exec sh -c \"$last\"\n"
	}
	if r.failOS {
		frag += "case \"$last\" in *KENSA_OSRELEASE_ABSENT*) printf '%s\\n' \"$last\" >> '" + r.commands + "'; exit 255;; esac\n"
	} else {
		// The os-release read answers as a machine without the file, so OS
		// detection succeeds, gates nothing, and the run reaches the rules.
		frag += "case \"$last\" in *KENSA_OSRELEASE_ABSENT*) echo KENSA_OSRELEASE_ABSENT; exit 0;; esac\n"
	}
	code := "97"
	if r.failCapability {
		code = "255"
	}
	return frag + "printf '%s\\n' \"$last\" >> '" + r.commands + "'; exit " + code + "\n"
}

// markerValue is the machine's instance marker, or "" when it has none.
func (r *markRoute) markerValue(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(r.marker)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// preparesSent is the PREPARE probes the machine received.
func (r *markRoute) preparesSent(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(r.prepares)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return strings.Split(string(b), targetid.ProbeTag+" prepare")[1:]
}

const standInHead = "#!/bin/sh\n" + sshtest.MasterShell + "kensa_master \"$@\"\nfor arg do last=$arg; done\nkensa_unwrap\n"

// installMarkRoutes makes the agent's connection, whose ControlPath carries
// the "agent" socket tag, reach agent, and every other connection reach
// plain; the two may be one machine. Agent mode is on. scp, which only the
// real agent bootstrap uses, is logged to agent's commands and fails.
func installMarkRoutes(t *testing.T, dir string, plain, agent *markRoute) {
	t.Helper()
	withoutAgentDetection(t)
	installMarkRoutesWithDetection(t, dir, plain, agent)
}

// installMarkRoutesWithDetection installs the same routes without replacing
// detectBeforeAgent. The cold-target detection tests use it so they exercise
// the production initializer, including any accidental no-op assigned there.
func installMarkRoutesWithDetection(t *testing.T, dir string, plain, agent *markRoute) {
	t.Helper()
	installShim(t, dir, standInHead+"case \"$*\" in *'/m-agent '*)\n"+agent.fragment()+";;\nesac\n"+plain.fragment())
	if err := os.WriteFile(filepath.Join(dir, "scp"), []byte("#!/bin/sh\nprintf 'scp %s\\n' \"$*\" >> '"+agent.commands+"'\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KENSA_NO_AGENT", "")
}

// installCountedRoute is installMarkRoutes where the first n identity
// probes over the non-agent connections reach first and every later
// command over them reaches rest.
func installCountedRoute(t *testing.T, dir string, first *markRoute, n int, rest, agent *markRoute) {
	t.Helper()
	withoutAgentDetection(t)
	counter := filepath.Join(dir, "probes")
	if strings.ContainsAny(counter, "'\"$`\\") {
		t.Skip("temporary path needs quoting: " + counter)
	}
	count := "case \"$last\" in *'" + targetid.ProbeTag + "'*) n=$(cat '" + counter + "' 2>/dev/null || echo 0); echo $((n+1)) > '" + counter + "';; esac\n"
	installShim(t, dir, standInHead+"case \"$*\" in *'/m-agent '*)\n"+agent.fragment()+";;\nesac\n"+count+
		"if [ \"$(cat '"+counter+"' 2>/dev/null || echo 0)\" -le "+strconv.Itoa(n)+" ]; then\n"+first.fragment()+"fi\n"+rest.fragment())
	if err := os.WriteFile(filepath.Join(dir, "scp"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KENSA_NO_AGENT", "")
}

// Existing identity fixtures predate the cold-target detection phase and
// use their command log to mean a command outside identity binding. Keep
// those focused tests scoped. The cold-target detection tests use the
// detection-enabled helper.
func withoutAgentDetection(t *testing.T) {
	t.Helper()
	original := detectBeforeAgent
	detectBeforeAgent = func(context.Context, api.Transport) error { return nil }
	t.Cleanup(func() { detectBeforeAgent = original })
}

// fakeAgent stands in for the on-host agent once the agent channel check
// passed: it restores file_content steps on this machine, where the
// fixtures' files live, and refuses everything else.
type fakeAgent struct {
	mu        sync.Mutex
	opened    int
	rollbacks int
}

func installFakeAgent(t *testing.T) *fakeAgent {
	t.Helper()
	f := &fakeAgent{}
	old := openAgent
	openAgent = func(context.Context, api.Transport, string, dispatcher.Options) (engine.AgentClient, func(), error) {
		f.mu.Lock()
		f.opened++
		f.mu.Unlock()
		return f, func() {}, nil
	}
	t.Cleanup(func() { openAgent = old })
	return f
}

func (f *fakeAgent) counts() (opened, rollbacks int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.opened, f.rollbacks
}

func (f *fakeAgent) Apply(context.Context, string, api.Params, *api.PreState) (*api.StepResult, error) {
	return nil, errors.New("fake agent: unexpected apply")
}

// Capture reads a file_content step's state on this machine, as the agent
// does on its host: the engine reads back each restored step.
func (f *fakeAgent) Capture(ctx context.Context, mechanism string, params api.Params) (*api.PreState, error) {
	if mechanism != "file_content" {
		return nil, errors.New("fake agent: unexpected mechanism " + mechanism)
	}
	return filecontent.New().Capture(ctx, local.New(), params)
}

func (f *fakeAgent) Rollback(ctx context.Context, pre api.PreState) (*api.RollbackResult, error) {
	if pre.Mechanism != "file_content" {
		return nil, errors.New("fake agent: unexpected mechanism " + pre.Mechanism)
	}
	f.mu.Lock()
	f.rollbacks++
	f.mu.Unlock()
	return filecontent.New().Rollback(ctx, local.New(), &pre)
}

func (f *fakeAgent) ArmDeadman(context.Context, string, int64, []string) (int64, error) {
	return 0, errors.New("fake agent: unexpected deadman arm")
}

func (f *fakeAgent) CancelDeadman(context.Context, string) (bool, error) {
	return false, errors.New("fake agent: unexpected deadman cancel")
}

// printedCommands is every kensa command a refusal printed, in order, as
// the arguments after "kensa" with a --db for dbPath removed.
func printedCommands(t *testing.T, out, dbPath string) [][]string {
	t.Helper()
	var commands [][]string
	for _, line := range strings.Split(out, "\n") {
		// A command printed in direct SSH mode carries KENSA_NO_AGENT=1;
		// it must be printed only when the run itself was in that mode.
		if rest, ok := strings.CutPrefix(line, "      KENSA_NO_AGENT=1 kensa "); ok {
			if os.Getenv("KENSA_NO_AGENT") != "1" {
				t.Fatalf("a command printed in agent mode carries KENSA_NO_AGENT=1: %s", line)
			}
			line = "      kensa " + rest
		} else if strings.HasPrefix(line, "      kensa ") && os.Getenv("KENSA_NO_AGENT") == "1" {
			t.Fatalf("a command printed in direct SSH mode lacks KENSA_NO_AGENT=1: %s", line)
		}
		if !strings.HasPrefix(line, "      kensa ") {
			continue
		}
		words := strings.Fields(line)[1:]
		if len(words) >= 2 && words[0] == "--db" {
			if words[1] != dbPath {
				t.Fatalf("a printed command names another store: %s", line)
			}
			words = words[2:]
		}
		commands = append(commands, words)
	}
	return commands
}

// runPrinted runs one printed command with --quiet and returns its stderr
// and its error.
func runPrinted(ctx context.Context, t *testing.T, dbPath string, words []string) (string, error) {
	t.Helper()
	var err error
	out := captureStderr(t, func() {
		args := append(append([]string{}, words[1:]...), "--quiet")
		switch words[0] {
		case "rollback":
			err = runRollback(ctx, dbPath, args)
		case "recover":
			err = runRecover(ctx, dbPath, args)
		default:
			t.Fatalf("printed command is not a rollback or a recover: %v", words)
		}
	})
	return out, err
}

// tokenFor is the token a refusal of txn prints for an unmarked fixture
// machine observed as id, with nothing recorded.
func tokenFor(txn uuid.UUID, id api.TargetIdentity) string {
	return targetid.Compare(txn, nil, targetid.Observed, engine.FakeObservedIdentity(id)).Token
}
