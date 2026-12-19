package deadman

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	agentdeadman "github.com/Hanalyx/kensa/internal/agent/deadman"
	"github.com/Hanalyx/kensa/internal/handler"
	_ "github.com/Hanalyx/kensa/internal/handlers/filecontent"
	_ "github.com/Hanalyx/kensa/internal/handlers/filepermissions"
)

// runScript builds the deadman script for preStates exactly as Arm does,
// moves its lock and fired marker into a temporary directory, and runs it
// under sh. It returns the script's exit code and output.
func runScript(t *testing.T, preStates []api.PreState) (int, string) {
	t.Helper()
	a := New(0, handler.Default())
	cmds, err := a.collectRollbackCommands(preStates)
	if err != nil {
		t.Fatalf("collectRollbackCommands: %v", err)
	}
	txn := uuid.New()
	script := buildScript(txn, cmds)
	tmp := t.TempDir()
	for old, repl := range map[string]string{
		fmt.Sprintf("LOCK=%s/", lockDir):     "LOCK=" + tmp + "/",
		"FIRED=" + firedMarkerPath(txn):      "FIRED=" + tmp + "/fired",
		fmt.Sprintf("mkdir -p %s ", lockDir): "mkdir -p " + tmp + " ",
	} {
		if !strings.Contains(script, old) {
			t.Fatalf("script has no %q", old)
		}
		script = strings.Replace(script, old, repl, 1)
	}
	path := filepath.Join(tmp, "rollback.sh")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("sh", path).CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, string(out)
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatalf("stat %s: %v", p, err)
	}
	return fi.Mode().Perm()
}

// findStep records members as a find capture would, at mode 0644 with the
// test user's ids, and leaves the files at 0600 as Apply would.
func findStep(t *testing.T, index int, root string, names []string) api.PreState {
	t.Helper()
	uid, gid := strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
	files := make([]interface{}, 0, len(names))
	for _, n := range names {
		p := filepath.Join(root, n)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o600); err != nil {
			t.Fatal(err)
		}
		files = append(files, map[string]interface{}{"path": p, "mode": "0644", "owner": "x", "uid": uid, "group": "x", "gid": gid})
	}
	return api.PreState{StepIndex: index, Mechanism: "file_permissions", Capturable: true, Data: map[string]interface{}{
		"find_based": true, "find_paths": []interface{}{root}, "files": files}}
}

// contentStep records a file_content pre-state whose rollback writes
// "original\n" back to p at mode 0644.
func contentStep(t *testing.T, index int, p string) api.PreState {
	t.Helper()
	if err := os.WriteFile(p, []byte("applied\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return api.PreState{StepIndex: index, Mechanism: "file_content", Capturable: true, Data: map[string]interface{}{
		"path": p, "file_existed": true, "leaf_checked": true, "content": "original\n", "mode": "0644",
		"owner": "x", "group": "x", "uid": strconv.Itoa(os.Getuid()), "gid": strconv.Itoa(os.Getgid())}}
}

func longNames(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%04d-%s", i, strings.Repeat("m", 200))
	}
	return out
}

// The deadman script runs every step's rollback, in order, when one of them
// is a find-based restore: a find restore command ends only itself, so the
// step rolled back after it still runs.
// @spec deadman-timer
// @ac AC-02
func TestDeadmanScript_FindStepDoesNotEndTheScript(t *testing.T) {
	t.Run("deadman-timer/AC-02", func(t *testing.T) {})
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "cfg")
	// Rollback runs in reverse: the find step (index 1) first, then the
	// content step (index 0).
	pre := []api.PreState{contentStep(t, 0, cfg), findStep(t, 1, root, []string{"a", "b"})}
	code, out := runScript(t, pre)
	if code != 0 {
		t.Errorf("script exit %d, want 0:\n%s", code, out)
	}
	for _, n := range []string{"a", "b"} {
		if m := mode(t, filepath.Join(root, n)); m != 0o644 {
			t.Errorf("find member %s is %v, want 0644", n, m)
		}
	}
	if got, _ := os.ReadFile(cfg); string(got) != "original\n" {
		t.Errorf("the step after the find step was not rolled back: %q\n%s", got, out)
	}
}

// A find selection large enough to need several restore commands is
// restored whole by the deadman script, run here directly. On a host, a
// shell-mode deadman is refused, with the host unchanged, whenever its quoted
// script is over the per-argument exec limit, which depends on --sudo and on
// path length; large find rollbacks are then recovered only by the agent
// deadman.
// @spec deadman-timer
// @ac AC-02
func TestDeadmanScript_MultiChunkFindRestoresEveryMember(t *testing.T) {
	t.Run("deadman-timer/AC-02", func(t *testing.T) {})
	root := t.TempDir()
	names := longNames(400)
	pre := []api.PreState{findStep(t, 0, root, names)}
	a := New(0, handler.Default())
	cmds, err := a.collectRollbackCommands(pre)
	if err != nil {
		t.Fatal(err)
	}
	restores := 0
	for _, c := range cmds {
		if strings.Contains(c, "KENSA_RESTORED") {
			restores++
		}
	}
	if restores < 2 {
		t.Fatalf("the selection fits one restore command (%d); the test needs several", restores)
	}
	code, out := runScript(t, pre)
	if code != 0 {
		t.Errorf("script exit %d, want 0:\n%.2000s", code, out)
	}
	for _, n := range names {
		if m := mode(t, filepath.Join(root, n)); m != 0o644 {
			t.Errorf("member %.10s… is %v, want 0644 (%d restore commands)", n, m, restores)
		}
	}
}

// A restore command that fails stops the deadman script with a non-zero
// exit: the later restore commands and the steps after it do not run.
// @spec deadman-timer
// @ac AC-02
func TestDeadmanScript_FailingFindChunkStopsTheScript(t *testing.T) {
	t.Run("deadman-timer/AC-02", func(t *testing.T) {})
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "cfg")
	names := longNames(400)
	pre := []api.PreState{contentStep(t, 0, cfg), findStep(t, 1, root, names)}
	// A member of the first restore command becomes a symbolic link after
	// capture, so its restore is refused. (A member that vanishes instead is
	// skipped as removed since capture, which is not a failure.)
	victim := filepath.Join(root, names[1])
	if err := os.Remove(victim); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(cfg, victim); err != nil {
		t.Fatal(err)
	}
	code, out := runScript(t, pre)
	if code == 0 {
		t.Errorf("script exit 0, want non-zero:\n%.2000s", out)
	}
	if m := mode(t, filepath.Join(root, names[len(names)-1])); m != 0o600 {
		t.Errorf("a member of a later restore command was restored (%v) after a failed one", m)
	}
	if got, _ := os.ReadFile(cfg); string(got) != "applied\n" {
		t.Errorf("the step after the failed find step ran: %q", got)
	}
}

// linkedMember replaces member name of a find step under root with a link
// to a 0600 file outside the root after capture, and
// returns that file.
func linkedMember(t *testing.T, dir, root, name string) string {
	t.Helper()
	outside := filepath.Join(dir, "outside")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o600); err != nil {
		t.Fatal(err)
	}
	m := filepath.Join(root, name)
	if err := os.Remove(m); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, m); err != nil {
		t.Fatal(err)
	}
	return outside
}

// The agent deadman runs each recorded rollback command on its own and goes
// on after a failed one, so a find member swapped for a link after capture
// must be refused inside the restore command itself: the file the link
// points to keeps its mode. The shell-script deadman, which stops at the
// first failure, is the control.
// @spec deadman-timer
// @ac AC-02
func TestDeadman_LinkedFindMemberIsNotFollowed(t *testing.T) {
	t.Run("deadman-timer/AC-02", func(t *testing.T) {})
	for _, via := range []string{"agent", "script"} {
		t.Run(via, func(t *testing.T) {
			dir := t.TempDir()
			root := filepath.Join(dir, "root")
			if err := os.Mkdir(root, 0o755); err != nil {
				t.Fatal(err)
			}
			cfg := filepath.Join(dir, "cfg")
			pre := []api.PreState{contentStep(t, 0, cfg), findStep(t, 1, root, []string{"a", "b"})}
			outside := linkedMember(t, dir, root, "b")
			if via == "script" {
				if code, out := runScript(t, pre); code == 0 {
					t.Errorf("script exit 0, want the link refusal:\n%s", out)
				}
			} else {
				cmds, err := New(0, handler.Default()).collectRollbackCommands(pre)
				if err != nil {
					t.Fatal(err)
				}
				a := agentdeadman.New()
				if _, err := a.ArmDeadman(uuid.NewString(), 50*time.Millisecond, cmds); err != nil {
					t.Fatalf("ArmDeadman: %v", err)
				}
				deadline := time.Now().Add(30 * time.Second)
				for a.ActiveCount() > 0 && time.Now().Before(deadline) {
					time.Sleep(20 * time.Millisecond)
				}
				if a.ActiveCount() > 0 {
					t.Fatal("the agent deadman did not finish")
				}
			}
			if m := mode(t, outside); m != 0o600 {
				t.Errorf("the file outside the root, reached through a member link, is %v, want 0600", m)
			}
		})
	}
}

// A member that no longer exists when the deadman script runs is skipped as
// removed since capture: the script succeeds and restores every other member.
// @spec engine-transaction
// @ac AC-76
func TestDeadmanScript_RemovedFindMemberIsSkipped(t *testing.T) {
	t.Run("engine-transaction/AC-76/the deadman script skips a removed member", func(t *testing.T) {
		root := t.TempDir()
		names := longNames(400)
		pre := []api.PreState{findStep(t, 0, root, names)}
		if err := os.Remove(filepath.Join(root, names[1])); err != nil {
			t.Fatal(err)
		}
		code, out := runScript(t, pre)
		if code != 0 {
			t.Fatalf("script exit %d, want 0:\n%.2000s", code, out)
		}
		for i, n := range names {
			if i == 1 {
				continue
			}
			if m := mode(t, filepath.Join(root, n)); m != 0o644 {
				t.Errorf("member %.10s… is %v, want 0644", n, m)
			}
		}
	})
}
