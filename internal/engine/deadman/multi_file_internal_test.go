package deadman

import (
	"context"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	agentdeadman "github.com/Hanalyx/kensa/internal/agent/deadman"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handler"
	_ "github.com/Hanalyx/kensa/internal/handlers/configsetdropin"
	_ "github.com/Hanalyx/kensa/internal/handlers/cronjob"
	_ "github.com/Hanalyx/kensa/internal/handlers/dconfset"
	_ "github.com/Hanalyx/kensa/internal/handlers/kernelmoduledisable"
	_ "github.com/Hanalyx/kensa/internal/handlers/pammodulearg"
	_ "github.com/Hanalyx/kensa/internal/handlers/sysctlset"
)

// runAgent arms the real agent deadman with the rollback commands recorded
// for preStates and waits until it has run them.
func runAgent(t *testing.T, preStates []api.PreState) {
	t.Helper()
	cmds, err := New(0, handler.Default()).collectRollbackCommands(preStates)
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

func writeText(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readText(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// swapForLink replaces p with a link to a new file beside it and returns
// that file.
func swapForLink(t *testing.T, p string) string {
	t.Helper()
	target := p + ".elsewhere"
	writeText(t, target, "elsewhere")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	return target
}

// fakeTools puts stand-ins for dconf, sysctl and modprobe first on PATH; each
// appends its name and arguments to the returned file when it runs.
func fakeTools(t *testing.T) string {
	t.Helper()
	bin := t.TempDir()
	mark := filepath.Join(bin, "ran")
	for _, name := range []string{"dconf", "sysctl", "modprobe"} {
		body := "#!/bin/sh\necho \"" + name + " $*\" >> '" + mark + "'\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	return mark
}

func ran(t *testing.T, mark string) string {
	t.Helper()
	b, err := os.ReadFile(mark)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

// A rollback that restores several files checks all of them in every
// restore command, so a link at one file stops the restore of the others
// too, also in the agent deadman, which runs each recorded command alone
// and goes on after a failed one. Nothing of the step is restored, as in
// the shell-script deadman. The commands that follow a step's restores
// (dconf_set's cleanup and dconf update, sysctl_set's runtime write,
// kernel_module_disable's reload, config_set_dropin's removal of the
// directories it created) carry the same checks.
// @spec deadman-timer
// @ac AC-02
func TestDeadman_MultiFileStepRestoresNothingAfterALink(t *testing.T) {
	t.Run("deadman-timer/AC-02", func(t *testing.T) {})
	for _, via := range []string{"agent", "script"} {
		t.Run("pam_module_arg/"+via, func(t *testing.T) {
			dir := t.TempDir()
			a, b := filepath.Join(dir, "system-auth"), filepath.Join(dir, "password-auth")
			writeText(t, a, "applied-a")
			writeText(t, b, "applied-b")
			pre := []api.PreState{{StepIndex: 0, Mechanism: "pam_module_arg", Capturable: true, Data: map[string]interface{}{
				"files_content": map[string]interface{}{a: "orig-a", b: "orig-b"},
				"files_existed": map[string]interface{}{a: true, b: true}}}}
			target := swapForLink(t, b)
			if via == "agent" {
				runAgent(t, pre)
			} else if code, out := runScript(t, pre); code == 0 {
				t.Errorf("script exit 0, want the link refusal:\n%s", out)
			}
			if got := readText(t, a); got != "applied-a" {
				t.Errorf("the file without a link was restored to %q while its sibling was refused", got)
			}
			if got := readText(t, target); got != "elsewhere" {
				t.Errorf("the file behind the link changed: %q", got)
			}
		})
		t.Run("config_set_dropin-created-dirs/"+via, func(t *testing.T) {
			dir := t.TempDir()
			parent := filepath.Join(dir, "conf.d")
			created := filepath.Join(parent, "kensa")
			if err := os.MkdirAll(created, 0o755); err != nil {
				t.Fatal(err)
			}
			dropin := filepath.Join(created, "50-kensa.conf")
			pre := []api.PreState{{StepIndex: 0, Mechanism: "config_set_dropin", Capturable: true, Data: map[string]interface{}{
				"path": dropin, "file_existed": false, "prior_content": "", "created_dirs": created}}}
			// The parent becomes a link to a directory that holds an empty
			// directory of the same name.
			elsewhere := filepath.Join(dir, "elsewhere")
			if err := os.MkdirAll(filepath.Join(elsewhere, "kensa"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(parent); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(elsewhere, parent); err != nil {
				t.Fatal(err)
			}
			// The parent rule trusts a link root owns, so as root the link is
			// given to another user.
			if os.Geteuid() == 0 {
				if err := os.Lchown(parent, 65534, 65534); err != nil {
					t.Fatal(err)
				}
			}
			if via == "agent" {
				runAgent(t, pre)
			} else if code, out := runScript(t, pre); code == 0 {
				t.Errorf("script exit 0, want the link refusal:\n%s", out)
			}
			if _, err := os.Stat(filepath.Join(elsewhere, "kensa")); err != nil {
				t.Errorf("the directory behind the parent link was removed: %v", err)
			}
		})
		t.Run("dconf_set-created-profile/"+via, func(t *testing.T) {
			mark := fakeTools(t)
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "locks"), 0o755); err != nil {
				t.Fatal(err)
			}
			created := filepath.Join(dir, "created")
			if err := os.Mkdir(created, 0o755); err != nil {
				t.Fatal(err)
			}
			lock, snippet, profile := filepath.Join(dir, "locks", "lock"), filepath.Join(dir, "snippet"), filepath.Join(dir, "profile")
			writeText(t, lock, "applied-lock")
			writeText(t, snippet, "applied-snippet")
			writeText(t, profile, "applied-profile")
			pre := []api.PreState{{StepIndex: 0, Mechanism: "dconf_set", Capturable: true, Data: map[string]interface{}{
				"file_path": snippet, "prior_content": "orig-snippet", "file_existed": true,
				"lock_path": lock, "lock_content": "orig-lock", "lock_existed": true,
				"created_dirs": created, "db_dir": created, "profile_path": profile, "profile_existed": false}}}
			swapForLink(t, snippet)
			if via == "agent" {
				runAgent(t, pre)
			} else if code, out := runScript(t, pre); code == 0 {
				t.Errorf("script exit 0, want the link refusal:\n%s", out)
			}
			if _, err := os.Stat(created); err != nil {
				t.Errorf("the created directory was removed after the refusal: %v", err)
			}
			if _, err := os.Stat(profile); err != nil {
				t.Errorf("the profile was removed after the refusal: %v", err)
			}
			if r := ran(t, mark); strings.Contains(r, "dconf") {
				t.Errorf("dconf update ran after the refusal: %q", r)
			}
		})
		t.Run("sysctl_set/"+via, func(t *testing.T) {
			mark := fakeTools(t)
			persist := filepath.Join(t.TempDir(), "99-kensa.conf")
			writeText(t, persist, "applied")
			pre := []api.PreState{{StepIndex: 0, Mechanism: "sysctl_set", Capturable: true, Data: map[string]interface{}{
				"key": "kernel.kensa_test", "persist_file": persist, "runtime_value": "1",
				"persist_file_content": "orig", "persist_file_existed": true}}}
			target := swapForLink(t, persist)
			if via == "agent" {
				runAgent(t, pre)
			} else if code, out := runScript(t, pre); code == 0 {
				t.Errorf("script exit 0, want the link refusal:\n%s", out)
			}
			if r := ran(t, mark); strings.Contains(r, "sysctl") {
				t.Errorf("the runtime value was written after the refusal: %q", r)
			}
			if got := readText(t, target); got != "elsewhere" {
				t.Errorf("the file behind the link changed: %q", got)
			}
		})
		t.Run("kernel_module_disable/"+via, func(t *testing.T) {
			mark := fakeTools(t)
			dropin := filepath.Join(t.TempDir(), "kensa-test.conf")
			writeText(t, dropin, "install kensa_test_mod /bin/false")
			pre := []api.PreState{{StepIndex: 0, Mechanism: "kernel_module_disable", Capturable: true, Data: map[string]interface{}{
				"path": dropin, "file_existed": true, "prior_content": "orig", "module": "kensa_test_mod", "was_loaded": true}}}
			target := swapForLink(t, dropin)
			if via == "agent" {
				runAgent(t, pre)
			} else if code, out := runScript(t, pre); code == 0 {
				t.Errorf("script exit 0, want the link refusal:\n%s", out)
			}
			if r := ran(t, mark); strings.Contains(r, "modprobe") {
				t.Errorf("the module was reloaded after the refusal: %q", r)
			}
			if got := readText(t, target); got != "elsewhere" {
				t.Errorf("the file behind the link changed: %q", got)
			}
		})
		t.Run("dconf_set/"+via, func(t *testing.T) {
			dir := t.TempDir()
			lock, snippet := filepath.Join(dir, "lock"), filepath.Join(dir, "snippet")
			writeText(t, lock, "applied-lock")
			writeText(t, snippet, "applied-snippet")
			pre := []api.PreState{{StepIndex: 0, Mechanism: "dconf_set", Capturable: true, Data: map[string]interface{}{
				"file_path": snippet, "prior_content": "orig-snippet", "file_existed": true,
				"lock_path": lock, "lock_content": "orig-lock", "lock_existed": true}}}
			target := swapForLink(t, snippet)
			if via == "agent" {
				runAgent(t, pre)
			} else if code, out := runScript(t, pre); code == 0 {
				t.Errorf("script exit 0, want the link refusal:\n%s", out)
			}
			if got := readText(t, lock); got != "applied-lock" {
				t.Errorf("the lock was restored to %q while the snippet was refused", got)
			}
			if got := readText(t, target); got != "elsewhere" {
				t.Errorf("the file behind the link changed: %q", got)
			}
		})
	}
}

// A cron file whose mode is below 0100, captured in agent mode, still gets
// a restore command in the deadman's recorded rollback. Runs as root.
// @spec deadman-timer
// @ac AC-02
func TestDeadman_CronJobLowModeIsRecorded(t *testing.T) {
	t.Run("deadman-timer/AC-02", func(t *testing.T) {})
	if os.Geteuid() != 0 {
		t.Skip("reading a file with no owner permission needs root, as the agent has; the cron_job format test covers the rest")
	}
	p := filepath.Join(t.TempDir(), "kensa-cron")
	writeText(t, p, "orig\n")
	if err := os.Chmod(p, 0o044); err != nil {
		t.Fatal(err)
	}
	got, ok := handler.Default().Get("cron_job")
	h, capturable := got.(api.CaptureHandler)
	if !ok || !capturable {
		t.Fatal("cron_job is not registered as a capturing handler")
	}
	pre, err := h.Capture(context.Background(), local.New(), api.Params{"file": p, "schedule": "0 2 * * *", "user": "root", "command": "true"})
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	pre.StepIndex = 0
	cmds, err := New(0, handler.Default()).collectRollbackCommands([]api.PreState{*pre})
	if err != nil {
		t.Fatalf("collectRollbackCommands: %v", err)
	}
	var restored bool
	for _, c := range cmds {
		if strings.Contains(c, "chmod 0044 ") {
			restored = true
		}
	}
	if !restored {
		t.Errorf("no restore with the captured mode was recorded (prior_mode %v): %q", pre.Data["prior_mode"], cmds)
	}
}
