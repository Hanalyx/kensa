package filepermissions_test

import (
	"context"
	"fmt"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/filepermissions"
	"github.com/Hanalyx/kensa/internal/transport/ssh"
)

// maxArgStrlen is Linux's MAX_ARG_STRLEN: the longest single argument exec
// accepts. The shell transport passes a whole command to sh -c as one argument,
// so a longer command fails with "argument list too long" before it runs.
const maxArgStrlen = 128 * 1024

// recorder runs nothing; it records every command and fails the ones fail picks.
type recorder struct {
	api.Transport
	cmds []string
	fail func(cmd string) bool
}

func (r *recorder) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	r.cmds = append(r.cmds, cmd)
	if r.fail != nil && r.fail(cmd) {
		return &api.CommandResult{ExitCode: 1, Stderr: "forced failure"}, nil
	}
	return &api.CommandResult{}, nil
}

func newRecorder() *recorder { return &recorder{Transport: engine.NewFakeTransport()} }

// bigSelection is a find pre-state of n directories with 60-byte paths: about
// 126 KB of quoted paths, as a stock RHEL 9 library tree selects (1,821
// directories, 97 KB). The apply command alone fits under the kernel's limit;
// a second copy of the list does not.
func bigSelection(n int) (*api.PreState, []string) {
	files := make([]interface{}, n)
	paths := make([]string, n)
	for i := range files {
		p := fmt.Sprintf("/usr/lib/kensa-budget-test/%033d", i)
		paths[i] = p
		files[i] = map[string]interface{}{
			"path": p, "mode": "755", "owner": "root", "uid": "0", "group": "kltest", "gid": "1500",
		}
	}
	return &api.PreState{Mechanism: "file_permissions", Capturable: true,
		Data: map[string]interface{}{"find_based": true, "find_paths": []interface{}{"/usr/lib"}, "files": files}}, paths
}

func quoted(paths []string) string {
	q := make([]string, len(paths))
	for i, p := range paths {
		q[i] = "'" + p + "'"
	}
	return strings.Join(q, " ")
}

func underLimit(t *testing.T, cmds []string) {
	t.Helper()
	for i, c := range cmds {
		if len(c) >= maxArgStrlen {
			t.Errorf("command %d is %d bytes; exec refuses an argument of %d or more", i+1, len(c), maxArgStrlen)
		}
	}
}

// The member re-check before a find-based apply runs as its own commands, so
// the apply command is exactly what it was before the check existed: a large
// selection that applied before still applies.
//
// @spec handler-file-permissions
// @ac AC-10
func TestFindApply_OverBudgetSelectionKeepsTheApplyCommand(t *testing.T) {
	t.Run("handler-file-permissions/AC-10", func(t *testing.T) {})
	pre, paths := bigSelection(2000)
	tr := newRecorder()
	params := api.Params{"find_paths": []interface{}{"/usr/lib"}, "find_type": "d", "group": "root"}
	res, err := filepermissions.New().Apply(context.Background(), tr, params, pre)
	if err != nil || !res.Success {
		t.Fatalf("Apply: err=%v res=%+v", err, res)
	}
	want := "chown ':root' " + quoted(paths)
	if got := tr.cmds[len(tr.cmds)-1]; got != want {
		t.Fatalf("apply command differs from its base form (%d bytes, want %d)", len(got), len(want))
	}
	if len(tr.cmds) < 3 {
		t.Errorf("want the member check split over at least two commands before apply; got %d commands", len(tr.cmds))
	}
	underLimit(t, tr.cmds)
}

// A large find-based rollback restores in commands that each fit under the
// kernel's limit. One command could not be executed at all, which left the
// host changed after a committed remediation.
//
// @spec handler-file-permissions
// @ac AC-10
func TestFindRollback_OverBudgetSelectionRestoresInChunks(t *testing.T) {
	t.Run("handler-file-permissions/AC-10", func(t *testing.T) {})
	pre, paths := bigSelection(2000)
	tr := newRecorder()
	rb, err := filepermissions.New().Rollback(context.Background(), tr, pre)
	if err != nil || !rb.Success {
		t.Fatalf("Rollback: err=%v res=%+v", err, rb)
	}
	underLimit(t, tr.cmds)
	restored := map[string]bool{}
	for _, c := range tr.cmds {
		for _, p := range paths {
			if strings.Contains(c, "{ _kp='"+p+"'; if _ks=$(LC_ALL=C stat -c %F -- \"$_kp\" 2>&1); then") && strings.Contains(c, "chown '+0:+1500' '"+p+"'; } && chmod '755' \"$_kp\"; else case $_ks in") {
				restored[p] = true
			}
		}
	}
	if len(restored) != len(paths) {
		t.Errorf("restored %d of %d files", len(restored), len(paths))
	}
}

// A restore command that fails part way reports failure, never success, and
// names how far it got.
//
// @spec handler-file-permissions
// @ac AC-10
func TestFindRollback_FailureInSecondChunkIsReported(t *testing.T) {
	t.Run("handler-file-permissions/AC-10", func(t *testing.T) {})
	pre, _ := bigSelection(2000)
	restores := 0
	tr := newRecorder()
	tr.fail = func(cmd string) bool {
		if !strings.Contains(cmd, "chown ") {
			return false
		}
		restores++
		return restores == 2
	}
	rb, err := filepermissions.New().Rollback(context.Background(), tr, pre)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if rb.Success {
		t.Fatalf("a failed restore command must not report success: %s", rb.Detail)
	}
	if rb.PartialRestore {
		t.Errorf("unrestored members mean a failed rollback, not a partial restore (PartialRestore means the primary state was restored): %s", rb.Detail)
	}
	if !strings.Contains(rb.Detail, "command 2 (of ") || !strings.Contains(rb.Detail, "not restored") {
		t.Errorf("detail must name the failed command and what remains: %s", rb.Detail)
	}
	// The failed command reported no progress, so how far it got is unknown:
	// the detail gives bounds, not one number.
	if !strings.Contains(rb.Detail, "at least") || !strings.Contains(rb.Detail, "at most") {
		t.Errorf("without a progress report the count must be stated as bounds: %s", rb.Detail)
	}
	if restores != 2 {
		t.Errorf("restore must stop at the failed command; ran %d", restores)
	}
}

// shortSelection is a find pre-state of n files with 14-byte paths, so each
// restore entry carries eight single quotes against few path bytes: the
// worst case for the growth that sudo's quoting adds.
func shortSelection(n int) *api.PreState {
	files := make([]interface{}, n)
	for i := range files {
		files[i] = map[string]interface{}{
			"path": fmt.Sprintf("/d/%011d", i), "mode": "644", "owner": "root", "uid": "0", "group": "root", "gid": "0",
		}
	}
	return &api.PreState{Mechanism: "file_permissions", Capturable: true,
		Data: map[string]interface{}{"find_based": true, "find_paths": []interface{}{"/"}, "files": files}}
}

// Under --sudo the transport quotes the whole command into sudo -n sh -c
// '...', and each single quote grows by three bytes. Every command a large
// rollback sends must stay under the limit after that quoting.
//
// @spec handler-file-permissions
// @ac AC-11
func TestFindRollback_SudoWrappedCommandsStayUnderTheLimit(t *testing.T) {
	t.Run("handler-file-permissions/AC-11", func(t *testing.T) {})
	const n = 20000
	tr := newRecorder()
	rb, err := filepermissions.New().Rollback(context.Background(), tr, shortSelection(n))
	if err != nil || !rb.Success {
		t.Fatalf("Rollback: %v %+v", err, rb)
	}
	restoredPaths := 0
	for i, c := range tr.cmds {
		if w := len(ssh.SudoArgument(c)); w >= maxArgStrlen {
			t.Errorf("command %d is %d bytes after sudo quoting; exec refuses %d or more", i+1, w, maxArgStrlen)
		}
		restoredPaths += strings.Count(c, "chown ")
	}
	if restoredPaths != n {
		t.Errorf("the restore commands cover %d files, want %d", restoredPaths, n)
	}
}

// stubTools puts chown and chmod on PATH: chown does nothing and chmod fails
// on any path containing fail-here, so a test can fail one file in the middle
// of a command and see how far the command got.
func stubTools(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	for name, body := range map[string]string{
		"chown": "exit 0",
		"chmod": `case "$2" in *fail-here*) echo "chmod: forced failure on $2" >&2; exit 1 ;; esac; exit 0`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
}

// A restore command runs its files in order and stops at the first failure,
// so the files before it are restored. The count must say so exactly, and
// the result is a partial restore.
//
// @spec handler-file-permissions
// @ac AC-12
func TestFindRollback_FailureInsideTheFirstCommandCountsExactly(t *testing.T) {
	t.Run("handler-file-permissions/AC-12", func(t *testing.T) {})
	stubTools(t)
	dir := t.TempDir()
	files := make([]interface{}, 10)
	for i := range files {
		name := fmt.Sprintf("f%d", i)
		if i == 4 {
			name = "fail-here"
		}
		// The member exists: a member that no longer does is skipped, not
		// restored, so it could not show where a command stopped.
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		files[i] = map[string]interface{}{
			"path": filepath.Join(dir, name), "mode": "644", "owner": "root", "uid": "0", "group": "root", "gid": "0",
		}
	}
	pre := &api.PreState{Mechanism: "file_permissions", Capturable: true,
		Data: map[string]interface{}{"find_based": true, "find_paths": []interface{}{"/"}, "files": files}}
	rb, err := filepermissions.New().Rollback(context.Background(), local.New(), pre)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if rb.Success || rb.PartialRestore {
		t.Fatalf("want a failed rollback (Success and PartialRestore false); got success=%v partial=%v: %s", rb.Success, rb.PartialRestore, rb.Detail)
	}
	if !strings.Contains(rb.Detail, "restored 4 of 10 file(s)") || !strings.Contains(rb.Detail, "the remaining 6 file(s) are not restored") {
		t.Errorf("the count must be exact (4 restored, 6 not): %s", rb.Detail)
	}
}

// The find apply command lists every member, so it is not bounded: a
// selection whose apply command exceeds the kernel's single-argument limit
// cannot be executed. It must fail before any member changes. Over a real
// shell, with 1,000 members of 200-byte names (about 410 KB of paths), the
// apply fails and every member keeps its mode.
//
// @spec handler-file-permissions
// @ac AC-10
func TestFindApply_OverLimitApplyFailsWithNothingChanged(t *testing.T) {
	t.Run("handler-file-permissions/AC-10", func(t *testing.T) {})
	ctx := context.Background()
	dir := t.TempDir()
	files := make([]interface{}, 1000)
	paths := make([]string, len(files))
	for i := range files {
		p := filepath.Join(dir, fmt.Sprintf("%0200d", i))
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		paths[i] = p
		files[i] = map[string]interface{}{"path": p, "mode": "644", "owner": "", "group": "", "uid": "", "gid": ""}
	}
	pre := &api.PreState{Mechanism: "file_permissions", Capturable: true,
		Data: map[string]interface{}{"find_based": true, "find_paths": []interface{}{"/"}, "files": files}}
	params := api.Params{"find_paths": []interface{}{dir}, "find_type": "f", "mode": "0600"}
	res, err := filepermissions.New().Apply(ctx, local.New(), params, pre)
	if err == nil && res.Success {
		t.Fatalf("an apply command over the limit cannot have run: %+v", res)
	}
	for _, p := range paths {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
			t.Fatalf("%s changed to %v", p, fi.Mode().Perm())
		}
	}
}

// A tool that prints a forged progress line, even one carrying this command's
// nonce (read here from the parent shell's command line), cannot raise the
// count: only the command's own final line is read.
//
// @spec handler-file-permissions
// @ac AC-12
func TestFindRollback_ForgedProgressLineIsIgnored(t *testing.T) {
	t.Run("handler-file-permissions/AC-12", func(t *testing.T) {})
	if _, err := os.Stat("/proc/self/cmdline"); err != nil {
		t.Skip("needs /proc")
	}
	bin := t.TempDir()
	for name, body := range map[string]string{
		"chown": "exit 0",
		"chmod": `n=$(tr '\0' '\n' < /proc/$PPID/cmdline | grep -o 'KENSA_RESTORED_[0-9a-f]*' | head -1)
echo "${n}=10"; echo "KENSA_RESTORED=10"
case "$2" in *fail-here*) echo "chmod: forced failure" >&2; exit 1 ;; esac; exit 0`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	dir := t.TempDir()
	files := make([]interface{}, 10)
	for i := range files {
		name := fmt.Sprintf("f%d", i)
		if i == 2 {
			name = "fail-here"
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		files[i] = map[string]interface{}{"path": filepath.Join(dir, name), "mode": "644", "owner": "root", "group": "root", "uid": "0", "gid": "0"}
	}
	pre := &api.PreState{Mechanism: "file_permissions", Capturable: true,
		Data: map[string]interface{}{"find_based": true, "find_paths": []interface{}{"/"}, "files": files}}
	rb, err := filepermissions.New().Rollback(context.Background(), local.New(), pre)
	if err != nil {
		t.Fatal(err)
	}
	if rb.Success || !strings.Contains(rb.Detail, "restored 2 of 10 file(s)") {
		t.Errorf("the count must be the command's own (2 of 10): %s", rb.Detail)
	}
}

// A member whose path is mostly single quotes builds a restore entry that,
// after --sudo's quoting, cannot run even in a command of its own (its path
// appears four times), while Apply still fits. Capture refuses the selection
// before any change. A member with half as many quotes still captures.
//
// @spec handler-file-permissions
// @ac AC-11
func TestFindCapture_MemberWhoseRestoreCannotFitIsRefused(t *testing.T) {
	t.Run("handler-file-permissions/AC-11", func(t *testing.T) {})
	quoteDirs := func(root string, n int) string {
		p := root
		for i := 0; i < n; i++ {
			p = filepath.Join(p, strings.Repeat("'", 249)+fmt.Sprint(i%10))
		}
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(p, "member")
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		return f
	}
	h := filepermissions.New()
	ctx := context.Background()

	big := t.TempDir()
	member := quoteDirs(big, 12) // about 3,000 quotes
	plain := filepath.Join(big, "plain")
	if err := os.WriteFile(plain, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := h.Capture(ctx, local.New(), api.Params{"find_paths": []interface{}{big}, "find_type": "f", "mode": "0600"})
	if err == nil || !strings.Contains(err.Error(), "could not be rolled back") {
		t.Fatalf("capture must refuse the member: %v", err)
	}
	for _, f := range []string{member, plain} {
		if fi, err := os.Stat(f); err != nil || fi.Mode().Perm() != 0o644 {
			t.Errorf("%s changed: %v %v", filepath.Base(f), fi.Mode(), err)
		}
	}

	small := t.TempDir()
	quoteDirs(small, 6) // about 1,500 quotes
	if _, err := h.Capture(ctx, local.New(), api.Params{"find_paths": []interface{}{small}, "find_type": "f", "mode": "0600"}); err != nil {
		t.Errorf("a member that fits must capture: %v", err)
	}
}

// A find record without an owner or group (not one any release writes)
// restores its mode alone rather than build a broken command.
//
// @spec handler-file-permissions
// @ac AC-13
func TestFindRollback_RecordWithoutOwnerRestoresTheMode(t *testing.T) {
	t.Run("handler-file-permissions/AC-13", func(t *testing.T) {})
	f := filepath.Join(t.TempDir(), "member")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	pre := &api.PreState{Mechanism: "file_permissions", Capturable: true, Data: map[string]interface{}{
		"find_based": true, "find_paths": []interface{}{"/"}, "files": []interface{}{map[string]interface{}{"path": f, "mode": "644"}}}}
	rb, err := filepermissions.New().Rollback(context.Background(), local.New(), pre)
	if err != nil || !rb.Success {
		t.Fatalf("rollback: %v %+v", err, rb)
	}
	if fi, _ := os.Stat(f); fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v, want 0644", fi.Mode().Perm())
	}
}
