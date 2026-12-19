package pammodulearg_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/pammodulearg"
)

// dirState records every entry of dir with its mode and content hash, so a
// comparison shows a file that appeared, vanished, or changed bytes or mode.
func dirState(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		lines = append(lines, fmt.Sprintf("%s mode=%v sha256=%s", e.Name(), fi.Mode(), hex.EncodeToString(sum[:])))
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func permOf(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func entryNames(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return strings.Join(names, ",")
}

// Apply and Rollback write no file beside a PAM file. An operator's own
// <file>.bak keeps its bytes and mode through both, no <file>.bak appears
// beside a file that had none, and the PAM file keeps a non-default mode.
// @spec handler-pam-module-arg
// @ac AC-12
func TestApplyRollback_WritesNoBackupBesideThePAMFile(t *testing.T) {
	const (
		withBak = "auth sufficient pam_unix.so try_first_pass nullok\npassword sufficient pam_unix.so shadow nullok remember=5 use_authtok\n"
		noBak   = "password sufficient pam_unix.so shadow remember=5\n"
		opBak   = "# operator's own backup, not Kensa's\n"
	)
	actions := []struct {
		name   string
		params api.Params
	}{
		{"ensure", api.Params{"action": "ensure", "module": "pam_unix.so", "arg": "sha512"}},
		{"remove-literal", api.Params{"action": "remove", "module": "pam_unix.so", "arg": "remember=5"}},
		{"remove-regex", api.Params{"action": "remove", "module": "pam_unix.so", "arg": "remember=[0-9]*", "arg_regex": true}},
	}
	for trName, tr := range map[string]api.Transport{"direct": shellOnly{local.New()}, "agent": local.New()} {
		for _, a := range actions {
			t.Run("handler-pam-module-arg/AC-12/"+trName+"/"+a.name, func(t *testing.T) {
				ctx := context.Background()
				dir := t.TempDir()
				first, second := filepath.Join(dir, "a-system-auth"), filepath.Join(dir, "b-password-auth")
				if err := os.WriteFile(first, []byte(withBak), 0o640); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(first, 0o640); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(first+".bak", []byte(opBak), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(second, []byte(noBak), 0o644); err != nil {
					t.Fatal(err)
				}
				before := dirState(t, dir)
				names := entryNames(t, dir)

				params := api.Params{"files": []interface{}{first, second}}
				for k, v := range a.params {
					params[k] = v
				}
				h := pammodulearg.New()
				pre, err := h.Capture(ctx, tr, params)
				if err != nil {
					t.Fatalf("Capture: %v", err)
				}
				res, err := h.Apply(ctx, tr, params, pre)
				if err != nil || !res.Success {
					t.Fatalf("Apply: %v %+v", err, res)
				}
				if got, _ := os.ReadFile(first); string(got) == withBak {
					t.Fatalf("Apply did not change %s, so this run proves nothing", first)
				}
				if got := entryNames(t, dir); got != names {
					t.Errorf("Apply changed the directory's entries:\n got  %s\n want %s", got, names)
				}
				if b, _ := os.ReadFile(first + ".bak"); string(b) != opBak {
					t.Errorf("Apply overwrote the operator's .bak: %q", b)
				}
				if got := permOf(t, first+".bak"); got != 0o600 {
					t.Errorf("Apply changed the operator's .bak mode to %v, want 0600", got)
				}
				if got := permOf(t, first); got != 0o640 {
					t.Errorf("Apply changed the PAM file's mode to %v, want 0640", got)
				}

				rb, err := h.Rollback(ctx, tr, pre)
				if err != nil || !rb.Success {
					t.Fatalf("Rollback: %v %+v", err, rb)
				}
				if after := dirState(t, dir); after != before {
					t.Errorf("directory not restored after rollback:\n got\n%s\n want\n%s", after, before)
				}
			})
		}
	}
}

// A legacy files_snapshot pre-state that records no lines for a file, or a
// line without a line number, or a non-string entry, is refused before any
// command runs: the rollback reads no <file>.bak and restores no other file.
// A well-formed legacy pre-state restores its lines over a real shell and
// leaves no file beside the PAM file.
// @spec handler-pam-module-arg
// @ac AC-13
func TestLegacyRollback_NeverReadsBackupFile(t *testing.T) {
	ctx := context.Background()
	refusals := map[string]map[string]interface{}{
		"no-lines-for-second-file": {"/etc/pam.d/a-system-auth": "1:auth required pam_unix.so\n", "/etc/pam.d/b-password-auth": ""},
		"whitespace-only":          {"/etc/pam.d/a-system-auth": " \n"},
		"unnumbered-line":          {"/etc/pam.d/a-system-auth": "auth required pam_unix.so\n"},
		"range-address":            {"/etc/pam.d/a-system-auth": "1,$:auth required pam_unix.so\n"},
		"zero-line":                {"/etc/pam.d/a-system-auth": "0:auth required pam_unix.so\n"},
		"non-string":               {"/etc/pam.d/a-system-auth": nil},
		// A valid first line must not carry a malformed later line past the
		// check: the restore would take "1,$" as a sed address for every line.
		"second-line-range-address":   {"/etc/pam.d/a-system-auth": "2:password sufficient pam_unix.so\n1,$:auth required pam_unix.so\n"},
		"second-line-zero":            {"/etc/pam.d/a-system-auth": "2:password sufficient pam_unix.so\n0:auth required pam_unix.so\n"},
		"second-line-indented-number": {"/etc/pam.d/a-system-auth": "2:password sufficient pam_unix.so\n 1:auth required pam_unix.so\n"},
		// The malformed line may also come first or in the middle.
		"first-line-range-then-valid": {"/etc/pam.d/a-system-auth": "1,$:auth required pam_unix.so\n2:password sufficient pam_unix.so\n"},
		"middle-line-zero":            {"/etc/pam.d/a-system-auth": "1:auth required pam_unix.so\n0:auth x\n3:password sufficient pam_unix.so\n"},
		// A blank line must not end the check: the restore skips it and goes on.
		"fourth-line-zero-after-blank": {"/etc/pam.d/a-system-auth": "1:auth required pam_unix.so\n\n3:password sufficient pam_unix.so\n0:auth x\n"},
	}
	for name, snap := range refusals {
		t.Run("handler-pam-module-arg/AC-13/refused/"+name, func(t *testing.T) {
			tp := engine.NewFakeTransport()
			pre := &api.PreState{Mechanism: "pam_module_arg", Capturable: true, Data: map[string]interface{}{
				"module": "pam_unix.so", "files_snapshot": snap,
			}}
			rb, err := pammodulearg.New().Rollback(ctx, tp, pre)
			if err != nil {
				t.Fatalf("Rollback: %v", err)
			}
			if rb.Success || !strings.Contains(rb.Detail, "before any restore") {
				t.Errorf("want a refusal before any restore, got %+v", rb)
			}
			if len(tp.Runs) != 0 {
				t.Errorf("a refused legacy rollback ran commands: %v", tp.Runs)
			}
		})
	}

	const (
		orig    = "auth required pam_unix.so\npassword sufficient pam_unix.so shadow remember=5\n"
		applied = "auth required pam_unix.so\npassword sufficient pam_unix.so shadow\n"
		opBak   = "# operator's own backup, not Kensa's\n"
	)
	setup := func(t *testing.T) (dir, file string) {
		dir = t.TempDir()
		file = filepath.Join(dir, "system-auth")
		if err := os.WriteFile(file, []byte(applied), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file+".bak", []byte(opBak), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir, file
	}
	legacy := func(file, lines string) *api.PreState {
		return &api.PreState{Mechanism: "pam_module_arg", Capturable: true, Data: map[string]interface{}{
			"module": "pam_unix.so", "files_snapshot": map[string]interface{}{file: lines},
		}}
	}

	t.Run("handler-pam-module-arg/AC-13/direct/no-lines-refused-bak-untouched", func(t *testing.T) {
		dir, file := setup(t)
		before := dirState(t, dir)
		rb, err := pammodulearg.New().Rollback(ctx, shellOnly{local.New()}, legacy(file, ""))
		if err != nil {
			t.Fatal(err)
		}
		if rb.Success || !strings.Contains(rb.Detail, "before any restore") {
			t.Errorf("want a refusal before any restore, got %+v", rb)
		}
		if after := dirState(t, dir); after != before {
			t.Errorf("a refused rollback changed the directory:\n got\n%s\n want\n%s", after, before)
		}
	})

	t.Run("handler-pam-module-arg/AC-13/direct/lines-restored-no-backup-written", func(t *testing.T) {
		dir, file := setup(t)
		rb, err := pammodulearg.New().Rollback(ctx, shellOnly{local.New()}, legacy(file, "2:password sufficient pam_unix.so shadow remember=5\n"))
		if err != nil || !rb.Success {
			t.Fatalf("Rollback: %v %+v", err, rb)
		}
		if got, _ := os.ReadFile(file); string(got) != orig {
			t.Errorf("line not restored: %q, want %q", got, orig)
		}
		if b, _ := os.ReadFile(file + ".bak"); string(b) != opBak {
			t.Errorf("legacy rollback overwrote the operator's .bak: %q", b)
		}
		if got := permOf(t, file+".bak"); got != 0o600 {
			t.Errorf("legacy rollback changed the operator's .bak mode to %v, want 0600", got)
		}
		if got := entryNames(t, dir); got != "system-auth,system-auth.bak" {
			t.Errorf("legacy rollback changed the directory's entries: %s", got)
		}
	})
}
