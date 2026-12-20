package rule

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/check"
)

// Run the shipped command unchanged except for redirecting /sbin to
// disposable files. A stat shim can simulate failures even when run as root.
type auditToolsHost struct {
	api.Transport
	dir  string
	shim string
}

func (h auditToolsHost) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	dir := strings.ReplaceAll(h.dir, "'", "'\\''")
	cmd = strings.ReplaceAll(cmd, "/sbin/", "'"+dir+"/'")
	return h.Transport.Run(ctx, h.shim+"\n"+cmd)
}

func TestAuditToolsPermissions(t *testing.T) {
	r, err := ParseFile("../../rules/audit/audit-tools-permissions.yml")
	if err != nil {
		t.Fatal(err)
	}
	impl, err := Select(r, api.CapabilitySet{})
	if err != nil || !impl.Default {
		t.Fatalf("select default: %v", err)
	}
	names := []string{"auditctl", "aureport", "ausearch", "autrace", "auditd", "rsyslogd", "augenrules"}
	type setup func(*testing.T, string) error
	run := func(t *testing.T, tool string, prepare setup, shim string, want string) {
		t.Helper()
		dir := t.TempDir()
		for _, name := range names {
			path := filepath.Join(dir, name)
			if name == tool {
				if err := prepare(t, path); err != nil {
					t.Fatal(err)
				}
				continue
			}
			if err := os.WriteFile(path, []byte("tool"), 0755); err != nil {
				t.Fatal(err)
			}
		}
		result, err := check.Run(t.Context(), auditToolsHost{local.New(), dir, shim}, impl.Check)
		if want == "error" {
			if err == nil || !strings.Contains(err.Error(), "required read failed") || result.Passed {
				t.Fatalf("expected read error, got %+v %v", result, err)
			}
			return
		}
		if err != nil || result.Passed != (want == "pass") {
			t.Fatalf("want %s, got passed=%t, %s, %v", want, result.Passed, result.Detail, err)
		}
	}
	mode := func(bits os.FileMode) setup {
		return func(_ *testing.T, path string) error {
			if err := os.WriteFile(path, []byte("tool"), 0600); err != nil {
				return err
			}
			return os.Chmod(path, bits)
		}
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) { run(t, name, mode(0677), "", "fail") })
	}
	for _, tc := range []struct {
		name       string
		prepare    setup
		shim, want string
	}{
		{"0755", mode(0755), "", "pass"},
		{"0750", mode(0750), "", "pass"},
		{"0666", mode(0666), "", "fail"},
		{"group-write", mode(0620), "", "fail"},
		{"other-write", mode(0602), "", "fail"},
		{"setuid", mode(os.ModeSetuid | 0755), "", "fail"},
		{"setgid", mode(os.ModeSetgid | 0755), "", "fail"},
		{"sticky", mode(os.ModeSticky | 0755), "", "fail"},
		{"missing-without-find", func(*testing.T, string) error { return nil }, "find() { return 127; }", "fail"},
		{"failed-stat-without-find", mode(0755), "find() { return 127; }; stat() { return 1; }; set -f", "error"},
		{"missing", func(*testing.T, string) error { return nil }, "", "fail"},
		{"directory", func(_ *testing.T, path string) error { return os.Mkdir(path, 0755) }, "", "fail"},
		{"missing-stat-and-file", func(*testing.T, string) error { return nil }, `stat() { case "$*" in *auditctl) return 127;; *) command stat "$@";; esac; }`, "error"},
		{"unusable-stat-and-file", func(*testing.T, string) error { return nil }, `stat() { case "$*" in *auditctl) return 126;; *) command stat "$@";; esac; }`, "error"},
		{"failed-stat", mode(0755), "stat() { return 1; }", "error"},
		{"bad-stat", mode(0755), "stat() { echo '788 regular file'; }", "error"},
		{"empty-stat", mode(0755), "stat() { return 0; }", "error"},
		{"late-error", mode(0666), `stat() { case "$*" in *augenrules) return 1;; *) command stat "$@";; esac; }`, "error"},
	} {
		t.Run(tc.name, func(t *testing.T) { run(t, names[0], tc.prepare, tc.shim, tc.want) })
	}
	for _, tc := range []struct {
		want string
		bits os.FileMode
	}{{"pass", 0750}, {"fail", 0666}} {
		t.Run("symlink-"+tc.want, func(t *testing.T) {
			run(t, names[0], func(t *testing.T, path string) error {
				if err := mode(tc.bits)(t, path+".target"); err != nil {
					return err
				}
				return os.Symlink(path+".target", path)
			}, "", tc.want)
		})
	}
}
