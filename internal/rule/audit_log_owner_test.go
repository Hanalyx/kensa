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

// Redirect only the auditd settings file. Record the directory passed to
// find, but never let an incorrect check enumerate the actual host.
type auditLogHost struct {
	api.Transport
	dir   string
	probe string
	setup string
}

func (h auditLogHost) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	dir := "'" + strings.ReplaceAll(h.dir, "'", "'\\''") + "'"
	cmd = strings.ReplaceAll(cmd, "/etc/audit/auditd.conf", dir+"/audit/auditd.conf")
	shim := "find() { printf '%s\\n' \"$1\" >> " + dir + "/walks; " + h.probe + "; }\n"
	return h.Transport.Run(ctx, h.setup+"\n"+shim+cmd)
}

func TestAuditLogOwner(t *testing.T) {
	r, err := ParseFile("../../rules/audit/audit-log-owner.yml")
	if err != nil {
		t.Fatal(err)
	}
	impl, err := Select(r, api.CapabilitySet{})
	if err != nil || !impl.Default {
		t.Fatalf("select default: %v", err)
	}
	const good = "log_file = DIR/logs/audit.log\n"
	for _, tc := range []struct {
		name, config, probe, want string
		walk                      bool
	}{
		{"configured", good, "return 0", "pass", true},
		{"indented", "  LOG_FILE\t= DIR/logs/audit.log\n", "return 0", "pass", true},
		{"last", "log_file = DIR/other/log\n" + good, "return 0", "pass", true},
		{"unterminated-tail", good + "log_file = DIR/other/log", "return 0", "pass", true},
		{"wrong-owner", good, "printf x", "fail", true},
		{"partial-find", good, "printf x; return 1", "error", true},
		{"failed-find", good, "return 1", "error", true},
		{"missing-parent", "", "return 127", "fail", false},
		{"partial-config", good, "return 0", "error", false},
		{"missing-config", "", "return 0", "fail", false},
		{"missing-key", "# " + good + "max_log_file = 10\n", "return 0", "fail", false},
		{"empty", "log_file = \n", "return 0", "fail", false},
		{"malformed", good + "log_file bogus\n", "return 0", "fail", false},
		{"relative", "log_file = events.log\n", "return 0", "fail", false},
		{"root", "log_file = /events.log\n", "return 0", "fail", false},
		{"broad", "log_file = /var/log/events.log\n", "return 0", "fail", false},
		{"traversal", "log_file = DIR/logs/../logs/audit.log\n", "return 0", "fail", false},
		{"symlink-directory", "log_file = DIR/link/audit.log\n", "return 0", "fail", false},
		{"missing-log", "log_file = DIR/logs/absent\n", "return 0", "fail", false},
		{"not-regular", "log_file = DIR/logs\n", "return 0", "fail", false},
		{"no-newline", strings.TrimSuffix(good, "\n"), "return 0", "fail", false},
		{"long-indentation", good + strings.Repeat(" ", 160) + "log_file = DIR/other/log\n", "return 0", "fail", false},
		{"long-comment", good + "#" + strings.Repeat(" ", 160) + "log_file = DIR/other/log\n", "return 0", "pass", true},
		{"long-line", strings.Repeat(" ", 159) + good, "return 0", "fail", false},
		{"nul", "log_file = DIR/logs/au\x00dit.log\n", "return 0", "fail", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("/tmp", "audit-owner-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.RemoveAll(dir); err != nil {
					t.Error(err)
				}
			})
			logs := filepath.Join(dir, "logs")
			if err := os.Mkdir(logs, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(logs, "audit.log"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(logs, filepath.Join(dir, "link")); err != nil {
				t.Fatal(err)
			}
			if tc.name != "missing-parent" {
				if err := os.Mkdir(filepath.Join(dir, "audit"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if tc.config != "" {
				if err := os.WriteFile(filepath.Join(dir, "audit", "auditd.conf"), []byte(strings.ReplaceAll(tc.config, "DIR", dir)), 0600); err != nil {
					t.Fatal(err)
				}
			}
			host := auditLogHost{Transport: local.New(), dir: dir, probe: tc.probe}
			if tc.name == "partial-config" {
				host.setup = `od() { command od "$@"; return 1; }`
			}
			result, err := check.Run(t.Context(), host, impl.Check)
			if (err != nil) != (tc.want == "error") || result.Passed != (tc.want == "pass") {
				t.Errorf("want %s, got passed=%t err=%v", tc.want, result.Passed, err)
			}
			seen, err := os.ReadFile(filepath.Join(dir, "walks"))
			if tc.walk {
				if err != nil || string(seen) != logs+"\n" {
					t.Errorf("expected one walk of %s, got %q (%v)", logs, seen, err)
				}
			} else if !os.IsNotExist(err) {
				t.Errorf("expected no walk, got %q (%v)", seen, err)
			}
		})
	}
}
