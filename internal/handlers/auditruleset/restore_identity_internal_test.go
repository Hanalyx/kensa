package auditruleset

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/internal/agent/auditnl"
	"github.com/Hanalyx/kensa/internal/agent/kernelio"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
)

// failFirstRead fails the first ReadFileIfExists, the read restoreDropin makes
// before the restore, and passes every later call through.
type failFirstRead struct {
	auditnl.AuditTransport
	failed bool
}

func (f *failFirstRead) ReadFileIfExists(path string) (string, bool, error) {
	if !f.failed {
		f.failed = true
		return "", false, errors.New("simulated read failure")
	}
	return f.AuditTransport.ReadFileIfExists(path)
}

// restoreDropin's detail gives the mode and owner the drop-in has after the
// restore, read from the real file, and claims nothing about what they were
// before: over an existing 0600 file, over one removed before the restore
// (re-created), and when the read before the restore failed.
// @spec auditnl-rule-set
// @ac AC-24
func TestRestoreDropin_ReportsTheObservedModeAndOwner(t *testing.T) {
	t.Run("auditnl-rule-set/AC-24", func(t *testing.T) {})
	ctx := context.Background()
	uid, gid := os.Getuid(), os.Getgid()
	if os.Geteuid() == 0 {
		uid, gid = 1234, 1235
	}
	agent := fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid())
	owner := fmt.Sprintf("%d:%d", uid, gid)
	published := errors.New("simulated failure after publishing")

	cases := []struct {
		name string
		at   func() auditnl.AuditTransport
		// before runs between the setup and the restore.
		before func(t *testing.T, at auditnl.AuditTransport, p string)
		want   string
	}{
		{"existing file", func() auditnl.AuditTransport { return local.New() },
			func(t *testing.T, at auditnl.AuditTransport, p string) {
				if err := kernelio.WriteFile(ctx, at, p, auditFileMode, []byte("prior\n-w /etc/x -p wa -k k\n")); err != nil {
					t.Fatal(err)
				}
			},
			"(bytes verified; it now has mode 0600, owner " + owner + ")"},
		{"removed before the restore", func() auditnl.AuditTransport { return local.New() },
			func(t *testing.T, _ auditnl.AuditTransport, p string) {
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
			},
			"(bytes verified; it now has mode 0640, owner " + agent + ")"},
		{"read before the restore fails", func() auditnl.AuditTransport { return &failFirstRead{AuditTransport: local.New()} },
			func(t *testing.T, _ auditnl.AuditTransport, p string) {
				if err := os.WriteFile(p, []byte("changed\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			"(bytes verified; it now has mode 0600, owner " + owner + ")"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "50-kensa.rules")
			if err := os.WriteFile(p, []byte("prior\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, 0o600); err != nil {
				t.Fatal(err)
			}
			if os.Geteuid() == 0 {
				if err := os.Chown(p, uid, gid); err != nil {
					t.Fatal(err)
				}
			}
			at := c.at()
			c.before(t, at, p)
			detail := restoreDropin(ctx, at, p, "prior\n", true, published)
			if got, _ := os.ReadFile(p); string(got) != "prior\n" {
				t.Fatalf("content not restored: %q", got)
			}
			// The temp path holds the test's name, so match on the detail
			// with the path taken out.
			got := strings.ReplaceAll(detail, p, "P")
			want := "restored the prior bytes of P " + c.want
			if got != want {
				t.Errorf("detail:\n got  %q\n want %q", got, want)
			}
			if strings.Contains(got, "kept") || strings.Contains(got, "label") {
				t.Errorf("detail claims what the file kept or its label: %q", got)
			}
		})
	}
}
