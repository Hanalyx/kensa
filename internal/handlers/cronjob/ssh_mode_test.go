package cronjob_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/cronjob"
)

// statSays answers the mode read with what stat -c %a prints for a given
// mode, and runs every other command under a real sh. stat prints the bits
// without leading zeros, so a file at 0044 prints 44.
type statSays struct {
	shellOnly
	printed string
	file    string
}

func (s statSays) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if strings.Contains(cmd, "stat -c %a '"+s.file+"'") {
		return &api.CommandResult{ExitCode: 0, Stdout: s.printed + "\n"}, nil
	}
	return s.shellOnly.Run(ctx, cmd)
}

// Over direct SSH, a mode stat prints with fewer than three digits was
// refused at capture, and a mode was recorded without its leading zero.
// Both are recorded as four digits now, and rollback puts them back.
// @spec handler-cron-job
// @ac AC-06
func TestDirect_ShortModesAreRecordedAndRestored(t *testing.T) {
	t.Run("handler-cron-job/AC-06", func(t *testing.T) {})
	for _, c := range []struct{ printed, want string }{{"44", "0044"}, {"644", "0644"}} {
		t.Run(c.want, func(t *testing.T) {
			ctx := context.Background()
			h := cronjob.New()
			file := filepath.Join(t.TempDir(), "aide")
			if err := os.WriteFile(file, []byte("# old\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			tr := statSays{shellOnly{local.New()}, c.printed, file}
			pre, err := h.Capture(ctx, tr, cronParams(file))
			if err != nil {
				t.Fatalf("capture: %v", err)
			}
			if got, _ := pre.Data["prior_mode"].(string); got != c.want {
				t.Fatalf("prior_mode = %q, want %q", got, c.want)
			}
			if res, err := h.Apply(ctx, tr, cronParams(file), nil); err != nil || !res.Success {
				t.Fatalf("apply: %v %+v", err, res)
			}
			rb, err := h.Rollback(ctx, tr, pre)
			if err != nil || !rb.Success {
				t.Fatalf("rollback: %v %+v", err, rb)
			}
			fi, err := os.Lstat(file)
			if err != nil {
				t.Fatal(err)
			}
			if got := fi.Mode().Perm(); got.String() != os.FileMode(mustOctal(t, c.want)).String() {
				t.Errorf("after rollback the mode is %v, want %s", got, c.want)
			}
		})
	}
	t.Run("not octal", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "aide")
		if err := os.WriteFile(file, []byte("# old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := cronjob.New().Capture(context.Background(), statSays{shellOnly{local.New()}, "u=rw", file}, cronParams(file))
		if err == nil || !strings.Contains(err.Error(), "not an octal mode") {
			t.Errorf("a mode stat printed that is not octal must be refused, naming why: %v", err)
		}
	})
}

// In agent mode a pre-state whose content is unchanged but whose mode was
// changed (a direct-SSH Apply sets 0644) gets the recorded mode back.
// @spec handler-cron-job
// @ac AC-06
func TestAgent_RollbackRestoresTheRecordedMode(t *testing.T) {
	t.Run("handler-cron-job/AC-06", func(t *testing.T) {})
	file := filepath.Join(t.TempDir(), "aide")
	if err := os.WriteFile(file, []byte("# old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	pre := &api.PreState{Mechanism: "cron_job", Capturable: true, Data: map[string]interface{}{
		"path": file, "file_existed": true, "prior_content": "# old\n", "prior_mode": "0600"}}
	rb, err := cronjob.New().Rollback(context.Background(), local.New(), pre)
	if err != nil || !rb.Success {
		t.Fatalf("rollback: %v %+v", err, rb)
	}
	if fi, _ := os.Lstat(file); fi.Mode().Perm() != 0o600 {
		t.Errorf("after rollback the mode is %v, want 0600", fi.Mode().Perm())
	}
}

func mustOctal(t *testing.T, s string) uint32 {
	t.Helper()
	var v uint32
	for _, c := range s {
		v = v*8 + uint32(c-'0')
	}
	return v
}
