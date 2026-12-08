package cronjob_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/kernelio"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/cronjob"
)

// In agent mode the mode is read on the host. When the file's content can be
// read but its mode cannot, capture refuses rather than record a mode it did
// not read, and rollback sets the recorded mode rather than assume one. The
// in-memory transport holds a file the host's stat cannot see.
// @spec handler-cron-job
// @ac AC-08
func TestAgent_ModeThatCannotBeReadIsNotAssumed(t *testing.T) {
	t.Run("handler-cron-job/AC-08", func(t *testing.T) {})
	path := filepath.Join(t.TempDir(), "kensa-test")
	ft := kernelio.NewFakeSysctl()
	ft.Files[path] = "# old\n"
	_, err := cronjob.New().Capture(context.Background(), ft, cronParams(path))
	if !errors.Is(err, api.ErrCaptureIncomplete) || !strings.Contains(err.Error(), "mode") {
		t.Errorf("capture of a file whose mode cannot be read: err = %v, want ErrCaptureIncomplete naming the mode", err)
	}

	// 0000 as well: a mode that cannot be read reads as zero, so only the
	// error, not the comparison, makes the rollback set a recorded 0000.
	for _, mode := range []string{"0644", "0000"} {
		ft.Runs = nil
		pre := &api.PreState{Mechanism: "cron_job", Capturable: true, Data: map[string]interface{}{
			"path": path, "file_existed": true, "prior_content": "# old\n", "prior_mode": mode}}
		rb, err := cronjob.New().Rollback(context.Background(), ft, pre)
		if err != nil {
			t.Fatal(err)
		}
		chmod := false
		for _, c := range ft.Runs {
			if strings.Contains(c, "chmod "+mode+" ") {
				chmod = true
			}
		}
		if rb.Success && !chmod {
			t.Errorf("recorded %s: rollback reported success without reading or setting the mode: %+v, runs %q", mode, rb, ft.Runs)
		}
	}
}

// A recorded mode is four octal digits; no release recorded fewer. Rollback
// refuses any other, before any change, on both transports.
// @spec handler-cron-job
// @ac AC-08
func TestRollback_ModeNotFourDigitsIsRefused(t *testing.T) {
	t.Run("handler-cron-job/AC-08", func(t *testing.T) {})
	for name, tr := range map[string]api.Transport{"agent": local.New(), "direct": shellOnly{local.New()}} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "kensa-test")
			if err := os.WriteFile(path, []byte("0 5 * * * root /bin/true\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			pre := &api.PreState{Mechanism: "cron_job", Capturable: true, Data: map[string]interface{}{
				"path": path, "file_existed": true, "prior_content": "# old\n", "prior_mode": "600"}}
			rb, err := cronjob.New().Rollback(context.Background(), tr, pre)
			if err != nil {
				t.Fatal(err)
			}
			if rb.Success || !strings.Contains(rb.Detail, `rollback refused: recorded mode "600" is not four octal digits`) {
				t.Errorf("a three-digit recorded mode must be refused, naming why: %+v", rb)
			}
			if got, _ := os.ReadFile(path); string(got) != "0 5 * * * root /bin/true\n" {
				t.Errorf("the file changed before the refusal: %q", got)
			}
		})
	}
}
