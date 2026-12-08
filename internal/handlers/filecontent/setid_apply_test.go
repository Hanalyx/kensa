package filecontent_test

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/filecontent"
)

// Apply with a setuid mode and an owner sets the mode after the owner, on
// both transports: chown clears setuid, so a chmod before it would not hold.
// @spec handler-file-content
// @ac AC-12
func TestApply_SetuidModeSurvivesTheChown(t *testing.T) {
	t.Run("handler-file-content/AC-12", func(t *testing.T) {})
	owner := strconv.Itoa(os.Getuid())
	for name, tr := range map[string]api.Transport{"agent": local.New(), "direct": shellOnly{local.New()}} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "tool")
			if err := os.WriteFile(p, []byte("old\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			params := api.Params{"path": p, "content": "#!/bin/sh\n", "mode": "4755", "owner": owner}
			res, err := filecontent.New().Apply(context.Background(), tr, params, nil)
			if err != nil || !res.Success {
				t.Fatalf("Apply: %v %+v", err, res)
			}
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode()&os.ModeSetuid == 0 || fi.Mode().Perm() != 0o755 {
				t.Errorf("after Apply the mode is %v, want 4755", fi.Mode())
			}
		})
	}
}
