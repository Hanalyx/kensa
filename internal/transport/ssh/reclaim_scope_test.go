package ssh

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/targetenv"
)

// Only a Connect that reaches the start of its master reclaims. A Connect
// refused before that point, and Close, release no reserved slot, even one
// whose mark no process carries. A later reclaim then releases it, so the
// slot was releasable throughout.
//
// @spec ssh-connection
// @ac AC-18
func TestOnlyAConnectThatStartsItsMasterReclaims(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-18")
	t.Run("refused Connect", func(t *testing.T) {
		slot := retainProbeSlot(t, probeMark("refused"))
		long := filepath.Join(shortSocketDir(t), strings.Repeat("d", 90))
		if err := os.Mkdir(long, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, cfg := range map[string]Config{
			"no host":                    {User: "u", SocketDir: shortSocketDir(t)},
			"sudo password without sudo": {Host: "h.invalid", User: "u", SudoPassword: "pw", SocketDir: shortSocketDir(t)},
			"invalid socket tag":         {Host: "h.invalid", User: "u", SocketTag: "a/b", SocketDir: shortSocketDir(t)},
			"control path too long":      {Host: "h.invalid", User: "u", SocketDir: long},
			"sshpass not found":          {Host: "h.invalid", User: "u", Password: "pw", SocketDir: shortSocketDir(t)},
		} {
			if cfg.Password != "" {
				t.Setenv("PATH", t.TempDir())
				targetenv.UseTestPath(t, os.Getenv("PATH"))
			}
			tr, err := Connect(context.Background(), cfg)
			if err == nil {
				_ = tr.Close()
				t.Fatalf("%s: Connect was not refused", name)
			}
			t.Logf("%s: refused: %v", name, err)
			if _, ok := retainedSlots.Load(slot); !ok {
				t.Fatalf("%s: a Connect refused before its master started released a reserved slot (%v)", name, err)
			}
		}
		if !reclaimedWithin(slot, 10*time.Second) {
			t.Fatal("the slot was not releasable")
		}
	})
	t.Run("Close", func(t *testing.T) {
		socketStandIn(t, standIn{})
		tr, err := Connect(context.Background(), standInConfig(shortSocketDir(t)))
		if err != nil {
			t.Fatal(err)
		}
		slot := retainProbeSlot(t, probeMark("close"))
		if err := tr.Close(); err != nil {
			t.Fatal(err)
		}
		if _, ok := retainedSlots.Load(slot); !ok {
			t.Fatal("Close released a reserved slot")
		}
		if !reclaimedWithin(slot, 10*time.Second) {
			t.Fatal("the slot was not releasable")
		}
	})
}
