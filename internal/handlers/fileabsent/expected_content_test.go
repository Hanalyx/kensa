package fileabsent_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/fileabsent"
)

// @spec handler-file-absent
// @ac AC-13
func TestExpectedContent(t *testing.T) {
	t.Run("handler-file-absent/AC-13", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			tr   api.Transport
		}{{"direct", direct()}, {"agent", local.New()}} {
			t.Run(tc.name, func(t *testing.T) {
				ctx := t.Context()
				h := fileabsent.New()
				p := filepath.Join(t.TempDir(), "target")
				const expected = "# Managed by Kensa.\nDefaults use_pty\n"
				params := api.Params{"path": p, "expected_content": expected}
				check := func(want string) {
					t.Helper()
					got, err := os.ReadFile(p)
					if err != nil || string(got) != want {
						t.Fatalf("content %q, wanted %q: %v", got, want, err)
					}
				}
				write := func(s string) {
					t.Helper()
					if err := os.WriteFile(p, []byte(s), 0600); err != nil {
						t.Fatal(err)
					}
				}
				absent, err := h.Capture(ctx, tc.tr, params)
				if err != nil {
					t.Fatal(err)
				}
				if r, err := h.Apply(ctx, tc.tr, params, absent); err != nil || !r.Success {
					t.Fatalf("absent: %+v, %v", r, err)
				}
				write(expected)
				pre, err := h.Capture(ctx, tc.tr, params)
				if err != nil {
					t.Fatal(err)
				}
				for _, bad := range []string{"Defaults use_pty\n", expected + "# site\n", expected[:len(expected)-1], expected + "\x00"} {
					write(bad)
					if _, err := h.Capture(ctx, tc.tr, params); !errors.Is(err, api.ErrCaptureIncomplete) {
						t.Fatalf("capture accepted %q: %v", bad, err)
					}
					if r, err := h.Apply(ctx, tc.tr, params, pre); r != nil || !errors.Is(err, api.ErrRefused) {
						t.Fatalf("apply after edit: %+v, %v", r, err)
					}
					check(bad)
				}
				write(expected)
				if r, err := h.Apply(ctx, tc.tr, params, absent); r != nil || !errors.Is(err, api.ErrRefused) {
					t.Fatalf("appeared after capture: %+v, %v", r, err)
				}
				check(expected)
				if r, err := h.Apply(ctx, tc.tr, params, pre); err != nil || !r.Success {
					t.Fatalf("exact match: %+v, %v", r, err)
				}
				if _, err := os.Stat(p); !os.IsNotExist(err) {
					t.Fatalf("file still present: %v", err)
				}
				if r, err := h.Rollback(ctx, tc.tr, pre); err != nil || !r.Success {
					t.Fatalf("rollback: %+v, %v", r, err)
				}
				check(expected)
				if _, err := h.Capture(ctx, tc.tr, api.Params{"path": p, "expected_content": false}); err == nil {
					t.Fatal("invalid guard was ignored")
				}
			})
		}
	})
}
