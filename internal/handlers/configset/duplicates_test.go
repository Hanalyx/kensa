package configset_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/configset"
)

// @spec handler-config-set
// @ac AC-13
func TestDuplicateRollback(t *testing.T) {
	for _, mode := range []string{"agent", "shell"} {
		for _, tc := range []struct {
			name, before, after, want string
			legacy                    bool
		}{
			{"branches", "if user; then\n    umask 002\nelse\n    umask 022\nfi\n", "if user; then\numask=027\nelse\numask=027\nfi\n", "if user; then\n    umask 002\nelse\n    umask 022\nfi\n", false},
			{"literal and intervening edit", "\tumask 002 # a&b|c'\\1\r\n# umask 000\numask 022", "umask=027\n# changed\numask=027", "\tumask 002 # a&b|c'\\1\r\n# changed\numask 022", false},
			{"legacy duplicate", "umask 002\numask 022\n", "umask=027\numask=027\n", "", true},
			{"missing", "umask 002\numask 022\n", "umask=027\n", "", false},
			{"extra", "umask 002\n", "umask=027\numask 022\n", "", false},
			{"legacy single", "   umask 002\n", "umask=027\n", "   umask 002\n", true},
		} {
			t.Run("handler-config-set/AC-13/"+mode+"/"+tc.name, func(t *testing.T) {
				ctx := t.Context()
				var tr api.Transport = local.New()
				if mode == "shell" {
					tr = shellOnly{tr}
				}
				path := filepath.Join(t.TempDir(), "bashrc")
				write := func(s string) {
					t.Helper()
					if err := os.WriteFile(path, []byte(s), 0600); err != nil {
						t.Fatal(err)
					}
				}
				read := func() string {
					t.Helper()
					b, e := os.ReadFile(path)
					if e != nil {
						t.Fatal(e)
					}
					return string(b)
				}
				write(tc.before)
				p := api.Params{"path": path, "key": "umask", "value": "027", "separator": "="}
				h := configset.New()
				state, err := h.Capture(ctx, tr, p)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := json.Marshal(state)
				if err != nil {
					t.Fatal(err)
				}
				var saved api.PreState
				if err := json.Unmarshal(raw, &saved); err != nil {
					t.Fatal(err)
				}
				if tc.legacy {
					delete(saved.Data, "prior_lines")
				}
				result, err := h.Apply(ctx, tr, p, state)
				if err != nil || !result.Success {
					t.Fatalf("apply: %+v %v", result, err)
				}
				if tc.name == "branches" && read() != tc.after {
					t.Fatalf("applied bytes %q", read())
				}
				write(tc.after)
				rb, err := h.Rollback(ctx, tr, &saved)
				if err != nil {
					t.Fatal(err)
				}
				want := tc.want
				if want == "" {
					if rb.Success {
						t.Errorf("ambiguous rollback succeeded: %+v", rb)
					}
					want = tc.after
				} else if !rb.Success {
					t.Fatalf("rollback: %+v", rb)
				}
				if got := read(); got != want {
					t.Fatalf("rollback got %q, want %q", got, want)
				}
			})
		}
	}
}

func TestAbsentRollbackRefusesAnAdditionalOccurrence(t *testing.T) {
	for _, mode := range []string{"agent", "shell"} {
		t.Run("handler-config-set/AC-13/"+mode+"/additional occurrence", func(t *testing.T) {
			var transport api.Transport = local.New()
			if mode == "shell" {
				transport = shellOnly{transport}
			}
			path := filepath.Join(t.TempDir(), "bashrc")
			if err := os.WriteFile(path, []byte("# no setting\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			params := api.Params{"path": path, "key": "umask", "value": "027", "separator": " "}
			handler := configset.New()
			state, err := handler.Capture(t.Context(), transport, params)
			if err != nil {
				t.Fatal(err)
			}
			result, err := handler.Apply(t.Context(), transport, params, state)
			if err != nil || !result.Success {
				t.Fatalf("apply: %+v %v", result, err)
			}
			const changed = "# no setting\numask 027\numask 022\n"
			if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
				t.Fatal(err)
			}
			rollback, err := handler.Rollback(t.Context(), transport, state)
			if err != nil {
				t.Fatal(err)
			}
			if rollback.Success {
				t.Fatalf("ambiguous absent rollback succeeded: %+v", rollback)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != changed {
				t.Fatalf("refused rollback changed file: %q", got)
			}
		})
	}
}

// @spec handler-config-set
// @ac AC-13
func TestAbsentRollbackIsReplaySafe(t *testing.T) {
	for _, mode := range []string{"agent", "shell"} {
		t.Run("handler-config-set/AC-13/"+mode+"/already restored", func(t *testing.T) {
			var transport api.Transport = local.New()
			if mode == "shell" {
				transport = shellOnly{transport}
			}
			path := filepath.Join(t.TempDir(), "bashrc")
			const before = "# no setting\n"
			if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
				t.Fatal(err)
			}
			params := api.Params{"path": path, "key": "umask", "value": "027", "separator": " "}
			handler := configset.New()
			state, err := handler.Capture(t.Context(), transport, params)
			if err != nil {
				t.Fatal(err)
			}
			result, err := handler.Apply(t.Context(), transport, params, state)
			if err != nil || !result.Success {
				t.Fatalf("apply: %+v %v", result, err)
			}
			for attempt := 1; attempt <= 2; attempt++ {
				rollback, err := handler.Rollback(t.Context(), transport, state)
				if err != nil || !rollback.Success {
					t.Fatalf("rollback %d: %+v %v", attempt, rollback, err)
				}
				got, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != before {
					t.Fatalf("rollback %d got %q, want %q", attempt, got, before)
				}
			}
		})
	}
}
