package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/check"
)

// TestFaillockDenyZeroFails runs the faillock.conf deny checks of every
// corpus implementation, together, against deny = 0, 3 and 4 with the
// threshold set to 3. pam_faillock never locks with deny = 0, so it must
// fail like a value above the threshold.
//
// @spec check-config-value-precedence
// @ac AC-32
func TestFaillockDenyZeroFails(t *testing.T) {
	t.Run("check-config-value-precedence/AC-32/deny = 0", func(t *testing.T) {
		tr := local.New()
		impls := 0
		for _, r := range loadCorpusRules(t) {
			for i := range r.Implementations {
				var deny []api.Check
				walkChecks(r.Implementations[i].Check, func(c api.Check) {
					if c.Method == "config_value" && c.Params["path"] == "/etc/security/faillock.conf" && c.Params["key"] == "deny" {
						deny = append(deny, c)
					}
				})
				if len(deny) == 0 {
					continue
				}
				impls++
				for _, tc := range []struct {
					value string
					pass  bool
				}{{"0", false}, {"3", true}, {"4", false}} {
					f := filepath.Join(t.TempDir(), "faillock.conf")
					if err := os.WriteFile(f, []byte("deny = "+tc.value+"\n"), 0o644); err != nil {
						t.Fatal(err)
					}
					passed := true
					for _, c := range deny {
						params := api.Params{}
						for k, v := range c.Params {
							params[k] = v
						}
						params["path"] = f
						if e, _ := params["expected"].(string); e == "{{ pam_faillock_deny }}" {
							params["expected"] = "3"
						}
						res, err := check.Run(context.Background(), tr, api.Check{Method: "config_value", Params: params})
						if err != nil {
							t.Fatalf("%s: deny = %s: %v", r.ID, tc.value, err)
						}
						passed = passed && res.Passed
					}
					if passed != tc.pass {
						t.Errorf("%s implementation %d: deny = %s passed=%v, want %v", r.ID, i, tc.value, passed, tc.pass)
					}
				}
			}
		}
		if impls < 2 {
			t.Errorf("found %d implementations with a faillock.conf deny check, want at least 2", impls)
		}
	})
}
