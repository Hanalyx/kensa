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

// TestFaillockColonLineFails runs every corpus faillock.conf config_value
// check that reads a value against a file whose only line for the key uses a
// colon ("deny: 3"). pam_faillock separates a key from its value only with
// "=" or whitespace, so it ignores that line; the check must fail. The same
// line written with " = " is the control and must pass.
//
// @spec check-config-value-precedence
// @ac AC-20
func TestFaillockColonLineFails(t *testing.T) {
	t.Run("check-config-value-precedence/AC-20/colon line", func(t *testing.T) {
		tr := local.New()
		checks := 0
		for _, r := range loadCorpusRules(t) {
			for i := range r.Implementations {
				walkChecks(r.Implementations[i].Check, func(c api.Check) {
					if c.Method != "config_value" || c.Params["path"] != "/etc/security/faillock.conf" {
						return
					}
					if e, _ := c.Params["expected"].(string); e == "" {
						return // a bare key has no separator
					}
					checks++
					key, _ := c.Params["key"].(string)
					for _, tc := range []struct {
						line string
						pass bool
					}{
						{key + " = 3\n", true},
						{key + ": 3\n", false},
					} {
						f := filepath.Join(t.TempDir(), "faillock.conf")
						if err := os.WriteFile(f, []byte(tc.line), 0o644); err != nil {
							t.Fatal(err)
						}
						params := api.Params{}
						for k, v := range c.Params {
							params[k] = v
						}
						params["path"] = f
						params["expected"] = "3"
						params["comparator"] = "=="
						res, err := check.Run(context.Background(), tr, api.Check{Method: "config_value", Params: params})
						if err != nil {
							t.Errorf("%s: %q: %v", r.ID, tc.line, err)
							continue
						}
						if res.Passed != tc.pass {
							t.Errorf("%s: %q: passed=%v, want %v (%s)", r.ID, tc.line, res.Passed, tc.pass, res.Detail)
						}
					}
				})
			}
		}
		if checks < 5 {
			t.Errorf("found %d faillock.conf value checks, want at least 5", checks)
		}
	})
}
