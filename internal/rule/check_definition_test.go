package rule_test

import (
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/rule"
)

// A rule whose check asks for nothing, or names a module that is not a
// module name, is refused at load, also as a child of a multi check. The
// same check reports ERROR before any command when run directly.
//
// @spec check-outcome-contract
// @ac AC-01
func TestValidate_RefusesCheckThatAsksForNothing(t *testing.T) {
	t.Run("check-outcome-contract/AC-01", func(t *testing.T) {
		bad := map[string]api.Check{
			"service_state with neither enabled nor active": {Method: "service_state", Params: api.Params{"name": "sshd"}},
			"service_state enabled as a string":             {Method: "service_state", Params: api.Params{"name": "sshd", "enabled": "no"}},
			"mount_option with no options":                  {Method: "mount_option", Params: api.Params{"mount_point": "/tmp", "options": []interface{}{}}},
			"audit_rule_exists with comments only":          {Method: "audit_rule_exists", Params: api.Params{"rule": "# a comment\n\n# another"}},
			"kernel_module_state with a shell word":         {Method: "kernel_module_state", Params: api.Params{"name": "atm;id", "state": "blacklisted"}},
		}
		for name, chk := range bad {
			for _, wrap := range []bool{false, true} {
				r := minimalRule()
				r.Implementations[0].Check = chk
				field := "implementations[0].check"
				if wrap {
					r.Implementations[0].Check = api.Check{Checks: []api.Check{{Method: "file_exists", Params: api.Params{"path": "/etc/x"}}, chk}}
					field += ".checks[1]"
				}
				errs := rule.Validate(r, rule.ValidateOptions{})
				found := false
				for _, e := range errs {
					found = found || (e.Field == field && strings.Contains(e.Msg, chk.Method))
				}
				if !found {
					t.Errorf("%s (in a multi check: %v): not refused at %s; errors: %v", name, wrap, field, errs)
				}
			}
		}
		good := minimalRule()
		good.Implementations[0].Check = api.Check{Method: "service_state", Params: api.Params{"name": "sshd", "enabled": false}}
		for _, e := range rule.Validate(good, rule.ValidateOptions{}) {
			if strings.Contains(e.Field, "check") {
				t.Errorf("a valid service_state check was refused: %v", e)
			}
		}
	})
}
