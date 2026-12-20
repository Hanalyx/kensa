package rule

import (
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// TestComparatorInDomain checks the value-domain validator accepts comparator
// "in" on config_value and rejects it on sysctl_value, whose engine has no
// such comparator.
//
// @spec comparator-engine
// @ac AC-04
func TestComparatorInDomain(t *testing.T) {
	rule := func(method string, params api.Params) *api.Rule {
		return &api.Rule{ID: "cmp-in", Implementations: []api.Implementation{{Check: api.Check{Method: method, Params: params}}}}
	}
	t.Run("comparator-engine/AC-04/config_value accepts in", func(t *testing.T) {
		r := rule("config_value", api.Params{"path": "/etc/x.conf", "key": "k", "expected": "a|b", "comparator": "in"})
		if errs := ValueDomainErrors(r); len(errs) != 0 {
			t.Errorf("config_value with comparator in rejected: %v", errs)
		}
	})
	t.Run("comparator-engine/AC-04/sysctl_value rejects in", func(t *testing.T) {
		r := rule("sysctl_value", api.Params{"key": "k", "expected": "a|b", "comparator": "in"})
		if errs := ValueDomainErrors(r); len(errs) == 0 {
			t.Error("sysctl_value with comparator in accepted")
		}
	})
}
