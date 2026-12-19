package rule

import (
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// TestValidateConfigValuePrecedence checks that the rule validator rejects
// every invalid config_value precedence definition at load, including inside
// a multi check, and accepts a declared one.
//
// @spec check-config-value-precedence
// @ac AC-01
func TestValidateConfigValuePrecedence(t *testing.T) {
	base := api.Params{"path": "/etc/x.conf", "key": "k", "expected": "1"}
	with := func(extra api.Params) api.Params {
		out := api.Params{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	invalid := map[string]api.Params{
		"dropin_dir alone":                  {"dropin_dir": "/etc/x.conf.d"},
		"dropin_dir without match":          {"dropin_dir": "/etc/x.conf.d", "read_order": "dropins_first"},
		"dropin_dir without read_order":     {"dropin_dir": "/etc/x.conf.d", "match": "last"},
		"read_order without dropin_dir":     {"read_order": "base_first"},
		"scan_pattern with dropin_dir":      {"dropin_dir": "/etc/x.conf.d", "read_order": "dropins_first", "match": "last", "scan_pattern": "conf"},
		"match outside its set":             {"match": "final"},
		"key_case outside its set":          {"key_case": "upper"},
		"inline_comment outside its set":    {"inline_comment": ";"},
		"delimiter_alternative outside set": {"delimiter_alternative": "tab"},
		"delimiter outside its set":         {"delimiter": "]|.*"},
		"section holding ]":                 {"section": "ma]in"},
	}
	for name, extra := range invalid {
		t.Run("check-config-value-precedence/AC-01/"+name, func(t *testing.T) {
			single := &api.Rule{ID: "cv-single", Implementations: []api.Implementation{{
				Check: api.Check{Method: "config_value", Params: with(extra)},
			}}}
			if errs := ValueDomainErrors(single); len(errs) == 0 {
				t.Errorf("want a validator error, got none: %v", errs)
			}
			nested := &api.Rule{ID: "cv-nested", Implementations: []api.Implementation{{
				Check: api.Check{Checks: []api.Check{{Method: "config_value", Params: with(extra)}}},
			}}}
			if errs := ValueDomainErrors(nested); len(errs) == 0 {
				t.Errorf("nested check: want a validator error, got none: %v", errs)
			}
		})
	}
	t.Run("check-config-value-precedence/AC-01/a declared drop-in order is accepted", func(t *testing.T) {
		ok := &api.Rule{ID: "cv-ok", Implementations: []api.Implementation{{
			Check: api.Check{Method: "config_value", Params: with(api.Params{
				"dropin_dir": "/etc/x.conf.d", "read_order": "dropins_first", "match": "last",
				"key_case": "insensitive", "inline_comment": "#", "delimiter_alternative": "whitespace", "section": "main",
			})},
		}}}
		if errs := ValueDomainErrors(ok); len(errs) != 0 {
			t.Errorf("declared precedence rejected: %v", errs)
		}
	})
}
