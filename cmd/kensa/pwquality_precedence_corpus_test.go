package main

import (
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/rule"
)

// libpwqualityPrecedence is how libpwquality reads its files (settings.c
// pwquality_read_config and read_config_file): pwquality.conf.d/*.conf in
// byte order, then pwquality.conf; the last value wins; keys in any case;
// "#" starts a comment anywhere; "=" or whitespace separates key and value;
// a directory or dangling link in place of pwquality.conf is skipped.
var libpwqualityPrecedence = map[string]string{
	"dropin_dir":            "/etc/security/pwquality.conf.d",
	"read_order":            "dropins_first",
	"match":                 "last",
	"key_case":              "insensitive",
	"inline_comment":        "#",
	"delimiter_alternative": "whitespace",
	"base_nonregular":       "skip",
}

// walkChecks calls fn on every single check in c, nested ones included.
func walkChecks(c api.Check, fn func(api.Check)) {
	if len(c.Checks) > 0 {
		for _, child := range c.Checks {
			walkChecks(child, fn)
		}
		return
	}
	fn(c)
}

// TestPwqualityRulesDeclarePrecedence checks every corpus check that reads
// pwquality.conf declares libpwquality's precedence, that no command check
// greps the file by hand, and that the validator accepts the corpus.
//
// @spec check-config-value-precedence
// @ac AC-16
func TestPwqualityRulesDeclarePrecedence(t *testing.T) {
	t.Run("check-config-value-precedence/AC-16", func(t *testing.T) {})
	found := 0
	for _, r := range loadCorpusRules(t) {
		for i := range r.Implementations {
			walkChecks(r.Implementations[i].Check, func(c api.Check) {
				switch c.Method {
				case "config_value":
					if c.Params["path"] != "/etc/security/pwquality.conf" {
						return
					}
					found++
					for k, want := range libpwqualityPrecedence {
						if k == "delimiter_alternative" && c.Params["expected"] == "" {
							continue // a bare key has no separator
						}
						if got, _ := c.Params[k].(string); got != want {
							t.Errorf("%s: config_value on pwquality.conf has %s=%q, want %q", r.ID, k, got, want)
						}
					}
				case "command":
					run, _ := c.Params["run"].(string)
					cmd, _ := c.Params["cmd"].(string)
					if strings.Contains(run+cmd, "pwquality.conf") {
						t.Errorf("%s: a command check reads pwquality.conf; use config_value with libpwquality's precedence", r.ID)
					}
				}
			})
		}
		for _, e := range rule.ValueDomainErrors(r) {
			t.Errorf("%s: %s: %s", r.ID, e.Field, e.Msg)
		}
	}
	if found < 13 {
		t.Errorf("found %d config_value checks on pwquality.conf, want at least 13", found)
	}
}
