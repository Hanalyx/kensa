package main

import (
	"sort"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// TestLoginDefsDelimiterDeclared verifies every config_value check of the 6
// /etc/login.defs rules finds a whitespace-delimited key, so none silently
// reports "not found", and that each rule treats whitespace as the canonical
// separator.
//
// @spec delimiter-model
// @ac AC-02
func TestLoginDefsDelimiterDeclared(t *testing.T) {
	t.Run("delimiter-model/AC-02", func(t *testing.T) {})
	want := []string{
		"default-umask", "login-defs-pass-max-days", "pam-faildelay",
		"password-min-age", "password-warn-age", "shadow-hashing-rounds",
	}
	rules := map[string]*api.Rule{}
	for _, r := range loadCorpusRules(t) {
		rules[r.ID] = r
	}
	var missing []string
	for _, id := range want {
		r, ok := rules[id]
		if !ok {
			t.Errorf("rule %q not found in corpus", id)
			continue
		}
		// Each config_value check on the file, nested ones included, must
		// find a whitespace-delimited key: delimiter " ", or another
		// delimiter with delimiter_alternative whitespace. At least one must
		// declare delimiter " " or canonical_delimiter " ".
		declared, ok := false, true
		for i := range r.Implementations {
			walkChecks(r.Implementations[i].Check, func(c api.Check) {
				if c.Method != "config_value" || c.Params["path"] != "/etc/login.defs" {
					return
				}
				if c.Params["canonical_delimiter"] == " " {
					declared = true
				}
				switch {
				case c.Params["delimiter"] == " ":
					declared = true
				case c.Params["delimiter_alternative"] == "whitespace":
				default:
					ok = false
				}
			})
		}
		if !declared || !ok {
			missing = append(missing, id)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("login.defs rules missing delimiter on their config_value check: %v", missing)
	}
}
