package rule

import "testing"

// @spec check-sudo-defaults
// @ac AC-12
func TestSudoReauthPolicy(t *testing.T) {
	r := loadCorpus(t)["sudo-reauth-not-disabled"]
	if len(r.Implementations) == 0 {
		t.Fatal("missing reauthentication check")
	}
	for _, impl := range r.Implementations {
		want := map[string]bool{"timestamp_timeout": true, "authenticate": true}
		for _, c := range flatChecks(impl.Check) {
			option, _ := c.Params["option"].(string)
			if c.Method != "sudo_defaults" || !want[option] || c.Params["require_explicit"] != false || len(c.Params) != 2 {
				t.Fatalf("unexpected reauthentication check: %+v", c)
			}
			delete(want, option)
		}
		if len(want) != 0 {
			t.Errorf("missing reauthentication checks: %v", want)
		}
	}
}
