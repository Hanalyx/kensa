package check

import (
	"context"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// TestConfigValueWhitespaceDelimiter verifies the login.defs class fix: a
// config_value check with delimiter " " extracts the value from a
// whitespace-delimited "KEY value" line (the case that silently returned
// "not found" under the default "=" delimiter).
//
// @spec delimiter-model
// @ac AC-01
func TestConfigValueWhitespaceDelimiter(t *testing.T) {
	t.Run("delimiter-model/AC-01", func(t *testing.T) {})

	// "PASS_MAX_DAYS 60" with delimiter " " and comparator "<=" against 365.
	chk := api.Check{Method: "config_value", Params: api.Params{
		"path": "/etc/login.defs", "key": "PASS_MAX_DAYS",
		"expected": "365", "delimiter": " ", "comparator": "<=",
	}}
	delete(chk.Params, "path")
	chk.Params = oneFile(t, "PASS_MAX_DAYS 60", chk.Params)
	passed, detail, err := runForTest(context.Background(), &shellTransport{}, chk)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !passed {
		t.Errorf("whitespace-delimited key should be found and 60 <= 365 should PASS; detail=%q", detail)
	}

	// Multiple spaces ("KEY   value") must also extract cleanly.
	chk2 := api.Check{Method: "config_value", Params: oneFile(t, "PASS_WARN_AGE   7", api.Params{
		"key": "PASS_WARN_AGE", "expected": "7", "delimiter": " ",
	})}
	passed2, detail2, _ := runForTest(context.Background(), &shellTransport{}, chk2)
	if !passed2 {
		t.Errorf("multi-space line should extract '7' and equal 7; detail=%q", detail2)
	}

	// TAB-delimited ("KEY\tvalue") — the RHEL /etc/login.defs default the
	// space-only fix originally missed (false-FAIL on a compliant host, caught
	// by the live-test review). A whitespace delimiter " " MUST match TAB too.
	chk3 := api.Check{Method: "config_value", Params: oneFile(t, "PASS_WARN_AGE\t7", api.Params{
		"key": "PASS_WARN_AGE", "expected": "7", "delimiter": " ",
	})}
	passed3, detail3, _ := runForTest(context.Background(), &shellTransport{}, chk3)
	if !passed3 {
		t.Errorf("TAB-delimited key must be found and extracted (regression guard); detail=%q", detail3)
	}
}
