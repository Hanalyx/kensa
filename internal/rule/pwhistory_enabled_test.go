package rule

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/check"
)

// Run the shipped check against measured PAM files. The advertised
// feature stays constant even when the generated files no longer match it.
type historyHost struct {
	api.Transport
	dir        string
	authselect bool
}

func (h historyHost) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	profile := "authselect() { return 127; }\n"
	if h.authselect {
		profile = "authselect() { printf '%s\\n' 'Profile ID: sssd' 'Enabled features:' '- with-pwhistory'; }\n"
	}
	return h.Transport.Run(ctx, profile+strings.ReplaceAll(cmd, "/etc/pam.d/", h.dir+"/"))
}

// @spec pam-stack
// @ac AC-08
func TestPwhistoryEnabledShippedRule(t *testing.T) {
	r, err := ParseFile("../../rules/access-control/pam-pwhistory-enabled.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, branch := range []string{"authselect", "default"} {
		t.Run(branch, func(t *testing.T) {
			advertised := branch == "authselect"
			impl, err := Select(r, api.CapabilitySet{"authselect": advertised})
			if err != nil {
				t.Fatal(err)
			}
			if impl.Default == advertised {
				t.Fatalf("wrong implementation for %s", branch)
			}
			for _, tc := range []struct {
				fixture string
				want    bool
				reason  string
			}{
				{"sssd-features", true, ""},
				{"legacy-appended", false, "bypassed at /etc/pam.d/system-auth line 11 (sufficient pam_unix.so)"},
				{"el9-stock", false, "absent"},
			} {
				t.Run(tc.fixture, func(t *testing.T) {
					host := historyHost{
						Transport:  local.New(),
						dir:        filepath.Join("..", "pamstack", "testdata", tc.fixture),
						authselect: advertised,
					}
					result, err := check.Run(t.Context(), host, impl.Check)
					if err != nil {
						t.Fatal(err)
					}
					if result.Passed != tc.want {
						t.Fatalf("passed=%t, want %t: %s", result.Passed, tc.want, result.Detail)
					}
					if !strings.Contains(result.Detail, tc.reason) {
						t.Errorf("detail %q does not identify %q", result.Detail, tc.reason)
					}
				})
			}
		})
	}
}
