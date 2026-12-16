package output

import (
	"testing"

	"github.com/Hanalyx/kensa/api"
)

func TestRestrictedPackageHints(t *testing.T) {
	for _, row := range []struct{ mechanism, key, want string }{
		{"apt_present", "preinstalled_name", "provision package rsyslog before remediation"},
		{"package_present", "preinstalled_name", "provision package rsyslog before remediation"},
		{"apt_present", "name", "install package rsyslog"},
	} {
		if got := synthesizeStep(row.mechanism, api.Params{row.key: "rsyslog"}); got != row.want {
			t.Errorf("%s: got %q, want %q", row.key, got, row.want)
		}
	}
}
