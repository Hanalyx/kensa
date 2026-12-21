package rule

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/check"
)

type firewalldHost struct {
	api.Transport
	interfaces string
	status     int
}

func (h firewalldHost) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	// Substitute only the read. Never invoke the host's firewall service.
	const query = "firewall-cmd --zone=trusted --list-interfaces"
	if strings.Count(cmd, "firewall-cmd") != 1 || !strings.Contains(cmd, query) {
		return nil, fmt.Errorf("unexpected firewall query %q", cmd)
	}
	stub := fmt.Sprintf("list_interfaces() { printf '%%s\\n' '%s'; return %d; }\n", h.interfaces, h.status)
	return h.Transport.Run(ctx, stub+strings.Replace(cmd, query, "list_interfaces", 1))
}

func TestFirewalldLoopback(t *testing.T) {
	r, err := ParseFile("../../rules/network/firewalld-loopback.yml")
	if err != nil {
		t.Fatal(err)
	}
	impl, err := Select(r, api.CapabilitySet{})
	if err != nil {
		t.Fatal(err)
	}
	guard, ok := impl.Remediation.Params["unless"].(string)
	if !ok || guard == "" {
		t.Fatal("missing remediation guard")
	}
	for _, tc := range []struct {
		name, interfaces string
		status, wantExit int
	}{
		{"empty", "", 0, 1},
		{"substring", "wlo1", 0, 1},
		{"punctuation", "lo.1 lo-test br-lo", 0, 1},
		{"only", "lo", 0, 0},
		{"first", "lo eth0", 0, 0},
		{"middle", "wlo1\tlo  eth0", 0, 0},
		{"last", "eth0\nlo", 0, 0},
		{"failed", "", 1, 2},
		{"partial", "lo", 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := firewalldHost{Transport: local.New(), interfaces: tc.interfaces, status: tc.status}
			result, err := check.Run(t.Context(), host, impl.Check)
			if (err != nil) != (tc.wantExit == 2) || result.Passed != (tc.wantExit == 0) {
				t.Errorf("check passed=%t err=%v, want exit %d", result.Passed, err, tc.wantExit)
			}
			res, err := host.Run(t.Context(), guard)
			if err != nil {
				t.Fatal(err)
			}
			if res.ExitCode != tc.wantExit {
				t.Errorf("guard exited %d, want %d", res.ExitCode, tc.wantExit)
			}
		})
	}
}
