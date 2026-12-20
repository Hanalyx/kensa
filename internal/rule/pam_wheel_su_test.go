package rule

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/check"
)

// wheelHost keeps the real PAM reader and membership check, substituting
// the test's su stack and wheel group for the workstation's configuration.
type wheelHost struct {
	api.Transport
	lookup string
}

func (h wheelHost) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	lookup := "getent() { [ \"$*\" = 'group wheel' ] || return 1; " + h.lookup + "; }\n"
	return h.Transport.Run(ctx, lookup+strings.ReplaceAll(cmd, "/etc/pam.d/", "./"))
}

// @spec pam-stack
// @ac AC-05
func TestShippedWheelRules(t *testing.T) {
	const (
		root  = "auth sufficient pam_rootok.so\n"
		wheel = "auth required pam_wheel.so use_uid"
		unix  = "auth required pam_unix.so\n"
	)
	for _, id := range []string{"pam-wheel-su", "pam-wheel-su-configured"} {
		t.Run(id, func(t *testing.T) {
			r, err := ParseFile("../../rules/access-control/" + id + ".yml")
			if err != nil {
				t.Fatal(err)
			}
			impl, err := Select(r, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name, stack     string
				populated, want bool
				reason          string
			}{
				{"implicit_wheel", root + wheel + "\n" + unix, false, true, ""},
				{"explicit_wheel", root + wheel + " group=wheel\n" + unix, false, true, ""},
				{"other_group", root + wheel + " group=other\n" + unix, false, false, "group=other"},
				{"bypassed", root + "auth sufficient pam_unix.so\n" + wheel + "\n", false, false, "bypassed at /etc/pam.d/su line 2 (sufficient pam_unix.so)"},
				// Only the CIS rule also requires an empty membership list.
				{"wheel_member", root + wheel + "\n" + unix, true, id == "pam-wheel-su-configured", ""},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Chdir(t.TempDir())
					if err := os.WriteFile("su", []byte(tc.stack), 0600); err != nil {
						t.Fatal(err)
					}
					lookup := "echo wheel:x:10:"
					if tc.populated {
						lookup = "echo wheel:x:10:alice"
					}
					result, err := check.Run(t.Context(), wheelHost{local.New(), lookup}, impl.Check)
					if err != nil {
						t.Fatal(err)
					}
					if result.Passed != tc.want || !strings.Contains(result.Detail, tc.reason) {
						t.Errorf("passed=%t, want %t with detail containing %q: %s", result.Passed, tc.want, tc.reason, result.Detail)
					}
				})
			}
		})
	}
}

// The PAM check passes so the membership result decides the whole rule.
func TestWheelGroupLookup(t *testing.T) {
	r, err := ParseFile("../../rules/access-control/pam-wheel-su.yml")
	if err != nil {
		t.Fatal(err)
	}
	impl, err := Select(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	if err := os.WriteFile("su", []byte("auth required pam_wheel.so use_uid\nauth required pam_unix.so\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, lookup      string
		wantErr, wantPass bool
	}{
		{"failed", "return 2", true, false},
		{"failed_after_output", "echo wheel:x:10:; return 3", true, false},
		{"no_output", "return 0", true, false},
		{"truncated", "printf wheel:x:10:", true, false},
		{"missing_field", "echo wheel:x:10", true, false},
		{"extra_field", "echo wheel:x:10::", true, false},
		{"wrong_group", "echo other:x:10:", true, false},
		{"invalid_gid", "echo wheel:x:bad:", true, false},
		{"overflow_gid", "echo wheel:x:4294967295:", true, false},
		{"multiple_records", "echo wheel:x:10:; echo wheel:x:20:alice", true, false},
		{"malformed_list", "echo wheel:x:10:alice,,bob", true, false},
		{"empty_group", "echo wheel:x:10:", false, true},
		{"members", "echo wheel:x:10:alice,bob", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := check.Run(t.Context(), wheelHost{local.New(), tc.lookup}, impl.Check)
			if tc.wantErr && (err == nil || !strings.Contains(err.Error(), "required read failed (exit 2)")) {
				t.Fatalf("expected a wheel lookup error, got passed=%t, err=%v", result.Passed, err)
			}
			if (err != nil) != tc.wantErr || result.Passed != tc.wantPass || (err != nil && check.OnlyNotAssessable(err)) {
				t.Errorf("passed=%t, err=%v; want passed=%t, error=%t", result.Passed, err, tc.wantPass, tc.wantErr)
			}
		})
	}
}
