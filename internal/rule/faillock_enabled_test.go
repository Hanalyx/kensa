package rule

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/check"
)

// Keep the profile and persistence checks satisfied while varying one PAM
// service at a time. The enabled rule must evaluate both files.
type faillockHost struct {
	api.Transport
	dir        string
	advertised bool
	setup      string
}

func (h faillockHost) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	profile := "authselect() { return 127; }\n"
	if h.advertised {
		profile = "authselect() { echo '- with-faillock'; }\n"
	}
	dir := strings.ReplaceAll(h.dir, "'", "'\\''")
	cmd = strings.NewReplacer("/etc/pam.d/", dir+"/", "/etc/security/faillock.conf", "'"+dir+"/faillock.conf'").Replace(cmd)
	return h.Transport.Run(ctx, profile+h.setup+"\n"+cmd)
}

func faillockStack(t *testing.T, fixture, service string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "pamstack", "testdata", fixture, service))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// @spec pam-stack
// @ac AC-06
func TestFaillockShippedRules(t *testing.T) {
	for _, service := range []string{"system-auth", "password-auth"} {
		// The two sssd auth chains have the same shape. Reuse the measured
		// appended system-auth stack as the negative control for both services.
		good := faillockStack(t, "sssd-features", service)
		for _, id := range []string{"pam-faillock-" + service, "pam-faillock-enabled"} {
			rule, err := ParseFile("../../rules/access-control/" + id + ".yml")
			if err != nil {
				t.Fatal(err)
			}
			for _, branch := range []string{"authselect", "default"} {
				advertised := branch == "authselect"
				impl, err := Select(rule, api.CapabilitySet{"authselect": advertised})
				if err != nil {
					t.Fatal(err)
				}
				if impl.Default == advertised {
					t.Fatalf("%s: wrong branch for %s", id, branch)
				}
				for _, tc := range []struct{ name, stack, reason string }{
					{"ordered", good, ""},
					{"appended", faillockStack(t, "legacy-appended", "system-auth"), "bypassed at /etc/pam.d/" + service + " line 5"},
					{"stock", faillockStack(t, "el9-stock", service), "absent: no auth pam_faillock.so preauth"},
					{"missing-anchor", strings.Replace(good, "pam_unix.so", "pam_other.so", 1), "no reachable failure of pam_unix.so"},
					{"missing-authfail", strings.Replace(good, "pam_faillock.so authfail", "pam_other.so authfail", 1), "absent: no auth pam_faillock.so authfail"},
					{"missing-account", strings.Replace(good, "pam_faillock.so\n", "pam_other.so\n", 1), "absent: no account pam_faillock.so"},
				} {
					t.Run(strings.Join([]string{id, branch, service, tc.name}, "/"), func(t *testing.T) {
						host := faillockHost{Transport: local.New(), dir: t.TempDir(), advertised: advertised}
						files := map[string]string{"faillock.conf": "dir = /var/lib/faillock\n"}
						for _, name := range []string{"system-auth", "password-auth"} {
							files[name] = faillockStack(t, "sssd-features", name)
						}
						files[service] = tc.stack
						for name, content := range files {
							if err := os.WriteFile(filepath.Join(host.dir, name), []byte(content), 0600); err != nil {
								t.Fatal(err)
							}
						}
						result, err := check.Run(t.Context(), host, impl.Check)
						if err != nil {
							t.Fatal(err)
						}
						if result.Passed != (tc.reason == "") || !strings.Contains(result.Detail, tc.reason) {
							t.Fatalf("passed=%t detail=%q, expected failure reason %q (empty means PASS)", result.Passed, result.Detail, tc.reason)
						}
					})
				}
			}
		}
	}
}

// Keep both PAM stacks valid so a failed read cannot hide behind a
// separate missing gate or a disabled profile.
// @spec pam-stack
// @ac AC-06
func TestFaillockEnabledReads(t *testing.T) {
	r, err := ParseFile("../../rules/access-control/pam-faillock-enabled.yml")
	if err != nil {
		t.Fatal(err)
	}
	const config = "dir = /var/lib/faillock\n"
	// Override only the file read. The authselect feature check also uses grep.
	const failedGrep = `grep() {
    case "$*" in
        *faillock.conf*) %s; return 2 ;;
        *) command grep "$@" ;;
    esac
}`
	for _, branch := range []string{"authselect", "default"} {
		advertised := branch == "authselect"
		impl, err := Select(r, api.CapabilitySet{"authselect": advertised})
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name, conf, setup string
			wantError         bool
		}{
			{"partial-profile", config, "authselect() { echo '- with-faillock'; return 1; }", true},
			{"denied-profile", config, "authselect() { return 1; }", true},
			{"empty-profile", config, "authselect() { return 0; }", true},
			{"missing-feature", config, "authselect() { echo '- with-faillock-other'; }", false},
			{"partial-config", config, fmt.Sprintf(failedGrep, "echo 'dir = /var/lib/faillock'"), true},
			{"denied-config", config, fmt.Sprintf(failedGrep, "echo denied >&2"), true},
			{"missing-config", "", "", false},
			{"default-directory", "# no configured directory\n", "", false},
			{"volatile-directory", "dir = /run/faillock\n", "", false},
		} {
			if !advertised && strings.HasPrefix(tc.setup, "authselect(") {
				continue
			}
			t.Run(branch+"/"+tc.name, func(t *testing.T) {
				host := faillockHost{Transport: local.New(), dir: t.TempDir(), advertised: advertised, setup: tc.setup}
				for _, service := range []string{"system-auth", "password-auth"} {
					if err := os.WriteFile(filepath.Join(host.dir, service), []byte(faillockStack(t, "sssd-features", service)), 0600); err != nil {
						t.Fatal(err)
					}
				}
				if tc.conf != "" {
					if err := os.WriteFile(filepath.Join(host.dir, "faillock.conf"), []byte(tc.conf), 0600); err != nil {
						t.Fatal(err)
					}
				}
				result, err := check.Run(t.Context(), host, impl.Check)
				if result.Passed || (err != nil) != tc.wantError || (err != nil && !strings.Contains(err.Error(), "required read failed (exit 2)")) {
					t.Fatalf("passed=%t error=%v, expected error=%t", result.Passed, err, tc.wantError)
				}
			})
		}
	}
}
