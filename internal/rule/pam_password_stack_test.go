package rule

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/check"
)

// Start with the measured Rocky 9 stacks. Move one line to the end of
// one file, keeping all its arguments and every other line unchanged.
func passwordStackDir(t *testing.T, service, typ, module string) string {
	t.Helper()
	dir := t.TempDir()
	for _, file := range []string{"system-auth", "password-auth"} {
		data, err := os.ReadFile(filepath.Join("..", "pamstack", "testdata", "el9-stock", file))
		if err != nil {
			t.Fatal(err)
		}
		if file == service {
			lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
			matched := -1
			for i, line := range lines {
				fields := strings.Fields(line)
				if len(fields) >= 3 && fields[0] == typ && fields[2] == module {
					if matched != -1 {
						t.Fatalf("multiple %s %s lines in %s", typ, module, file)
					}
					matched = i
				}
			}
			if matched < 0 {
				t.Fatalf("no %s %s line in %s", typ, module, file)
			}
			moved := lines[matched]
			copy(lines[matched:], lines[matched+1:])
			lines[len(lines)-1] = moved
			data = []byte(strings.Join(lines, "\n") + "\n")
		}
		if err := os.WriteFile(filepath.Join(dir, file), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// @spec pam-stack
// @ac AC-04
func TestShippedPasswordStacks(t *testing.T) {
	t.Run("pam-stack/AC-04", func(t *testing.T) {
		for _, tc := range []struct {
			id       string
			services []string
		}{
			{"pam-pwquality-system-auth", []string{"system-auth"}},
			{"pam-pwquality-password-auth", []string{"password-auth"}},
			{"pam-pwquality-enabled", []string{"system-auth", "password-auth"}},
		} {
			for _, branch := range []string{"authselect", "default"} {
				t.Run(tc.id+"/"+branch, func(t *testing.T) {
					chk := passwordStackCheck(t, tc.id, branch == "authselect")
					for _, moved := range []string{"", "system-auth", "password-auth"} {
						name := moved
						if name == "" {
							name = "stock"
						}
						t.Run(name, func(t *testing.T) {
							host := historyHost{Transport: local.New(), dir: passwordStackDir(t, moved, "password", "pam_pwquality.so"), authselect: branch == "authselect"}
							result, err := check.Run(t.Context(), host, chk)
							if err != nil {
								t.Fatal(err)
							}
							want := !slices.Contains(tc.services, moved)
							if result.Passed != want || !want && !strings.Contains(result.Detail, "bypassed at /etc/pam.d/"+moved+" line 10 (sufficient pam_unix.so)") {
								t.Fatalf("passed=%t, want %t: %s", result.Passed, want, result.Detail)
							}
						})
					}
				})
			}
		}
		t.Run("pam-unix-enabled/default", func(t *testing.T) {
			chk := passwordStackCheck(t, "pam-unix-enabled", false)
			for _, typ := range []string{"stock", "auth", "password"} {
				t.Run(typ, func(t *testing.T) {
					service := "system-auth"
					if typ == "stock" {
						service = ""
					}
					host := historyHost{Transport: local.New(), dir: passwordStackDir(t, service, typ, "pam_unix.so")}
					result, err := check.Run(t.Context(), host, chk)
					if err != nil {
						t.Fatal(err)
					}
					want := typ == "stock"
					if result.Passed != want || !want && !strings.Contains(result.Detail, "cannot grant:") {
						t.Fatalf("passed=%t, want %t: %s", result.Passed, want, result.Detail)
					}
				})
			}
		})
	})
}

func passwordStackCheck(t *testing.T, id string, authselect bool) api.Check {
	t.Helper()
	r, err := ParseFile(filepath.Join("..", "..", "rules", "access-control", id+".yml"))
	if err != nil {
		t.Fatal(err)
	}
	impl, err := Select(r, api.CapabilitySet{"authselect": authselect})
	if err != nil {
		t.Fatal(err)
	}
	if impl.Default == authselect {
		t.Fatalf("%s: wrong implementation for authselect=%t", id, authselect)
	}
	return impl.Check
}
