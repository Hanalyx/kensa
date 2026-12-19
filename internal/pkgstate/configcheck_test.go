package pkgstate_test

import (
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/pkgstate"
	"github.com/Hanalyx/kensa/internal/pkgstate/pkgstatetest"
)

// package_absent refuses before removing a package whose configuration
// files differ from the package, and when rpm -V gives no definite answer.
//
// @spec handler-package-absent
// @ac AC-14
func TestAbsentRefusesAChangedConfigurationFile(t *testing.T) {
	t.Log("// @spec handler-package-absent\n// @ac AC-14")
	const bind = "bind-32:9.16.50-12.el9_9.1.x86_64"
	for _, c := range []struct {
		name  string
		setup func(m *pkgstatetest.Model)
		want  []string
	}{
		{"a changed and a missing configuration file", func(m *pkgstatetest.Model) {
			m.ConfigChanged = map[string][]string{"bind": {"S.5......  c /etc/named.conf", "missing   c /etc/named.rfc1912.zones"}}
		}, []string{"/etc/named.conf, /etc/named.rfc1912.zones", ".rpmsave"}},
		{"rpm -V fails", func(m *pkgstatetest.Model) { m.ConfigCheckFail = true }, []string{"rpm could not check the configuration files (exit 2)"}},
	} {
		t.Run("handler-package-absent/AC-14/"+c.name, func(t *testing.T) {
			run := runPackageStep(t, true, false, "bind", map[string]string{bind: "1700000001"}, c.setup)
			if run.res.Status != api.StatusRefused || !run.res.HostUnchanged || len(run.res.Steps) != 1 {
				t.Fatalf("status %s unchanged %v steps %+v", run.res.Status, run.res.HostUnchanged, run.res.Steps)
			}
			d := run.res.Steps[0].Detail
			for _, w := range append(c.want, "so a rollback could not restore it") {
				if !strings.Contains(d, w) {
					t.Errorf("detail lacks %q: %s", w, d)
				}
			}
			for _, cmd := range run.model.Runs() {
				if strings.Contains(cmd, "dnf remove") {
					t.Errorf("a refused removal sent %q", cmd)
				}
			}
		})
	}
	t.Run("handler-package-absent/AC-14/the measured answers", func(t *testing.T) {
		// rpm 4.14.3 (Rocky 8), 4.16.1.3 (AlmaLinux 9) and 4.19.1.1
		// (AlmaLinux 10) printed the same for vsftpd.
		for _, a := range []struct {
			out    string
			reason string
		}{
			{"kensa-cfg-exit 0", ""},
			{"missing   c /etc/vsftpd/ftpusers\nS.5......  c /etc/vsftpd/vsftpd.conf\nkensa-cfg-exit 1", "(/etc/vsftpd/ftpusers, /etc/vsftpd/vsftpd.conf)"},
			{".M.......  c /etc/vsftpd/user_list\nkensa-cfg-exit 1", "(/etc/vsftpd/user_list)"},
			{"package vsftpd-3.0.5-6.el9.x86_64 is not installed\nkensa-cfg-exit 1", "could not check"},
			{"kensa-cfg-exit 1", "could not check"},
			{"S.5......  c /etc/x\n", "could not check"},
			{"stray\nkensa-cfg-exit 0", "could not check"},
		} {
			got := pkgstate.ParseRPMConfigCheck(&api.CommandResult{Stdout: a.out})
			if (a.reason == "") != (got == "") || !strings.Contains(got, a.reason) {
				t.Errorf("%q: got %q, want %q", a.out, got, a.reason)
			}
		}
		if _, err := pkgstate.RPMConfigCheck([]string{"-x"}); err == nil {
			t.Error("an option was accepted as a package")
		}
		if _, err := pkgstate.RPMConfigCheck([]string{"a'b"}); err == nil {
			t.Error("a quote was accepted")
		}
	})
}
