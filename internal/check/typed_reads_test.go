package check

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
)

// sysctl_value translates a key to its /proc/sys file as sysctl(8) does.
//
// @spec check-outcome-contract
// @ac AC-21
func TestSysctlProcPath(t *testing.T) {
	t.Run("check-outcome-contract/AC-21", func(t *testing.T) {
		for _, c := range []struct{ key, want string }{
			{"net.ipv4.ip_forward", "/proc/sys/net/ipv4/ip_forward"},
			{"kernel.kptr_restrict", "/proc/sys/kernel/kptr_restrict"},
			{"net.ipv4.conf.eth0/1.rp_filter", "/proc/sys/net/ipv4/conf/eth0.1/rp_filter"},
			{"net.ipv6.conf.vlan0/100/2.disable_ipv6", "/proc/sys/net/ipv6/conf/vlan0.100.2/disable_ipv6"},
			{"net/ipv4/conf/eth0.1/rp_filter", "/proc/sys/net/ipv4/conf/eth0.1/rp_filter"},
			{"net/ipv4/ip_forward", "/proc/sys/net/ipv4/ip_forward"},
			{"fs.suid_dumpable", "/proc/sys/fs/suid_dumpable"},
			{"vm", "/proc/sys/vm"},
		} {
			got, err := sysctlProcPath(c.key)
			if err != nil || got != c.want {
				t.Errorf("%q: got %q, %v; want %q", c.key, got, err, c.want)
			}
		}
		for _, key := range []string{"", "net..ipv4", ".net", "net.", "../etc", "net/../../etc", "net.ipv4/..", "a\nb", "net//ipv4", "./x"} {
			if got, err := sysctlProcPath(key); err == nil {
				t.Errorf("%q: got %q, want an invalid key", key, got)
			}
		}
		// An invalid key is an invalid definition: no command is sent.
		ft := &fakeTransport{}
		res, err := Run(context.Background(), ft, sysctlCheck("net..x", "0"))
		if verdict(res, err) != "error" {
			t.Fatalf("invalid key: %s", verdict(res, err))
		}
	})
}

// A /proc/sys entry that holds an empty value is an answer. The kernel
// prints only a newline, and the transports drop it, so the read succeeds
// with no output.
//
// @spec check-outcome-contract
// @ac AC-21
func TestSysctlValue_EmptyValueIsAnAnswer(t *testing.T) {
	t.Run("check-outcome-contract/AC-21", func(t *testing.T) {
		for _, c := range []struct{ expected, want string }{{"|/bin/false", "fail"}, {"0", "fail"}} {
			ft := &fakeTransport{cmdResult: map[string]api.CommandResult{
				SysctlReadCommand("kernel.core_pattern"): result(0, ""),
			}}
			res, err := Run(context.Background(), ft, sysctlCheck("kernel.core_pattern", c.expected))
			if got := verdict(res, err); got != c.want {
				t.Errorf("expected %q: %s, want %s", c.expected, got, c.want)
			}
		}
	})
}

// package_installed decides from the package databases that answer.
//
// @spec check-outcome-contract
// @ac AC-15
func TestPackagePresence(t *testing.T) {
	t.Run("check-outcome-contract/AC-15", func(t *testing.T) {
		both := func(rpm, dpkg string) map[string]api.CommandResult {
			return map[string]api.CommandResult{
				rpmAbsenceCommand("aide"):  result(0, rpm),
				dpkgAbsenceCommand("aide"): result(0, dpkg),
			}
		}
		for _, c := range []struct {
			name, method string
			answers      map[string]api.CommandResult
			want         string
		}{
			{"rpm lists it", "package_installed", both(rpmDBOK+rpmInst("aide"), noTool), "pass"},
			{"rpm answers not installed", "package_installed", both(rpmDBOK+rpmNotInst("aide"), noTool), "fail"},
			{"dpkg lists it installed", "package_installed", both(noTool, dpkgDBOK+dpkgListed("ii ", "aide")), "pass"},
			{"dpkg lists it held and installed", "package_installed", both(noTool, dpkgDBOK+dpkgListed("hi ", "aide")), "pass"},
			{"dpkg lists only its configuration files", "package_installed", both(noTool, dpkgDBOK+dpkgListed("rc ", "aide")), "fail"},
			{"dpkg lists it half-configured", "package_installed", both(noTool, dpkgDBOK+dpkgListed("iF ", "aide")), "fail"},
			{"dpkg lists it with an error flag", "package_installed", both(noTool, dpkgDBOK+dpkgListed("iiR", "aide")), "fail"},
			{"dpkg finds no such package", "package_installed", both(noTool, dpkgDBOK+dpkgNotFound("aide")), "fail"},
			{"rpm database unreadable", "package_installed", both(rpmDBBroken+rpmNotInst("aide"), noTool), "error"},
			{"rpm database unreadable, dpkg lists it", "package_installed", both(rpmDBBroken+rpmNotInst("aide"), dpkgDBOK+dpkgListed("ii ", "aide")), "pass"},
			{"no database answers", "package_installed", both(noTool, noTool), "error"},
			{"dpkg_installed, not installed", "dpkg_installed", map[string]api.CommandResult{dpkgAbsenceCommand("aide"): result(0, dpkgDBOK+dpkgNotFound("aide"))}, "fail"},
			{"dpkg_installed, no dpkg", "dpkg_installed", map[string]api.CommandResult{dpkgAbsenceCommand("aide"): result(0, noTool)}, "error"},
		} {
			ft := &fakeTransport{cmdResult: c.answers}
			res, err := Run(context.Background(), ft, api.Check{Method: c.method, Params: api.Params{"name": "aide"}})
			if got := verdict(res, err); got != c.want {
				t.Errorf("%s: %s (detail %q, err %v), want %s", c.name, got, res.Detail, err, c.want)
			}
		}
	})
}

// Readers that judge another program's report accept only the answers the
// program defines.
//
// @spec check-outcome-contract
// @ac AC-04
func TestTypedReaders_OnlyDefinedAnswers(t *testing.T) {
	t.Run("check-outcome-contract/AC-04", func(t *testing.T) {
		statCheck := api.Check{Method: "file_permissions", Params: api.Params{"path": "/etc/x", "mode": "600"}}
		for _, c := range []struct {
			name    string
			chk     api.Check
			answers map[string]api.CommandResult
			want    string
		}{
			{"apparmor exit 2, enforcing wanted", api.Check{Method: "apparmor_state", Params: api.Params{}},
				map[string]api.CommandResult{aaStatusCommand: result(2, "")}, "fail"},
			{"apparmor exit 2, loaded wanted", api.Check{Method: "apparmor_state", Params: api.Params{"state": "loaded"}},
				map[string]api.CommandResult{aaStatusCommand: result(2, "")}, "pass"},
			{"apparmor exit 1, loaded wanted", api.Check{Method: "apparmor_state", Params: api.Params{"state": "loaded"}},
				map[string]api.CommandResult{aaStatusCommand: result(1, "")}, "fail"},
			{"apparmor exit 4", api.Check{Method: "apparmor_state", Params: api.Params{"state": "loaded"}},
				map[string]api.CommandResult{aaStatusCommand: result(4, "")}, "error"},
			{"stat prints something else", statCheck,
				map[string]api.CommandResult{fileStatCommand("/etc/x"): result(0, "present\nstat: cannot statx\n")}, "error"},
			{"stat prints nothing", statCheck,
				map[string]api.CommandResult{fileStatCommand("/etc/x"): result(0, "present\n")}, "error"},
			{"the probe prints an unknown word", statCheck,
				map[string]api.CommandResult{fileStatCommand("/etc/x"): result(0, "maybe\n")}, "error"},
			{"grep exits 2", api.Check{Method: "file_content", Params: api.Params{"path": "/etc/x", "expected_content": "a"}},
				map[string]api.CommandResult{fileGrepCommand("/etc/x", "-qF", "a"): result(0, "present\nkensa-grep 2\n")}, "error"},
			{"getenforce exits 1 printing a mode", api.Check{Method: "selinux_state", Params: api.Params{"state": "Enforcing"}},
				map[string]api.CommandResult{getenforceCommand: result(1, "Permissive\n")}, "error"},
			{"findmnt finds it but prints no options", api.Check{Method: "mount_option", Params: api.Params{"mount_point": "/tmp", "options": []any{"nodev"}}},
				map[string]api.CommandResult{findmntCommand("/tmp"): result(0, "\n")}, "error"},
			{"findmnt lists stacked mounts: the last is in effect", api.Check{Method: "mount_option", Params: api.Params{"mount_point": "/tmp", "options": []any{"nodev"}}},
				map[string]api.CommandResult{findmntCommand("/tmp"): result(0, "rw,nodev\nrw,relatime\n")}, "fail"},
			{"sshd -T exits 255", api.Check{Method: "sshd_effective_config", Params: api.Params{"key": "port", "expected": "22"}},
				map[string]api.CommandResult{sshdCommand: result(255, "port 22\n")}, "error"},
			{"service_active prints an unknown state", api.Check{Method: "service_active", Params: api.Params{"name": "x"}},
				map[string]api.CommandResult{isActiveCommand("x"): result(4, "unknown\n")}, "error"},
		} {
			ft := &fakeTransport{cmdResult: c.answers}
			res, err := Run(context.Background(), ft, c.chk)
			if got := verdict(res, err); got != c.want {
				t.Errorf("%s: %s (detail %q, err %v), want %s", c.name, got, res.Detail, err, c.want)
			}
		}
	})
}

// grub_parameter evaluates /etc/default/grub as the shell that sources it,
// and reports a value it cannot evaluate as a failed read.
//
// @spec check-outcome-contract
// @ac AC-22
func TestGrubCmdlineTokens(t *testing.T) {
	t.Run("check-outcome-contract/AC-22", func(t *testing.T) {
		for _, c := range []struct {
			name  string
			lines []string
			want  string
			err   bool
		}{
			{"double quotes", []string{`GRUB_CMDLINE_LINUX="a=1 b"`}, "a=1 b", false},
			{"single quotes", []string{`GRUB_CMDLINE_LINUX='a=1 b'`}, "a=1 b", false},
			{"bare word with a comment", []string{`GRUB_CMDLINE_LINUX=a=1 # note`}, "a=1", false},
			{"last assignment wins", []string{`GRUB_CMDLINE_LINUX="a=1"`, `GRUB_CMDLINE_LINUX="a=0"`}, "a=0", false},
			{"export", []string{`export GRUB_CMDLINE_LINUX="a=1"`}, "a=1", false},
			{"self reference", []string{`GRUB_CMDLINE_LINUX="a=1"`, `GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX audit=1"`}, "a=1 audit=1", false},
			{"both variables", []string{`GRUB_CMDLINE_LINUX="a"`, `GRUB_CMDLINE_LINUX_DEFAULT="b"`}, "a b", false},
			{"other lines ignored", []string{`# GRUB_CMDLINE_LINUX="x"`, `GRUB_TIMEOUT=5`, `GRUB_DISTRIBUTOR="$(sed 's, release .*$,,g' /etc/system-release)"`}, "", false},
			{"another variable", []string{`GRUB_CMDLINE_LINUX="$EXTRA"`}, "", true},
			{"command substitution", []string{"GRUB_CMDLINE_LINUX=\"`echo x`\""}, "", true},
			{"unclosed quote", []string{`GRUB_CMDLINE_LINUX="a`}, "", true},
		} {
			got, err := grubCmdlineTokens(c.lines)
			if (err != nil) != c.err {
				t.Errorf("%s: err %v, want error %v", c.name, err, c.err)
				continue
			}
			if s := join(got); !c.err && s != c.want {
				t.Errorf("%s: got %q, want %q", c.name, s, c.want)
			}
		}
		for _, c := range []struct {
			tokens   []string
			expected string
			want     bool
		}{
			{[]string{"audit=1"}, "1", true},
			{[]string{"audit"}, "1", false},
			{[]string{"audit"}, "0", false},
			{[]string{"audit=0", "audit"}, "1", false},
			{[]string{"audit=1", "audit"}, "1", true},
			{[]string{"audit=0"}, "1", false},
			{[]string{"audit_backlog_limit=8192"}, "1", false},
			{[]string{"audit=1", "audit=0"}, "1", false},
			{[]string{"audit=0", "audit=1"}, "1", true},
		} {
			if got := cmdlineHas(c.tokens, "audit", c.expected); got != c.want {
				t.Errorf("%v expected %s: got %v", c.tokens, c.expected, got)
			}
		}
	})
}

func join(s []string) string {
	out := ""
	for i, w := range s {
		if i > 0 {
			out += " "
		}
		out += w
	}
	return out
}

// lostTransport answers from cmdResult and loses the connection on lost.
type lostTransport struct {
	fakeTransport
	lost string
}

func (l *lostTransport) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if cmd == l.lost {
		return nil, fmt.Errorf("run: %w", completion.ErrConnectionLost)
	}
	return l.fakeTransport.Run(ctx, cmd)
}

// A check with two requirements reports a read that failed in either
// before a FAIL in the other (check-outcome-contract C-01), and a command
// that got no answer before both.
//
// @spec check-outcome-contract
// @ac AC-04
func TestTypedReaders_TwoRequirementsOrder(t *testing.T) {
	t.Run("check-outcome-contract/AC-04", func(t *testing.T) {
		both := api.Check{Method: "service_state", Params: api.Params{"name": "svc", "enabled": true, "active": true}}
		noUnit := map[string]api.CommandResult{
			isEnabledCommand("svc"): result(1, ""),
			unitFileCommand("svc"):  result(0, "absent\nabsent\n"),
		}
		for _, c := range []struct {
			name    string
			chk     api.Check
			answers map[string]api.CommandResult
			lost    string
			want    string
		}{
			{"enabled fails, active unread", both, merge(noUnit, map[string]api.CommandResult{
				isActiveCommand("svc"): result(1, ""),
			}), "", "error"},
			{"enabled fails, active fails", both, merge(noUnit, map[string]api.CommandResult{
				isActiveCommand("svc"): result(3, "inactive\n"),
			}), "", "fail"},
			{"enabled fails, active lost", both, noUnit, isActiveCommand("svc"), "error"},
			{"grub: running fails, persistent unread", api.Check{Method: "grub_parameter", Params: api.Params{"key": "audit", "expected": "1"}},
				map[string]api.CommandResult{
					cmdlineCommand:     result(0, "ro audit=0\n"),
					grubDefaultCommand: result(0, "kensa-denied\n"),
				}, "", "error"},
			{"grub: running fails, no persistent file", api.Check{Method: "grub_parameter", Params: api.Params{"key": "audit", "expected": "1"}},
				map[string]api.CommandResult{
					cmdlineCommand:     result(0, "ro audit=0\n"),
					grubDefaultCommand: result(0, "kensa-absent\n"),
				}, "", "fail"},
		} {
			tr := &lostTransport{fakeTransport: fakeTransport{cmdResult: c.answers}, lost: c.lost}
			res, err := Run(context.Background(), tr, c.chk)
			got := verdict(res, err)
			if got != c.want {
				t.Errorf("%s: %s (detail %q, err %v), want %s", c.name, got, res.Detail, err, c.want)
			}
			if c.lost != "" && !errors.Is(err, completion.ErrConnectionLost) {
				t.Errorf("%s: err %v, want ErrConnectionLost", c.name, err)
			}
		}
	})
}

func merge(a, b map[string]api.CommandResult) map[string]api.CommandResult {
	out := map[string]api.CommandResult{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}
