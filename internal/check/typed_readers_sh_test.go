package check

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// These tests run each typed reader's real command with sh against a
// temporary tree and stub programs, so they judge behavior, not command
// text.

// readerHost is a temporary host: root holds the files, bin the stub
// programs, and host paths in commands are rewritten into root.
type readerHost struct {
	root string
	tr   *shTransport
}

func newReaderHost(t *testing.T) *readerHost {
	t.Helper()
	needNonRoot(t)
	root := t.TempDir()
	bin := t.TempDir()
	mk(t, root+"/procsys", 0o755)
	return &readerHost{root: root, tr: &shTransport{t: t, bin: bin, subst: [][2]string{
		{"/proc/sys/", root + "/procsys/"},
		{"/proc/cmdline", root + "/cmdline"},
		{"/etc/default/grub", root + "/grub"},
	}}}
}

func (h *readerHost) write(t *testing.T, rel, content string, mode os.FileMode) string {
	t.Helper()
	p := h.root + "/" + rel
	if i := strings.LastIndex(p, "/"); i > 0 {
		if err := os.MkdirAll(p[:i], 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(p, 0o644) })
	return p
}

func (h *readerHost) stub(t *testing.T, name, body string) {
	t.Helper()
	script(t, h.tr.bin, name, body)
}

type readerCase struct {
	name  string
	chk   api.Check
	setup func(t *testing.T, h *readerHost)
	want  string
}

func runReaderCases(t *testing.T, cases []readerCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newReaderHost(t)
			c.setup(t, h)
			chk := c.chk
			if p, ok := chk.Params["path"].(string); ok && strings.HasPrefix(p, "@") {
				params := api.Params{}
				for k, v := range chk.Params {
					params[k] = v
				}
				params["path"] = h.root + p[1:]
				chk.Params = params
			}
			res, err := Run(context.Background(), h.tr, chk)
			if got := verdict(res, err); got != c.want {
				t.Fatalf("%s (detail %q, err %v), want %s", got, res.Detail, err, c.want)
			}
		})
	}
}

// Stub programs.
const (
	exit1Silent  = "exit 1\n"
	exit127      = "echo \"$0: not found\" >&2; exit 127\n"
	rpmDBDenied  = "echo 'error: cannot open Packages database in /var/lib/rpm' >&2; exit 1\n"
	dpkgNoAnswer = "echo \"dpkg-query: no packages found matching $(eval echo \\${$#})\" >&2; exit 1\n"
	// findmntOnlyRoot finds the root file system and nothing else.
	findmntOnlyRoot = "for a; do last=$a; done; [ \"$last\" = / ] && echo / && exit 0; exit 1\n"
	dpkgDenied      = "echo 'dpkg-query: error: cannot open /var/lib/dpkg/status: Permission denied' >&2; exit 2\n"
)

func sysctlCheck(key, expected string) api.Check {
	return api.Check{Method: "sysctl_value", Params: api.Params{"key": key, "expected": expected}}
}

func grubCheck() api.Check {
	return api.Check{Method: "grub_parameter", Params: api.Params{"key": "audit", "expected": "1"}}
}

func withSysctlStub(t *testing.T, h *readerHost) {
	// sysctl as it answers for a key it cannot read.
	h.stub(t, "sysctl", "echo \"sysctl: cannot stat /proc/sys/$2: No such file or directory\" >&2; exit 255\n")
}

// A read the host denies gives ERROR, for each typed reader.
//
// @spec check-outcome-contract
// @ac AC-03
func TestTypedReaders_DeniedReadIsError(t *testing.T) {
	t.Run("check-outcome-contract/AC-03", func(t *testing.T) {
		runReaderCases(t, []readerCase{
			{"file_exists under a directory the scan cannot search",
				api.Check{Method: "file_exists", Params: api.Params{"path": "@/hidden/x"}},
				func(t *testing.T, h *readerHost) { h.hide(t) }, "error"},
			{"file_permissions under a directory the scan cannot search",
				api.Check{Method: "file_permissions", Params: api.Params{"path": "@/hidden/x", "mode": "600"}},
				func(t *testing.T, h *readerHost) { h.hide(t) }, "error"},
			{"file_content on a file the scan cannot read",
				api.Check{Method: "file_content", Params: api.Params{"path": "@/f", "expected_content": "x"}},
				func(t *testing.T, h *readerHost) { h.write(t, "f", "x\n", 0o000) }, "error"},
			{"file_content_match on a file the scan cannot read",
				api.Check{Method: "file_content_match", Params: api.Params{"path": "@/f", "pattern": "x"}},
				func(t *testing.T, h *readerHost) { h.write(t, "f", "x\n", 0o000) }, "error"},
			{"sysctl_value on an entry the scan cannot read", sysctlCheck("kernel.kptr_restrict", "1"),
				func(t *testing.T, h *readerHost) {
					withSysctlStub(t, h)
					h.write(t, "procsys/kernel/kptr_restrict", "1\n", 0o000)
				}, "error"},
			{"grub_parameter with /etc/default/grub unreadable", grubCheck(),
				func(t *testing.T, h *readerHost) {
					h.write(t, "cmdline", "ro audit=1\n", 0o644)
					h.write(t, "grub", "GRUB_CMDLINE_LINUX=\"audit=1\"\n", 0o000)
				}, "error"},
			{"service_state enabled true, disabled, with a unit directory unreadable",
				api.Check{Method: "service_state", Params: api.Params{"name": "kensa-fx", "enabled": true}},
				func(t *testing.T, h *readerHost) {
					h.units(t, "echo disabled; exit 1")
					mk(t, h.root+"/etc/systemd/system", 0o000)
				}, "error"},
			{"service_enabled, disabled, with a unit directory unreadable",
				api.Check{Method: "service_enabled", Params: api.Params{"name": "kensa-fx"}},
				func(t *testing.T, h *readerHost) {
					h.units(t, "echo disabled; exit 1")
					mk(t, h.root+"/etc/systemd/system", 0o000)
				}, "error"},
			{"sshd_effective_config as an identity that cannot read the host keys",
				api.Check{Method: "sshd_effective_config", Params: api.Params{"key": "permitrootlogin", "expected": "no"}},
				func(t *testing.T, h *readerHost) {
					h.stub(t, "sshd", "echo 'sshd: no hostkeys available -- exiting.' >&2; exit 1\n")
				}, "error"},
			{"apparmor_state with insufficient privileges",
				api.Check{Method: "apparmor_state", Params: api.Params{}},
				func(t *testing.T, h *readerHost) {
					h.stub(t, "aa-status", "echo 'You do not have enough privilege to read the profile set.' >&2; exit 4\n")
				}, "error"},
			{"dpkg_installed with the status file unreadable",
				api.Check{Method: "dpkg_installed", Params: api.Params{"name": "aide"}},
				func(t *testing.T, h *readerHost) { h.stub(t, "dpkg-query", dpkgDenied); h.stub(t, "dpkg", dpkgDenied) }, "error"},
			{"package_state present with the rpm database unreadable",
				api.Check{Method: "package_state", Params: api.Params{"name": "aide", "state": "present"}},
				func(t *testing.T, h *readerHost) {
					h.stub(t, "rpm", rpmDBDenied)
					h.stub(t, "dpkg-query", dpkgNoAnswer)
					h.stub(t, "dpkg", exit1Silent)
				}, "error"},
		})
	})
}

// hide makes root/hidden a directory the scan identity cannot search.
func (h *readerHost) hide(t *testing.T) {
	t.Helper()
	mk(t, h.root+"/hidden", 0o000)
}

// units gives the host three unit directories and a systemctl stub whose
// is-enabled, is-active and get-default run answer.
func (h *readerHost) units(t *testing.T, answer string) []string {
	t.Helper()
	dirs := []string{h.root + "/etc/systemd/system", h.root + "/run/systemd/system", h.root + "/usr/lib/systemd/system"}
	for _, d := range dirs {
		mk(t, d, 0o755)
	}
	h.stub(t, "systemd-analyze", "printf '%s\\n' '"+strings.Join(dirs, "' '")+"'\n")
	h.stub(t, "systemctl", answer+"\n")
	return dirs
}

// A read that fails gives ERROR, for each typed reader.
//
// @spec check-outcome-contract
// @ac AC-04
func TestTypedReaders_FailedReadIsError(t *testing.T) {
	t.Run("check-outcome-contract/AC-04", func(t *testing.T) {
		runReaderCases(t, []readerCase{
			{"sysctl_value with no /proc/sys entry", sysctlCheck("net.ipv4.kensa_none", "0"),
				func(t *testing.T, h *readerHost) { withSysctlStub(t, h) }, "error"},
			{"service_state enabled true, systemd not answering, unit file present",
				api.Check{Method: "service_state", Params: api.Params{"name": "kensa-fx", "enabled": true}},
				func(t *testing.T, h *readerHost) {
					d := h.units(t, exit1Silent)
					touch(t, d[2]+"/kensa-fx.service", 0o644)
				}, "error"},
			{"service_enabled, no state, unit file present",
				api.Check{Method: "service_enabled", Params: api.Params{"name": "kensa-fx"}},
				func(t *testing.T, h *readerHost) {
					d := h.units(t, exit1Silent)
					touch(t, d[2]+"/kensa-fx.service", 0o644)
				}, "error"},
			{"service_state active true, no unit state",
				api.Check{Method: "service_state", Params: api.Params{"name": "kensa-fx", "active": true}},
				func(t *testing.T, h *readerHost) {
					h.units(t, "echo 'System has not been booted with systemd as init system (PID 1).' >&2; exit 1")
				}, "error"},
			{"service_active, no unit state",
				api.Check{Method: "service_active", Params: api.Params{"name": "kensa-fx"}},
				func(t *testing.T, h *readerHost) { h.units(t, exit1Silent) }, "error"},
			{"systemd_target expected, get-default exits 1 with no output",
				api.Check{Method: "systemd_target", Params: api.Params{"expected": "multi-user.target"}},
				func(t *testing.T, h *readerHost) { h.units(t, exit1Silent) }, "error"},
			{"sshd_effective_config, the key missing from a successful run",
				api.Check{Method: "sshd_effective_config", Params: api.Params{"key": "permitrootlogin", "expected": "no"}},
				func(t *testing.T, h *readerHost) { h.stub(t, "sshd", "echo 'port 22'\n") }, "error"},
			{"mount_option, findmnt cannot read the mount table", api.Check{Method: "mount_option", Params: api.Params{"mount_point": "/tmp", "options": []any{"nodev"}}},
				func(t *testing.T, h *readerHost) { h.stub(t, "findmnt", exit1Silent) }, "error"},
			{"mount_option, findmnt exits 2",
				api.Check{Method: "mount_option", Params: api.Params{"mount_point": "/tmp", "options": []any{"nodev"}}},
				func(t *testing.T, h *readerHost) { h.stub(t, "findmnt", "exit 2\n") }, "error"},
			{"grub_parameter with /proc/cmdline unreadable", grubCheck(),
				func(t *testing.T, h *readerHost) {
					h.write(t, "cmdline", "ro audit=1\n", 0o000)
					h.write(t, "grub", "GRUB_CMDLINE_LINUX=\"audit=1\"\n", 0o644)
				}, "error"},
			{"selinux_state, getenforce prints no mode",
				api.Check{Method: "selinux_state", Params: api.Params{"state": "Enforcing"}},
				func(t *testing.T, h *readerHost) { h.stub(t, "getenforce", "echo 'something else'\n") }, "error"},
			{"apparmor_state, control files not available",
				api.Check{Method: "apparmor_state", Params: api.Params{}},
				func(t *testing.T, h *readerHost) { h.stub(t, "aa-status", "exit 3\n") }, "error"},
		})
	})
}

// An absent subject stays an answer, and an answer still passes or fails.
//
// @spec check-outcome-contract
// @ac AC-15
func TestTypedReaders_AnswersStillDecide(t *testing.T) {
	t.Run("check-outcome-contract/AC-15", func(t *testing.T) {
		runReaderCases(t, []readerCase{
			{"file_exists, present", api.Check{Method: "file_exists", Params: api.Params{"path": "@/f"}},
				func(t *testing.T, h *readerHost) { h.write(t, "f", "x\n", 0o644) }, "pass"},
			{"file_exists, absent", api.Check{Method: "file_exists", Params: api.Params{"path": "@/none"}},
				func(*testing.T, *readerHost) {}, "fail"},
			{"file_permissions, absent", api.Check{Method: "file_permissions", Params: api.Params{"path": "@/none", "mode": "600"}},
				func(*testing.T, *readerHost) {}, "fail"},
			{"file_permissions, wrong mode", api.Check{Method: "file_permissions", Params: api.Params{"path": "@/f", "mode": "600"}},
				func(t *testing.T, h *readerHost) { h.write(t, "f", "x\n", 0o644) }, "fail"},
			{"file_permissions, right mode", api.Check{Method: "file_permissions", Params: api.Params{"path": "@/f", "mode": "644"}},
				func(t *testing.T, h *readerHost) { h.write(t, "f", "x\n", 0o644) }, "pass"},
			{"file_content, absent file", api.Check{Method: "file_content", Params: api.Params{"path": "@/none", "expected_content": "x"}},
				func(*testing.T, *readerHost) {}, "fail"},
			{"file_content, no match", api.Check{Method: "file_content", Params: api.Params{"path": "@/f", "expected_content": "y"}},
				func(t *testing.T, h *readerHost) { h.write(t, "f", "x\n", 0o644) }, "fail"},
			{"file_content_match, match", api.Check{Method: "file_content_match", Params: api.Params{"path": "@/f", "pattern": "^x$"}},
				func(t *testing.T, h *readerHost) { h.write(t, "f", "x\n", 0o644) }, "pass"},
			{"sysctl_value, readable entry", sysctlCheck("kernel.kptr_restrict", "1"),
				func(t *testing.T, h *readerHost) { h.write(t, "procsys/kernel/kptr_restrict", "1\n", 0o644) }, "pass"},
			{"sysctl_value, another value", sysctlCheck("kernel.kptr_restrict", "1"),
				func(t *testing.T, h *readerHost) { h.write(t, "procsys/kernel/kptr_restrict", "0\n", 0o644) }, "fail"},
			{"sysctl_value, an empty value", sysctlCheck("kernel.core_pattern", "|/bin/false"),
				func(t *testing.T, h *readerHost) { h.write(t, "procsys/kernel/core_pattern", "\n", 0o644) }, "fail"},
			{"sysctl_value, an interface name with a dot", sysctlCheck("net.ipv4.conf.eth0/1.rp_filter", "1"),
				func(t *testing.T, h *readerHost) { h.write(t, "procsys/net/ipv4/conf/eth0.1/rp_filter", "1\n", 0o644) }, "pass"},
			{"service_enabled, no state, no unit file anywhere", api.Check{Method: "service_enabled", Params: api.Params{"name": "kensa-fx"}},
				func(t *testing.T, h *readerHost) { h.units(t, exit1Silent) }, "fail"},
			{"service_state enabled true, disabled", api.Check{Method: "service_state", Params: api.Params{"name": "kensa-fx", "enabled": true}},
				func(t *testing.T, h *readerHost) { h.units(t, "echo disabled; exit 1") }, "fail"},
			{"service_state enabled true, enabled", api.Check{Method: "service_state", Params: api.Params{"name": "kensa-fx", "enabled": true}},
				func(t *testing.T, h *readerHost) { h.units(t, "echo enabled") }, "pass"},
			{"service_state active true, inactive", api.Check{Method: "service_state", Params: api.Params{"name": "kensa-fx", "active": true}},
				func(t *testing.T, h *readerHost) { h.units(t, "echo inactive; exit 3") }, "fail"},
			{"systemd_target expected, another target", api.Check{Method: "systemd_target", Params: api.Params{"expected": "multi-user.target"}},
				func(t *testing.T, h *readerHost) { h.units(t, "echo graphical.target") }, "fail"},
			{"systemd_target expected, that target", api.Check{Method: "systemd_target", Params: api.Params{"expected": "multi-user.target"}},
				func(t *testing.T, h *readerHost) { h.units(t, "echo multi-user.target") }, "pass"},
			{"sshd_effective_config, another value", api.Check{Method: "sshd_effective_config", Params: api.Params{"key": "PermitRootLogin", "expected": "no"}},
				func(t *testing.T, h *readerHost) { h.stub(t, "sshd", "echo 'port 22'; echo 'permitrootlogin yes'\n") }, "fail"},
			{"sshd_effective_config, that value", api.Check{Method: "sshd_effective_config", Params: api.Params{"key": "PermitRootLogin", "expected": "no"}},
				func(t *testing.T, h *readerHost) { h.stub(t, "sshd", "echo 'permitrootlogin no'\n") }, "pass"},
			{"mount_option, not a mount point", api.Check{Method: "mount_option", Params: api.Params{"mount_point": "/tmp", "options": []any{"nodev"}}},
				func(t *testing.T, h *readerHost) { h.stub(t, "findmnt", findmntOnlyRoot) }, "fail"},
			{"mount_option, the options", api.Check{Method: "mount_option", Params: api.Params{"mount_point": "/tmp", "options": []any{"nodev"}}},
				func(t *testing.T, h *readerHost) { h.stub(t, "findmnt", "echo rw,nodev,nosuid\n") }, "pass"},
			{"selinux_state, permissive", api.Check{Method: "selinux_state", Params: api.Params{"state": "Enforcing"}},
				func(t *testing.T, h *readerHost) { h.stub(t, "getenforce", "echo Permissive\n") }, "fail"},
			{"apparmor_state, not enabled", api.Check{Method: "apparmor_state", Params: api.Params{}},
				func(t *testing.T, h *readerHost) { h.stub(t, "aa-status", exit1Silent) }, "fail"},
			{"apparmor_state, enforcing", api.Check{Method: "apparmor_state", Params: api.Params{}},
				func(t *testing.T, h *readerHost) { h.stub(t, "aa-status", "exit 0\n") }, "pass"},
			{"grub_parameter, both set", grubCheck(),
				func(t *testing.T, h *readerHost) {
					h.write(t, "cmdline", "ro audit=1\n", 0o644)
					h.write(t, "grub", "GRUB_CMDLINE_LINUX=\"audit=1\"\n", 0o644)
				}, "pass"},
			{"grub_parameter, no /etc/default/grub", grubCheck(),
				func(t *testing.T, h *readerHost) { h.write(t, "cmdline", "ro audit=1\n", 0o644) }, "fail"},
		})
	})
}

// An absent reporting program gives ERROR for these readers.
//
// @spec check-outcome-contract
// @ac AC-17
func TestTypedReaders_AbsentProgramIsError(t *testing.T) {
	t.Run("check-outcome-contract/AC-17", func(t *testing.T) {
		runReaderCases(t, []readerCase{
			{"sshd", api.Check{Method: "sshd_effective_config", Params: api.Params{"key": "permitrootlogin", "expected": "no"}},
				func(t *testing.T, h *readerHost) { h.stub(t, "sshd", exit127) }, "error"},
			{"findmnt", api.Check{Method: "mount_option", Params: api.Params{"mount_point": "/tmp", "options": []any{"nodev"}}},
				func(t *testing.T, h *readerHost) { h.stub(t, "findmnt", exit127) }, "error"},
			{"getenforce", api.Check{Method: "selinux_state", Params: api.Params{"state": "Enforcing"}},
				func(t *testing.T, h *readerHost) { h.stub(t, "getenforce", exit127) }, "error"},
			{"aa-status", api.Check{Method: "apparmor_state", Params: api.Params{}},
				func(t *testing.T, h *readerHost) { h.stub(t, "aa-status", exit127) }, "error"},
			{"systemctl", api.Check{Method: "service_state", Params: api.Params{"name": "kensa-fx", "enabled": true}},
				func(t *testing.T, h *readerHost) { h.units(t, exit127) }, "error"},
		})
	})
}

// grub_parameter matches the parameter as a whole word with its value.
//
// @spec check-outcome-contract
// @ac AC-22
func TestGrubParameter_PersistentMatchIsExact(t *testing.T) {
	t.Run("check-outcome-contract/AC-22", func(t *testing.T) {
		withGrub := func(line string) func(t *testing.T, h *readerHost) {
			return func(t *testing.T, h *readerHost) {
				h.write(t, "cmdline", "BOOT_IMAGE=/vmlinuz ro audit=1\n", 0o644)
				h.write(t, "grub", "GRUB_TIMEOUT=5\n"+line+"\n", 0o644)
			}
		}
		runReaderCases(t, []readerCase{
			{"audit=0", grubCheck(), withGrub(`GRUB_CMDLINE_LINUX="crashkernel=auto audit=0"`), "fail"},
			{"a longer name", grubCheck(), withGrub(`GRUB_CMDLINE_LINUX="audit_backlog_limit=8192"`), "fail"},
			{"the name in another variable's value", grubCheck(), withGrub(`GRUB_CMDLINE_LINUX="noaudit=1"`), "fail"},
			{"audit=1", grubCheck(), withGrub(`GRUB_CMDLINE_LINUX="crashkernel=auto audit=1"`), "pass"},
			{"audit=1 in the _DEFAULT variable", grubCheck(), withGrub(`GRUB_CMDLINE_LINUX_DEFAULT="quiet audit=1"`), "pass"},
			{"a later audit=0 overrides", grubCheck(), withGrub("GRUB_CMDLINE_LINUX=\"audit=1\"\nGRUB_CMDLINE_LINUX_DEFAULT=\"audit=0\""), "fail"},
			{"a commented line does not count", grubCheck(), withGrub(`#GRUB_CMDLINE_LINUX="audit=1"`), "fail"},
			{"a bare name sets no value", grubCheck(), withGrub(`GRUB_CMDLINE_LINUX="audit"`), "fail"},
			{"a bare name after audit=0", grubCheck(), withGrub(`GRUB_CMDLINE_LINUX="audit=0 audit"`), "fail"},
			{"a bare name after audit=1", grubCheck(), withGrub(`GRUB_CMDLINE_LINUX="audit=1 audit"`), "pass"},
			{"another variable whose name starts with it", grubCheck(), withGrub("GRUB_CMDLINE_LINUX=\"audit=1 \"\nGRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX_STIG\""), "error"},
			{"a default-value expansion", grubCheck(), withGrub("GRUB_CMDLINE_LINUX=\"audit=0\"\nGRUB_CMDLINE_LINUX=\"${GRUB_CMDLINE_LINUX:-x audit=1 }\""), "error"},
			{"a word glued to a comment", grubCheck(), withGrub(`GRUB_CMDLINE_LINUX="audit=1"#"audit=0"`), "error"},
			{"an append", grubCheck(), withGrub("GRUB_CMDLINE_LINUX=\"audit=1\"\nGRUB_CMDLINE_LINUX+=\" audit=0\""), "error"},
			{"running kernel with a bare name only", grubCheck(), func(t *testing.T, h *readerHost) {
				h.write(t, "cmdline", "ro audit\n", 0o644)
				h.write(t, "grub", "GRUB_CMDLINE_LINUX=\"audit=1\"\n", 0o644)
			}, "fail"},
			{"running kernel without it", grubCheck(), func(t *testing.T, h *readerHost) {
				h.write(t, "cmdline", "ro audit_backlog_limit=8192\n", 0o644)
				h.write(t, "grub", "GRUB_CMDLINE_LINUX=\"audit=1\"\n", 0o644)
			}, "fail"},
		})
	})
}

// Every command the typed methods send sets LC_ALL=C first.
//
// @spec check-outcome-contract
// @ac AC-16
func TestTypedReaders_CommandsRunUnderCLocale(t *testing.T) {
	t.Run("check-outcome-contract/AC-16", func(t *testing.T) {
		checks := []api.Check{
			sysctlCheck("kernel.kptr_restrict", "1"),
			{Method: "package_installed", Params: api.Params{"name": "aide"}},
			{Method: "package_absent", Params: api.Params{"name": "aide"}},
			{Method: "package_state", Params: api.Params{"name": "aide", "state": "present"}},
			{Method: "dpkg_installed", Params: api.Params{"name": "aide"}},
			{Method: "dpkg_absent", Params: api.Params{"name": "aide"}},
			{Method: "apparmor_state", Params: api.Params{}},
			{Method: "file_exists", Params: api.Params{"path": "/etc/x"}},
			{Method: "file_absent", Params: api.Params{"path": "/etc/x"}},
			{Method: "file_permissions", Params: api.Params{"path": "/etc/x", "mode": "600"}},
			{Method: "file_content", Params: api.Params{"path": "/etc/x", "expected_content": "a"}},
			{Method: "file_content_match", Params: api.Params{"path": "/etc/x", "pattern": "a"}},
			{Method: "service_enabled", Params: api.Params{"name": "x"}},
			{Method: "service_active", Params: api.Params{"name": "x"}},
			{Method: "service_state", Params: api.Params{"name": "x", "enabled": true, "active": true}},
			{Method: "systemd_target", Params: api.Params{"expected": "multi-user.target"}},
			{Method: "sshd_effective_config", Params: api.Params{"key": "port", "expected": "22"}},
			{Method: "mount_option", Params: api.Params{"mount_point": "/tmp", "options": []any{"nodev"}}},
			{Method: "kernel_module_state", Params: api.Params{"name": "cramfs", "state": "disabled"}},
			grubCheck(),
			{Method: "selinux_state", Params: api.Params{"state": "Enforcing"}},
		}
		for _, chk := range checks {
			rec := &commandLog{}
			_, _ = Run(context.Background(), rec, chk)
			if len(rec.cmds) == 0 {
				t.Errorf("%s sent no command", chk.Method)
			}
			for _, c := range rec.cmds {
				if !strings.HasPrefix(c, "LC_ALL=C; export LC_ALL; ") {
					t.Errorf("%s sent a command without LC_ALL=C first: %q", chk.Method, c)
				}
			}
		}
	})
}

// commandLog records every command and answers each one with a
// successful run that printed nothing.
type commandLog struct {
	shTransport
	cmds []string
}

func (r *commandLog) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	r.cmds = append(r.cmds, cmd)
	return &api.CommandResult{}, nil
}
