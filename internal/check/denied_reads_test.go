package check

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// hostTransport answers each command from a table, records every command it
// is sent, and answers a command it does not know as a program that failed
// (exit 1, no output). It reads nothing from the machine running the test.
type hostTransport struct {
	answers map[string]api.CommandResult
	sent    []string
}

func (h *hostTransport) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	h.sent = append(h.sent, cmd)
	if r, ok := h.answers[cmd]; ok {
		return &r, nil
	}
	return &api.CommandResult{ExitCode: 1}, nil
}

func (h *hostTransport) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (h *hostTransport) Get(context.Context, string, string) error              { return nil }
func (h *hostTransport) ControlChannelSensitive() bool                          { return false }
func (h *hostTransport) Close() error                                           { return nil }

// verdict names a single check's outcome as check-outcome-contract C-01
// does: an error is ERROR, a not-assessable error is skipped.
func verdict(res Result, err error) string {
	switch {
	case errors.Is(err, ErrNotAssessable):
		return "skipped"
	case err != nil:
		return "error"
	case res.Passed:
		return "pass"
	}
	return "fail"
}

// Host answers, as the commands print them with stderr merged where the
// command merges it.
var (
	rpmDBOK       = "kensa-db rpm\nkensa-db-exit 0\n"
	rpmDBBroken   = "error: cannot open Packages index using db5 - Permission denied (13)\nerror: cannot open Packages database in /var/lib/rpm\npackage rpm is not installed\nkensa-db-exit 1\n"
	dpkgDBOK      = "kensa-db ii \nkensa-db-exit 0\n"
	noTool        = "kensa-no-tool\n"
	rpmNotInst    = func(n string) string { return "package " + n + " is not installed\nkensa-exit 1\n" }
	rpmInst       = func(n string) string { return "kensa-pkg " + n + "\nkensa-exit 0\n" }
	dpkgNotFound  = func(n string) string { return "dpkg-query: no packages found matching " + n + "\nkensa-exit 1\n" }
	dpkgListed    = func(abbrev, n string) string { return "kensa-pkg " + abbrev + "|" + n + "\nkensa-exit 0\n" }
	rpmHostAnswer = func(name, pkg string) map[string]api.CommandResult {
		return map[string]api.CommandResult{
			rpmAbsenceCommand(name):  result(0, rpmDBOK+pkg),
			dpkgAbsenceCommand(name): result(0, noTool),
		}
	}
	dpkgHostAnswer = func(name, pkg string) map[string]api.CommandResult {
		return map[string]api.CommandResult{
			rpmAbsenceCommand(name):  result(0, noTool),
			dpkgAbsenceCommand(name): result(0, dpkgDBOK+pkg),
		}
	}
)

// A check whose definition is invalid reports ERROR and sends no command,
// including a definition that asks for nothing to be checked.
//
// @spec check-outcome-contract
// @ac AC-01
func TestOutcomeContract_InvalidDefinitionSendsNothing(t *testing.T) {
	t.Run("check-outcome-contract/AC-01", func(t *testing.T) {
		cases := []api.Check{
			{Method: "no_such_method"},
			{Method: "config_value", Params: api.Params{"path": "/etc/x.conf", "expected": "1"}},
			{Method: "file_permissions", Params: api.Params{"path": "/etc/shadow"}},
			{Method: "service_state", Params: api.Params{"name": "sshd"}},
			{Method: "mount_option", Params: api.Params{"mount_point": "/tmp", "options": []interface{}{}}},
			{Method: "audit_rule_exists", Params: api.Params{"rule": "# a comment and no rule line"}},
		}
		for _, chk := range cases {
			t.Run(chk.Method, func(t *testing.T) {
				h := &hostTransport{answers: map[string]api.CommandResult{
					// Answers that would pass the check if it ran.
					"findmnt -n -o OPTIONS '/tmp' 2>/dev/null": result(0, "rw,nosuid"),
					"auditctl -l": result(0, "No rules"),
				}}
				res, err := Run(context.Background(), h, chk)
				if got := verdict(res, err); got != "error" {
					t.Errorf("%s: %s, want error", chk.Method, got)
				}
				if len(h.sent) != 0 {
					t.Errorf("%s: sent %d commands, want 0: %q", chk.Method, len(h.sent), h.sent)
				}
			})
		}
	})
}

// A read the host denies gives ERROR, whatever the subject's state.
//
// @spec check-outcome-contract
// @ac AC-03
func TestOutcomeContract_DeniedReadIsError(t *testing.T) {
	t.Run("check-outcome-contract/AC-03", func(t *testing.T) {
		const path = "/root/private/x"
		cases := []struct {
			name    string
			chk     api.Check
			answers map[string]api.CommandResult
		}{
			{"file_absent under a directory the scan cannot search",
				api.Check{Method: "file_absent", Params: api.Params{"path": path}},
				map[string]api.CommandResult{
					fileAbsentCommand(path):   result(0, "denied\n"),
					"[ ! -e '" + path + "' ]": result(0, ""),
				}},
			{"audit_rule_exists when auditctl -l is not permitted",
				api.Check{Method: "audit_rule_exists", Params: api.Params{"rule": "-w /etc/passwd -p wa -k identity"}},
				map[string]api.CommandResult{
					"auditctl -l":          {ExitCode: 1, Stderr: "Error sending rule list data request (Operation not permitted)"},
					auditctlPresentCommand: result(0, ""),
				}},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				res, err := Run(context.Background(), &hostTransport{answers: c.answers}, c.chk)
				if got := verdict(res, err); got != "error" {
					t.Errorf("%s (detail %q, err %v), want error", got, res.Detail, err)
				}
			})
		}
	})
}

// A read that fails gives ERROR. Each case is a read the check used to take
// as an answer: the absent and not-enabled checks passed on it.
//
// @spec check-outcome-contract
// @ac AC-04
func TestOutcomeContract_FailedReadIsError(t *testing.T) {
	t.Run("check-outcome-contract/AC-04", func(t *testing.T) {
		disabled := api.Check{Method: "kernel_module_state", Params: api.Params{"name": "atm", "state": "disabled"}}
		blacklisted := api.Check{Method: "kernel_module_state", Params: api.Params{"name": "atm", "state": "blacklisted"}}
		depends := modprobeDependsCommand("atm")
		cases := []struct {
			name    string
			chk     api.Check
			answers map[string]api.CommandResult
		}{
			{"kernel_module_state, modprobe exits 127", disabled, map[string]api.CommandResult{
				procModulesCommand: result(0, ""),
				depends:            result(127, "sh: 1: modprobe: not found"),
			}},
			{"kernel_module_state, the loaded-module read fails", disabled, map[string]api.CommandResult{
				procModulesCommand: result(1, "cat: /proc/modules: No such file or directory"),
				depends:            result(0, "install /bin/true"),
			}},
			{"kernel_module_state blacklisted, modprobe.d unreadable to the scan", blacklisted, map[string]api.CommandResult{
				procModulesCommand:      result(0, ""),
				modprobeConfigCommand(): result(0, "kensa-denied /etc/modprobe.d/cis.conf\n"),
			}},
			{"service_state enabled false, systemctl exits 127",
				api.Check{Method: "service_state", Params: api.Params{"name": "telnet.socket", "enabled": false}},
				map[string]api.CommandResult{"systemctl is-enabled 'telnet.socket'": {ExitCode: 127, Stderr: "sh: systemctl: command not found"}}},
			{"service_state active false, systemctl cannot reach systemd",
				api.Check{Method: "service_state", Params: api.Params{"name": "telnet.socket", "active": false}},
				map[string]api.CommandResult{"systemctl is-active 'telnet.socket'": {ExitCode: 1, Stderr: "System has not been booted with systemd as init system (PID 1). Can't operate."}}},
			{"systemd_target not_expected, get-default exits 1 with no output",
				api.Check{Method: "systemd_target", Params: api.Params{"not_expected": "graphical.target"}},
				map[string]api.CommandResult{"systemctl get-default 2>/dev/null": result(1, "")}},
			{"package_state absent, the rpm database cannot be opened",
				api.Check{Method: "package_state", Params: api.Params{"name": "telnet-server", "state": "absent"}},
				map[string]api.CommandResult{
					rpmAbsenceCommand("telnet-server"):  result(0, rpmDBBroken+rpmNotInst("telnet-server")),
					dpkgAbsenceCommand("telnet-server"): result(0, noTool),
				}},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				res, err := Run(context.Background(), &hostTransport{answers: c.answers}, c.chk)
				if got := verdict(res, err); got != "error" {
					t.Errorf("%s (detail %q, err %v), want error", got, res.Detail, err)
				}
			})
		}
	})
}

// Finding no package gives PASS only when a package database answered for
// the name. A query that fails, or a host where no database answers, is
// ERROR.
//
// @spec check-outcome-contract
// @ac AC-10
func TestOutcomeContract_NoMatchNeedsAnAnswer(t *testing.T) {
	t.Run("check-outcome-contract/AC-10", func(t *testing.T) {
		const n = "telnet-server"
		absent := api.Check{Method: "package_state", Params: api.Params{"name": n, "state": "absent"}}
		cases := []struct {
			name    string
			answers map[string]api.CommandResult
			want    string
		}{
			{"rpm answers not installed", rpmHostAnswer(n, rpmNotInst(n)), "pass"},
			{"rpm lists the package", rpmHostAnswer(n, rpmInst(n)), "fail"},
			{"rpm database cannot be opened", map[string]api.CommandResult{
				rpmAbsenceCommand(n):  result(0, rpmDBBroken+rpmNotInst(n)),
				dpkgAbsenceCommand(n): result(0, noTool)}, "error"},
			{"rpm query gives no definite answer", rpmHostAnswer(n, "error: rpmdb: damaged header #42 retrieved -- skipping.\nkensa-exit 1\n"), "error"},
			{"dpkg answers no package found", dpkgHostAnswer(n, dpkgNotFound(n)), "pass"},
			{"dpkg lists config files only", dpkgHostAnswer(n, dpkgListed("rc ", n)), "pass"},
			{"dpkg lists the package installed", dpkgHostAnswer(n, dpkgListed("ii ", n)), "fail"},
			{"dpkg lists the package held and installed", dpkgHostAnswer(n, dpkgListed("hi ", n)), "fail"},
			{"dpkg lists the package half-configured", dpkgHostAnswer(n, dpkgListed("iF ", n)), "fail"},
			{"no package database on the host", map[string]api.CommandResult{
				rpmAbsenceCommand(n):  result(0, noTool),
				dpkgAbsenceCommand(n): result(0, noTool)}, "error"},
			{"rpm installed with an empty database beside dpkg", map[string]api.CommandResult{
				rpmAbsenceCommand(n):  result(0, "package rpm is not installed\nkensa-db-exit 1\n"+rpmNotInst(n)),
				dpkgAbsenceCommand(n): result(0, dpkgDBOK+dpkgNotFound(n))}, "pass"},
			{"the query does not run", map[string]api.CommandResult{
				rpmAbsenceCommand(n):  {ExitCode: 255},
				dpkgAbsenceCommand(n): result(0, noTool)}, "error"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				res, err := Run(context.Background(), &hostTransport{answers: c.answers}, absent)
				if got := verdict(res, err); got != c.want {
					t.Errorf("%s (detail %q, err %v), want %s", got, res.Detail, err, c.want)
				}
			})
		}
	})
}

// An absent reporting program gives ERROR, or FAIL for audit_rule_exists,
// the one method on C-03's closed list; never not assessable. An absent
// subject is an answer.
//
// @spec check-outcome-contract
// @ac AC-17
func TestOutcomeContract_AbsentReporter(t *testing.T) {
	t.Run("check-outcome-contract/AC-17", func(t *testing.T) {
		cases := []struct {
			name    string
			chk     api.Check
			answers map[string]api.CommandResult
			want    string
		}{
			{"modprobe not installed",
				api.Check{Method: "kernel_module_state", Params: api.Params{"name": "atm", "state": "disabled"}},
				map[string]api.CommandResult{
					procModulesCommand:            result(0, ""),
					modprobeDependsCommand("atm"): result(127, "sh: 1: modprobe: not found"),
				}, "error"},
			// Contract C-03: an absent auditctl is FAIL. No audit rule is
			// loaded on a host without the program that loads them.
			{"auditctl not installed (C-03 closed list)",
				api.Check{Method: "audit_rule_exists", Params: api.Params{"rule": "-w /etc/passwd -p wa -k identity"}},
				map[string]api.CommandResult{
					"auditctl -l":          {ExitCode: 127, Stderr: "sh: auditctl: command not found"},
					auditctlPresentCommand: result(1, ""),
				}, "fail"},
			{"rpm answers the package is not installed",
				api.Check{Method: "package_state", Params: api.Params{"name": "telnet-server", "state": "absent"}},
				rpmHostAnswer("telnet-server", rpmNotInst("telnet-server")), "pass"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				res, err := Run(context.Background(), &hostTransport{answers: c.answers}, c.chk)
				if got := verdict(res, err); got != c.want {
					t.Errorf("%s (detail %q, err %v), want %s", got, res.Detail, err, c.want)
				}
			})
		}
	})
}

// file_absent passes only on proof that the path does not exist.
func TestFileAbsent_ProbeAnswers(t *testing.T) {
	const path = "/etc/kensa-gone"
	chk := api.Check{Method: "file_absent", Params: api.Params{"path": path}}
	for _, c := range []struct {
		name string
		res  api.CommandResult
		want string
	}{
		{"absent", result(0, "absent"), "pass"},
		{"present", result(0, "present"), "fail"},
		{"denied", result(0, "denied"), "error"},
		{"no answer", result(0, ""), "error"},
		{"unknown word", result(0, "maybe"), "error"},
		{"probe did not run", result(127, ""), "error"},
		{"two answers", result(0, "absent\nabsent"), "error"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := &hostTransport{answers: map[string]api.CommandResult{fileAbsentCommand(path): c.res}}
			res, err := Run(context.Background(), h, chk)
			if got := verdict(res, err); got != c.want {
				t.Errorf("%s (detail %q, err %v), want %s", got, res.Detail, err, c.want)
			}
		})
	}
}

// dpkg_absent reads only the dpkg database, and needs it to answer.
func TestDpkgAbsent_NeedsTheDpkgDatabase(t *testing.T) {
	const n = "telnetd"
	chk := api.Check{Method: "dpkg_absent", Params: api.Params{"name": n}}
	for _, c := range []struct {
		name string
		out  string
		want string
	}{
		{"not found", dpkgDBOK + dpkgNotFound(n), "pass"},
		{"installed", dpkgDBOK + dpkgListed("ii ", n), "fail"},
		{"dpkg-query not installed", noTool, "error"},
		{"empty database", "dpkg-query: no packages found matching dpkg\nkensa-db-exit 1\n" + dpkgNotFound(n), "error"},
		{"database unreadable", "dpkg-query: error: cannot open /var/lib/dpkg/status: Permission denied\nkensa-db-exit 2\n" + dpkgNotFound(n), "error"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := &hostTransport{answers: map[string]api.CommandResult{dpkgAbsenceCommand(n): result(0, c.out)}}
			res, err := Run(context.Background(), h, chk)
			if got := verdict(res, err); got != c.want {
				t.Errorf("%s (detail %q, err %v), want %s", got, res.Detail, err, c.want)
			}
		})
	}
}

// service_state with enabled or active false passes only on a state word
// systemctl documents, or on proof that the unit has no unit file.
func TestServiceStateFalse_NeedsAnAnswer(t *testing.T) {
	const unit = "telnet.socket"
	isEnabled := "systemctl is-enabled 'telnet.socket'"
	isActive := "systemctl is-active 'telnet.socket'"
	enabledFalse := api.Check{Method: "service_state", Params: api.Params{"name": unit, "enabled": false}}
	activeFalse := api.Check{Method: "service_state", Params: api.Params{"name": unit, "active": false}}
	both := api.Check{Method: "service_state", Params: api.Params{"name": unit, "enabled": false, "active": false}}
	probe := unitFileCommand(unit)
	cases := []struct {
		name    string
		chk     api.Check
		answers map[string]api.CommandResult
		want    string
	}{
		{"disabled", enabledFalse, map[string]api.CommandResult{isEnabled: result(1, "disabled"), probe: result(0, "absent\npresent")}, "pass"},
		{"masked", enabledFalse, map[string]api.CommandResult{isEnabled: result(1, "masked"), probe: result(0, "present\npresent")}, "pass"},
		{"static", enabledFalse, map[string]api.CommandResult{isEnabled: result(0, "static"), probe: result(0, "absent\npresent")}, "pass"},
		// systemctl skips what it cannot read: a hidden enablement link reads
		// as disabled, so the answer needs every unit directory readable.
		{"disabled, but a unit directory is hidden", enabledFalse, map[string]api.CommandResult{
			isEnabled: result(1, "disabled"), probe: result(0, "denied\npresent")}, "error"},
		{"disabled, the unit directories cannot be listed", enabledFalse, map[string]api.CommandResult{
			isEnabled: result(1, "disabled"), probe: result(0, "kensa-no-paths")}, "error"},
		{"disabled, find is not installed", enabledFalse, map[string]api.CommandResult{
			isEnabled: result(1, "disabled"), probe: result(0, "kensa-no-find")}, "error"},
		{"not-found (systemd 254 and later)", enabledFalse, map[string]api.CommandResult{
			isEnabled: result(4, "not-found"), probe: result(0, "absent\nabsent")}, "pass"},
		{"not-found, a unit directory is hidden", enabledFalse, map[string]api.CommandResult{
			isEnabled: result(4, "not-found"), probe: result(0, "absent\ndenied")}, "error"},
		{"not-found with exit 0", enabledFalse, map[string]api.CommandResult{
			isEnabled: result(0, "not-found"), probe: result(0, "absent\nabsent")}, "error"},
		{"enabled", enabledFalse, map[string]api.CommandResult{isEnabled: result(0, "enabled")}, "fail"},
		{"no answer, no unit file anywhere", enabledFalse, map[string]api.CommandResult{
			isEnabled: result(1, ""), probe: result(0, "absent\nabsent\nabsent")}, "pass"},
		{"no answer, a unit file exists", enabledFalse, map[string]api.CommandResult{
			isEnabled: result(1, ""), probe: result(0, "absent\npresent\nabsent")}, "error"},
		{"no answer, a unit directory is hidden", enabledFalse, map[string]api.CommandResult{
			isEnabled: result(1, ""), probe: result(0, "absent\ndenied")}, "error"},
		{"no answer, no unit paths", enabledFalse, map[string]api.CommandResult{
			isEnabled: result(1, ""), probe: result(0, "kensa-no-paths")}, "error"},
		{"systemctl not installed", enabledFalse, map[string]api.CommandResult{
			isEnabled: {ExitCode: 127, Stderr: "sh: systemctl: command not found"}}, "error"},
		{"unknown word", enabledFalse, map[string]api.CommandResult{isEnabled: result(0, "Failed to connect to bus")}, "error"},
		{"inactive", activeFalse, map[string]api.CommandResult{isActive: result(3, "inactive")}, "pass"},
		{"failed", activeFalse, map[string]api.CommandResult{isActive: result(3, "failed")}, "pass"},
		{"active", activeFalse, map[string]api.CommandResult{isActive: result(0, "active")}, "fail"},
		{"no systemd", activeFalse, map[string]api.CommandResult{isActive: {ExitCode: 1, Stderr: "System has not been booted with systemd"}}, "error"},
		// The failed read decides before the other condition's FAIL.
		{"enabled, and the active read fails", both, map[string]api.CommandResult{
			isEnabled: result(0, "enabled"), isActive: {ExitCode: 1}}, "error"},
		{"disabled and inactive", both, map[string]api.CommandResult{
			isEnabled: result(1, "disabled"), probe: result(0, "present"), isActive: result(3, "inactive")}, "pass"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := Run(context.Background(), &hostTransport{answers: c.answers}, c.chk)
			if got := verdict(res, err); got != c.want {
				t.Errorf("%s (detail %q, err %v), want %s", got, res.Detail, err, c.want)
			}
		})
	}
}

// A host without find gets an error that names find, not one that blames
// the scan identity's access (a stock rockylinux:8 image has no find).
func TestReadUnitFiles_NamesAMissingFind(t *testing.T) {
	h := &hostTransport{answers: map[string]api.CommandResult{unitFileCommand("x"): result(0, "kensa-no-find")}}
	_, err := readUnitFiles(context.Background(), h, "x")
	if err == nil || !strings.Contains(err.Error(), "find is not installed") {
		t.Fatalf("got %v, want an error naming find", err)
	}
}

// The unit file systemctl looks up: a name without a unit type is a service.
func TestUnitFileName(t *testing.T) {
	for in, want := range map[string]string{
		"sshd": "sshd.service", "telnet.socket": "telnet.socket", "ctrl-alt-del.target": "ctrl-alt-del.target",
		"nfs-server": "nfs-server.service", "systemd-journald": "systemd-journald.service", "tmp.mount": "tmp.mount",
	} {
		if got := unitFileName(in); got != want {
			t.Errorf("unitFileName(%q) = %q, want %q", in, got, want)
		}
	}
}

// systemd_target not_expected passes only when get-default names a target.
func TestSystemdTargetNotExpected_NeedsATarget(t *testing.T) {
	chk := api.Check{Method: "systemd_target", Params: api.Params{"not_expected": "graphical.target"}}
	visible := result(0, "present\nabsent")
	for _, c := range []struct {
		name  string
		res   api.CommandResult
		probe api.CommandResult
		want  string
	}{
		{"multi-user", result(0, "multi-user.target"), visible, "pass"},
		{"graphical", result(0, "graphical.target"), visible, "fail"},
		// get-default falls back to the vendor default when it cannot read
		// /etc/systemd/system (captured as non-root on Ubuntu 24.04).
		{"multi-user, but a unit directory is hidden", result(0, "multi-user.target"), result(0, "denied\npresent"), "error"},
		{"multi-user, the unit directories cannot be listed", result(0, "multi-user.target"), result(0, "kensa-no-paths"), "error"},
		// A stock rockylinux:8 image has no find (verdict baseline).
		{"multi-user, find is not installed", result(0, "multi-user.target"), result(0, "kensa-no-find"), "error"},
		{"empty", result(0, ""), visible, "error"},
		{"not a target", result(0, "Failed to get default target"), visible, "error"},
		{"systemctl missing", result(127, ""), visible, "error"},
		{"two lines", result(0, "multi-user.target\nmulti-user.target"), visible, "error"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := &hostTransport{answers: map[string]api.CommandResult{
				"systemctl get-default 2>/dev/null": c.res,
				unitFileCommand("default.target"):   c.probe,
			}}
			res, err := Run(context.Background(), h, chk)
			if got := verdict(res, err); got != c.want {
				t.Errorf("%s (detail %q, err %v), want %s", got, res.Detail, err, c.want)
			}
		})
	}
}

// audit_rule_exists with an unreadable ruleset: ERROR when auditctl is
// installed, FAIL when it is not (contract C-03), and never not assessable.
func TestAuditRuleExists_UnreadableRuleset(t *testing.T) {
	chk := api.Check{Method: "audit_rule_exists", Params: api.Params{"rule": "-w /etc/passwd -p wa -k identity"}}
	for _, c := range []struct {
		name    string
		listing api.CommandResult
		present api.CommandResult
		want    string
	}{
		{"installed, listing exits 1", api.CommandResult{ExitCode: 1}, result(0, ""), "error"},
		{"installed, not on PATH", api.CommandResult{ExitCode: 127}, result(0, ""), "error"},
		{"not installed (C-03)", api.CommandResult{ExitCode: 127, Stderr: "auditctl: command not found"}, result(1, ""), "fail"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := &hostTransport{answers: map[string]api.CommandResult{"auditctl -l": c.listing, auditctlPresentCommand: c.present}}
			res, err := Run(context.Background(), h, chk)
			if got := verdict(res, err); got != c.want {
				t.Errorf("%s (detail %q, err %v), want %s", got, res.Detail, err, c.want)
			}
		})
	}
}

// The loaded-module read is /proc/modules, matched by exact name with '-'
// and '_' equal. A failed read is ERROR. lsmod is not used.
//
// @spec check-kernel-module-state
// @ac AC-03
func TestKernelModuleState_LoadedFromProcModules(t *testing.T) {
	t.Run("check-kernel-module-state/AC-03", func(t *testing.T) {
		depends := modprobeDependsCommand("usb-storage")
		chk := api.Check{Method: "kernel_module_state", Params: api.Params{"name": "usb-storage", "state": "disabled"}}
		for _, c := range []struct {
			name    string
			modules api.CommandResult
			want    string
		}{
			{"loaded, kernel spelling with '_'", result(0, "usb_storage 81920 0 - Live 0x0000000000000000\nuas 32768 0 - Live 0x0\n"), "fail"},
			{"another module whose name contains it", result(0, "usb_storage_x 1 0 - Live 0x0\nxusb_storage 1 0 - Live 0x0\n"), "pass"},
			{"not loaded", result(0, "uas 32768 0 - Live 0x0\n"), "pass"},
			{"no modules loaded", result(0, ""), "pass"},
			{"read fails", result(1, "cat: /proc/modules: Permission denied"), "error"},
		} {
			t.Run(c.name, func(t *testing.T) {
				h := &hostTransport{answers: map[string]api.CommandResult{
					procModulesCommand: c.modules,
					depends:            result(0, "install /bin/true"),
				}}
				res, err := Run(context.Background(), h, chk)
				if got := verdict(res, err); got != c.want {
					t.Errorf("%s (detail %q, err %v), want %s", got, res.Detail, err, c.want)
				}
				for _, cmd := range h.sent {
					if strings.Contains(cmd, "lsmod") {
						t.Errorf("sent an lsmod command: %q", cmd)
					}
				}
			})
		}
	})
}

// blacklisted reads the effective configuration with modprobe -c and passes
// only on a "blacklist NAME" line for exactly this module.
//
// @spec check-kernel-module-state
// @ac AC-04
func TestKernelModuleState_BlacklistedFromModprobeConfig(t *testing.T) {
	t.Run("check-kernel-module-state/AC-04", func(t *testing.T) {
		chk := api.Check{Method: "kernel_module_state", Params: api.Params{"name": "usb-storage", "state": "blacklisted"}}
		for _, c := range []struct {
			name    string
			modules string
			config  api.CommandResult
			want    string
		}{
			{"blacklisted", "", result(0, "blacklist usb_storage\nkensa-exit 0\n"), "pass"},
			{"blacklisted among others", "", result(0, "blacklist evbug\nblacklist usb_storage\nkensa-exit 0\n"), "pass"},
			{"blacklisted but loaded", "usb_storage 1 0 - Live 0x0\n", result(0, "blacklist usb_storage\nkensa-exit 0\n"), "fail"},
			{"only a longer name", "", result(0, "blacklist usb_storagex\nkensa-exit 0\n"), "fail"},
			{"no blacklist line", "", result(0, "kensa-exit 0\n"), "fail"},
			{"a configuration file the scan cannot read", "", result(0, "kensa-denied /etc/modprobe.d/cis.conf\n"), "error"},
			{"modprobe not installed", "", result(0, "kensa-exit 127\n"), "error"},
			{"modprobe -c fails", "", result(0, "kensa-exit 1\n"), "error"},
			{"no status line", "", result(0, "blacklist usb_storage\n"), "error"},
			{"an unexpected line", "", result(0, "blacklist usb_storage extra\nkensa-exit 0\n"), "error"},
			{"the probe does not run", "", result(2, ""), "error"},
		} {
			t.Run(c.name, func(t *testing.T) {
				h := &hostTransport{answers: map[string]api.CommandResult{
					procModulesCommand:      result(0, c.modules),
					modprobeConfigCommand(): c.config,
				}}
				res, err := Run(context.Background(), h, chk)
				if got := verdict(res, err); got != c.want {
					t.Errorf("%s (detail %q, err %v), want %s", got, res.Detail, err, c.want)
				}
			})
		}
		// The disabled branch runs the same configuration check first.
		t.Run("disabled, a configuration file the scan cannot read", func(t *testing.T) {
			disabled := api.Check{Method: "kernel_module_state", Params: api.Params{"name": "usb-storage", "state": "disabled"}}
			h := &hostTransport{answers: map[string]api.CommandResult{
				procModulesCommand:                    result(0, ""),
				modprobeDependsCommand("usb-storage"): result(0, "kensa-denied /etc/modprobe.d/cis.conf\n"),
			}}
			res, err := Run(context.Background(), h, disabled)
			if got := verdict(res, err); got != "error" {
				t.Errorf("%s (detail %q, err %v), want error", got, res.Detail, err)
			}
		})
	})
}

// A module name that is not a module name is a definition error, and no
// command is sent. The blacklisted read never carries the name.
//
// @spec check-kernel-module-state
// @ac AC-05
func TestKernelModuleState_NameNeverReachesTheShell(t *testing.T) {
	t.Run("check-kernel-module-state/AC-05", func(t *testing.T) {
		for _, name := range []string{
			`atm' /etc/modprobe.d/ ; touch /tmp/kensa-pwned ; echo '`,
			`atm /tmp`, `$(id)`, "atm\nblacklist x", `atm\|cramfs`, `.*`, "",
		} {
			for _, state := range []string{"blacklisted", "disabled"} {
				h := &hostTransport{answers: map[string]api.CommandResult{}}
				chk := api.Check{Method: "kernel_module_state", Params: api.Params{"name": name, "state": state}}
				res, err := Run(context.Background(), h, chk)
				if got := verdict(res, err); got != "error" {
					t.Errorf("name %q state %s: %s, want error", name, state, got)
				}
				if len(h.sent) != 0 {
					t.Errorf("name %q state %s: sent %q", name, state, h.sent)
				}
			}
		}
		if strings.Contains(modprobeConfigCommand(), "atm") {
			t.Error("the blacklist read depends on the module name")
		}
	})
}

// readerFixture is one reader's failed-read or denied-read fixture.
type readerFixture struct {
	reader  string
	kind    string // "failed" or "denied"
	chk     api.Check
	answers map[string]api.CommandResult
	want    string
}

// Each reader this change touches has a failed-read and a denied-read
// fixture. Both give ERROR; audit_rule_exists with auditctl absent is FAIL
// (C-03), and its failed and denied listings with auditctl installed are
// ERROR.
//
// @spec check-outcome-contract
// @ac AC-15
func TestOutcomeContract_ReaderFixtures(t *testing.T) {
	t.Run("check-outcome-contract/AC-15", func(t *testing.T) {
		const pkg = "telnet"
		pkgAbsent := api.Check{Method: "package_state", Params: api.Params{"name": pkg, "state": "absent"}}
		dpkgAbsent := api.Check{Method: "dpkg_absent", Params: api.Params{"name": pkg}}
		fileAbsent := api.Check{Method: "file_absent", Params: api.Params{"path": "/root/private/x"}}
		enabledFalse := api.Check{Method: "service_state", Params: api.Params{"name": "telnet.socket", "enabled": false}}
		activeFalse := api.Check{Method: "service_state", Params: api.Params{"name": "telnet.socket", "active": false}}
		target := api.Check{Method: "systemd_target", Params: api.Params{"not_expected": "graphical.target"}}
		blacklisted := api.Check{Method: "kernel_module_state", Params: api.Params{"name": "atm", "state": "blacklisted"}}
		disabled := api.Check{Method: "kernel_module_state", Params: api.Params{"name": "atm", "state": "disabled"}}
		audit := api.Check{Method: "audit_rule_exists", Params: api.Params{"rule": "-w /etc/passwd -p wa -k identity"}}
		isEnabled, isActive := "systemctl is-enabled 'telnet.socket'", "systemctl is-active 'telnet.socket'"
		blacklistOK := result(0, "blacklist atm\nkensa-exit 0\n")
		fixtures := []readerFixture{
			{"rpm", "failed", pkgAbsent, map[string]api.CommandResult{
				rpmAbsenceCommand(pkg):  result(0, rpmDBOK+"error: rpmdb: damaged header #42 retrieved -- skipping.\nkensa-exit 1\n"),
				dpkgAbsenceCommand(pkg): result(0, noTool)}, "error"},
			{"rpm", "denied", pkgAbsent, map[string]api.CommandResult{
				rpmAbsenceCommand(pkg):  result(0, rpmDBBroken+rpmNotInst(pkg)),
				dpkgAbsenceCommand(pkg): result(0, noTool)}, "error"},
			{"dpkg", "failed", dpkgAbsent, map[string]api.CommandResult{
				dpkgAbsenceCommand(pkg): result(0, dpkgDBOK+"dpkg-query: error: parsing file '/var/lib/dpkg/status' near line 12\nkensa-exit 2\n")}, "error"},
			{"dpkg", "denied", dpkgAbsent, map[string]api.CommandResult{
				dpkgAbsenceCommand(pkg): result(0, "dpkg-query: error: cannot open /var/lib/dpkg/status: Permission denied\nkensa-db-exit 2\n"+dpkgNotFound(pkg))}, "error"},
			{"file_absent", "failed", fileAbsent, map[string]api.CommandResult{
				fileAbsentCommand("/root/private/x"): result(127, "sh: 1: dirname: not found")}, "error"},
			{"file_absent", "denied", fileAbsent, map[string]api.CommandResult{
				fileAbsentCommand("/root/private/x"): result(0, "denied")}, "error"},
			{"service_state enabled false", "failed", enabledFalse, map[string]api.CommandResult{
				isEnabled: {ExitCode: 127}}, "error"},
			{"service_state enabled false", "denied", enabledFalse, map[string]api.CommandResult{
				// systemctl answers "disabled" when the enabling link is hidden
				// (captured as non-root on Ubuntu 24.04).
				isEnabled: result(1, "disabled"), unitFileCommand("telnet.socket"): result(0, "absent\ndenied\nabsent")}, "error"},
			{"service_state active false", "failed", activeFalse, map[string]api.CommandResult{
				isActive: {ExitCode: 127}}, "error"},
			{"service_state active false", "denied", activeFalse, map[string]api.CommandResult{
				isActive: {ExitCode: 1, Stderr: "Failed to connect to bus: Permission denied"}}, "error"},
			{"systemd_target not_expected", "failed", target, map[string]api.CommandResult{
				"systemctl get-default 2>/dev/null": result(127, "")}, "error"},
			{"systemd_target not_expected", "denied", target, map[string]api.CommandResult{
				"systemctl get-default 2>/dev/null": result(0, "multi-user.target"),
				unitFileCommand("default.target"):   result(0, "denied\npresent")}, "error"},
			{"/proc/modules", "failed", blacklisted, map[string]api.CommandResult{
				procModulesCommand: result(1, "cat: /proc/modules: No such file or directory"), modprobeConfigCommand(): blacklistOK}, "error"},
			{"/proc/modules", "denied", blacklisted, map[string]api.CommandResult{
				procModulesCommand: result(1, "cat: /proc/modules: Permission denied"), modprobeConfigCommand(): blacklistOK}, "error"},
			{"modprobe -c", "failed", blacklisted, map[string]api.CommandResult{
				procModulesCommand: result(0, ""), modprobeConfigCommand(): result(0, "kensa-exit 1\n")}, "error"},
			{"modprobe -c", "denied", blacklisted, map[string]api.CommandResult{
				procModulesCommand: result(0, ""), modprobeConfigCommand(): result(0, "kensa-denied /etc/modprobe.d\n")}, "error"},
			{"modprobe -n", "failed", disabled, map[string]api.CommandResult{
				procModulesCommand: result(0, ""), modprobeDependsCommand("atm"): result(126, "sh: 1: modprobe: Permission denied")}, "error"},
			{"modprobe -n", "denied", disabled, map[string]api.CommandResult{
				procModulesCommand: result(0, ""), modprobeDependsCommand("atm"): result(0, "kensa-denied /etc/modprobe.d/cis.conf")}, "error"},
			{"auditctl -l", "failed", audit, map[string]api.CommandResult{
				"auditctl -l": {ExitCode: 1, Stderr: "Error receiving audit netlink packet"}, auditctlPresentCommand: result(0, "")}, "error"},
			{"auditctl -l", "denied", audit, map[string]api.CommandResult{
				"auditctl -l": {ExitCode: 1, Stderr: "Error sending rule list data request (Operation not permitted)"}, auditctlPresentCommand: result(0, "")}, "error"},
			{"auditctl -l", "absent reporter (C-03)", audit, map[string]api.CommandResult{
				"auditctl -l": {ExitCode: 127}, auditctlPresentCommand: result(1, "")}, "fail"},
		}
		seen := map[string]map[string]bool{}
		for _, f := range fixtures {
			if seen[f.reader] == nil {
				seen[f.reader] = map[string]bool{}
			}
			seen[f.reader][f.kind] = true
			t.Run(f.reader+"/"+f.kind, func(t *testing.T) {
				res, err := Run(context.Background(), &hostTransport{answers: f.answers}, f.chk)
				if got := verdict(res, err); got != f.want {
					t.Errorf("%s (detail %q, err %v), want %s", got, res.Detail, err, f.want)
				}
			})
		}
		for reader, kinds := range seen {
			if !kinds["failed"] || !kinds["denied"] {
				t.Errorf("reader %s lacks a failed or a denied fixture: %v", reader, kinds)
			}
		}
		if len(seen) != 10 {
			t.Errorf("%d readers have fixtures, want the 10 the spec lists", len(seen))
		}
	})
}
