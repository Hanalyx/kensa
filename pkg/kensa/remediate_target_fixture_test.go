package kensa

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"testing"

	"github.com/Hanalyx/kensa/internal/check"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/detect"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/pathguard"
	"github.com/Hanalyx/kensa/internal/shellcapture"
	"github.com/Hanalyx/kensa/internal/targetid"
)

// This file is the host fixture for the remediation host and fleet tests. A
// targetHost is a stateful RHEL 9 host with a few sysctl keys and persist
// files. It answers only the commands enumerated below, each in the exact form
// the shipped detect, check and sysctl_set code sends. Any other command fails
// the test and returns an error, so a change in what Kensa sends is reviewed
// here instead of being answered silently.

// targetProbeCommands is the capability probe list from internal/detect at
// de5efe8. A probe answers exit 0 only when the host declares that capability.
var targetProbeCommands = []string{
	"[ -d /etc/ssh/sshd_config.d ] && grep -qiE '^\\s*Include\\s+/etc/ssh/sshd_config\\.d' /etc/ssh/sshd_config",
	"command -v authselect >/dev/null 2>&1",
	"command -v update-crypto-policies >/dev/null 2>&1",
	"fips-mode-setup --check 2>/dev/null | grep -q 'FIPS mode is enabled' || [ \"$(cat /proc/sys/crypto/fips_enabled 2>/dev/null)\" = \"1\" ]",
	"systemctl is-active firewalld >/dev/null 2>&1 && command -v nft >/dev/null 2>&1",
	"[ -f /etc/security/faillock.conf ]",
	"command -v pam_tally2 >/dev/null 2>&1 || ls /lib/security/pam_tally2.so /lib/*/security/pam_tally2.so /lib64/security/pam_tally2.so /usr/lib/*/security/pam_tally2.so /usr/lib64/security/pam_tally2.so 2>/dev/null | grep -q .",
	"[ -f /etc/security/pwquality.conf ]",
	"[ -d /boot/loader/entries ]",
	"getenforce 2>/dev/null | grep -q Enforcing",
	"command -v aide >/dev/null 2>&1",
	"systemctl list-unit-files fapolicyd.service 2>/dev/null | grep -q fapolicyd",
	"systemctl list-unit-files usbguard.service 2>/dev/null | grep -q usbguard",
	"command -v dconf >/dev/null 2>&1",
	"command -v gdm >/dev/null 2>&1 || command -v gdm3 >/dev/null 2>&1 || systemctl list-unit-files 2>/dev/null | grep -qiE 'gdm[0-9]*\\.service'",
	"systemctl is-active systemd-resolved >/dev/null 2>&1",
	"systemctl is-active nftables >/dev/null 2>&1",
	"systemctl is-active rsyslog >/dev/null 2>&1",
	"command -v nft >/dev/null 2>&1",
	"systemctl list-unit-files firewalld.service 2>/dev/null | grep -q firewalld",
	"systemctl list-unit-files rsyslog.service 2>/dev/null | grep -q rsyslog",
	"systemctl is-active systemd-journald >/dev/null 2>&1",
	"systemctl is-active auditd >/dev/null 2>&1",
	"systemctl list-unit-files crond.service cron.service 2>/dev/null | grep -qE '(crond|cron)\\.service'",
	"command -v at >/dev/null 2>&1",
	"systemctl list-unit-files systemd-coredump.socket 2>/dev/null | grep -q coredump",
	"systemctl list-unit-files sssd.service 2>/dev/null | grep -q sssd",
	"[ -s /etc/sssd/sssd.conf ] || ls /etc/sssd/conf.d/*.conf >/dev/null 2>&1 || systemctl is-active sssd >/dev/null 2>&1",
	"realm list 2>/dev/null | grep -q 'domain-name:' || grep -qE '^[[:space:]]*passwd:.*(ldap|winbind)' /etc/nsswitch.conf 2>/dev/null || { grep -qE '^[[:space:]]*passwd:.*sss' /etc/nsswitch.conf 2>/dev/null && { grep -qhE '^[[:space:]]*\\[domain/' /etc/sssd/sssd.conf /etc/sssd/conf.d/*.conf 2>/dev/null || systemctl is-active sssd >/dev/null 2>&1; }; } || systemctl is-active nslcd >/dev/null 2>&1",
	"systemctl list-unit-files chronyd.service 2>/dev/null | grep -q chronyd",
	"systemctl list-unit-files dnf-automatic.timer 2>/dev/null | grep -q dnf-automatic",
	"command -v subscription-manager >/dev/null 2>&1",
	"command -v dpkg >/dev/null 2>&1",
	"command -v apt-get >/dev/null 2>&1",
	"aa-status 2>/dev/null | grep -q 'apparmor module is loaded'",
	"systemctl list-unit-files ufw.service 2>/dev/null | grep -q ufw",
	"dpkg -l unattended-upgrades 2>/dev/null | grep -q '^ii'",
	"command -v ua >/dev/null 2>&1 || command -v pro >/dev/null 2>&1",
	"[ -S /run/dbus/system_bus_socket ] && [ -x /usr/libexec/kensa-systemd-helper ] && systemctl --version >/dev/null 2>&1",
}

const (
	targetOSRelease     = detect.OSReleaseCommand
	targetAbsentMarker  = "__KENSA_ABSENT__"
	targetForwardKey    = "net.ipv4.ip_forward"
	targetKptrKey       = "kernel.kptr_restrict"
	targetDefaultPath   = "/etc/sysctl.d/99-kensa_net.ipv4.ip_forward.conf"
	targetAlternatePath = "/etc/sysctl.d/98-kensa-alternate.conf"
	targetSELinuxProbe  = "getenforce 2>/dev/null | grep -q Enforcing"
)

// targetSysctlValues are the only values a `sysctl -w` may set.
var targetSysctlValues = []string{"0", "1"}

// targetPersistFiles are the only files the host knows. A read reports them
// absent until written.
var targetPersistFiles = []string{targetDefaultPath, targetAlternatePath}

func targetShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func targetPersistContent(key, value string) string {
	return fmt.Sprintf("# Managed by Kensa.\n%s = %s\n", key, value)
}

// targetHost is one fixture host. The zero value is not usable; use
// newTargetHost.
type targetHost struct {
	// fail reports a command the host does not know. Tests pass t.Errorf;
	// the SSH child records it in its state file instead.
	fail     func(format string, args ...any)
	name     string
	enforced bool // the selinux probe answers exit 0

	mu       sync.Mutex
	sysctl   map[string]string
	files    map[string]string
	commands []string
	applies  int

	// onFirstApply, when set, runs on the first `sysctl -w`, before it takes
	// effect and without the host lock held. It may block or exit.
	onFirstApply func()

	answers map[string]func() *api.CommandResult
}

func newTargetHost(t testing.TB, name string) *targetHost {
	h := &targetHost{
		fail: t.Errorf,
		name: name,
		sysctl: map[string]string{
			targetForwardKey: "1",
			targetKptrKey:    "1",
		},
		files: map[string]string{},
	}
	h.answers = h.enumerate()
	return h
}

// enumerate builds the exact command table.
func (h *targetHost) enumerate() map[string]func() *api.CommandResult {
	answers := map[string]func() *api.CommandResult{}
	for _, probe := range targetProbeCommands {
		probe := probe
		answers[probe] = func() *api.CommandResult {
			if probe == targetSELinuxProbe && h.enforced {
				return &api.CommandResult{}
			}
			return &api.CommandResult{ExitCode: 1}
		}
	}
	answers[targetOSRelease] = func() *api.CommandResult {
		return &api.CommandResult{Stdout: "ID=rhel\nVERSION_ID=\"9.6\"\n"}
	}
	for _, key := range []string{targetForwardKey, targetKptrKey} {
		key := key
		read := func() *api.CommandResult {
			return &api.CommandResult{Stdout: h.sysctl[key] + "\n"}
		}
		// The check reads /proc/sys; the sysctl_set handler captures
		// with sysctl -n.
		answers[check.SysctlReadCommand(key)] = read
		answers["sysctl -n "+targetShellQuote(key)] = read
		for _, value := range targetSysctlValues {
			value := value
			answers["sysctl -w "+targetShellQuote(key)+"="+targetShellQuote(value)] = func() *api.CommandResult {
				h.sysctl[key] = value
				return &api.CommandResult{}
			}
		}
	}
	for _, path := range targetPersistFiles {
		path := path
		answers[shellcapture.ExistenceReadCmd("-e", targetShellQuote(path), targetAbsentMarker)] = func() *api.CommandResult {
			content, ok := h.files[path]
			if !ok {
				return &api.CommandResult{Stdout: targetAbsentMarker}
			}
			return &api.CommandResult{Stdout: base64.StdEncoding.EncodeToString([]byte(content)) + "\n"}
		}
		answers["rm -f "+targetShellQuote(path)] = func() *api.CommandResult {
			delete(h.files, path)
			return &api.CommandResult{}
		}
		for _, key := range []string{targetForwardKey, targetKptrKey} {
			for _, value := range targetSysctlValues {
				content := targetPersistContent(key, value)
				answers["printf '%s' "+targetShellQuote(content)+" > "+targetShellQuote(path)] = func() *api.CommandResult {
					h.files[path] = content
					return &api.CommandResult{}
				}
			}
		}
	}
	return answers
}

// unguarded returns cmd without the path guards pathguard.Wrap puts in front
// of it. This host has no symbolic links, so every guard would pass.
func unguarded(cmd string) string {
	prelude := pathguard.Prelude()
	if !strings.HasPrefix(cmd, prelude) {
		return cmd
	}
	rest := strings.TrimPrefix(cmd, prelude)
	for strings.HasPrefix(rest, "kensa_guard_") {
		i := strings.Index(rest, "\n")
		if i < 0 {
			return rest
		}
		rest = rest[i+1:]
	}
	return rest
}

func (h *targetHost) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	if strings.Contains(cmd, targetid.ProbeTag) {
		// Each fixture host is its own machine.
		id := engine.FakeTargetIdentity
		id.InstanceID = uuid.NewSHA1(uuid.NameSpaceOID, []byte(h.name)).String()
		return engine.FakeProbeResult(cmd, &id), nil
	}
	cmd = unguarded(cmd)
	h.mu.Lock()
	answer, ok := h.answers[cmd]
	h.commands = append(h.commands, cmd)
	hook := false
	if ok && strings.HasPrefix(cmd, "sysctl -w ") {
		h.applies++
		hook = h.applies == 1 && h.onFirstApply != nil
	}
	h.mu.Unlock()
	if !ok {
		h.fail("host %s: unexpected command %q", h.name, cmd)
		return nil, fmt.Errorf("host %s: unexpected command", h.name)
	}
	if hook {
		h.onFirstApply()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return answer(), nil
}

func (h *targetHost) Put(context.Context, string, string, fs.FileMode) error {
	h.fail("host %s: unexpected Put", h.name)
	return errors.New("unexpected Put")
}

func (h *targetHost) Get(context.Context, string, string) error {
	h.fail("host %s: unexpected Get", h.name)
	return errors.New("unexpected Get")
}

func (h *targetHost) Close() error                  { return nil }
func (h *targetHost) ControlChannelSensitive() bool { return false }

// commandLog returns a copy of every command the host received.
func (h *targetHost) commandLog() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.commands...)
}

func (h *targetHost) value(key string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sysctl[key]
}

func (h *targetHost) file(path string) (string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	content, ok := h.files[path]
	return content, ok
}

// targetFleet connects each hostname to its own targetHost and records every
// HostConfig it was asked to connect.
type targetFleet struct {
	t     testing.TB
	mu    sync.Mutex
	hosts map[string]*targetHost
	seen  []api.HostConfig
}

func newTargetFleet(t testing.TB, hosts ...*targetHost) *targetFleet {
	f := &targetFleet{t: t, hosts: map[string]*targetHost{}}
	for _, h := range hosts {
		f.hosts[h.name] = h
	}
	return f
}

func (f *targetFleet) Connect(_ context.Context, host api.HostConfig) (api.Transport, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen = append(f.seen, host)
	h, ok := f.hosts[host.Hostname]
	if !ok {
		f.t.Errorf("connect to unknown host %q", host.Hostname)
		return nil, fmt.Errorf("unknown host %q", host.Hostname)
	}
	return h, nil
}

// targetForwardRule fails on a fresh host and is remediated by sysctl_set.
// Its default implementation persists to targetDefaultPath. An alternate,
// gated on selinux, persists to targetAlternatePath, so the file written shows
// which implementation was selected.
func targetForwardRule(id string) *api.Rule {
	implementation := func(path string) api.Implementation {
		return api.Implementation{
			Check: api.Check{Method: "sysctl_value", Params: api.Params{"key": targetForwardKey, "expected": "0"}},
			Remediation: api.Remediation{Mechanism: "sysctl_set", Params: api.Params{
				"key": targetForwardKey, "value": "0", "persist_file": path,
			}},
		}
	}
	ordinary, alternate := implementation(targetDefaultPath), implementation(targetAlternatePath)
	ordinary.Default, alternate.When = true, "selinux"
	return &api.Rule{ID: id, Severity: "medium", Transactional: true, Implementations: []api.Implementation{alternate, ordinary}}
}

// targetCompliantRule already passes on a fresh host.
func targetCompliantRule(id string) *api.Rule {
	return &api.Rule{ID: id, Severity: "low", Transactional: true, Implementations: []api.Implementation{{
		Default:     true,
		Check:       api.Check{Method: "sysctl_value", Params: api.Params{"key": targetKptrKey, "expected": "1"}},
		Remediation: api.Remediation{Mechanism: "sysctl_set", Params: api.Params{"key": targetKptrKey, "value": "1"}},
	}}}
}

// targetOtherPlatformRule applies only to RHEL 10 and later, so it is skipped
// on the RHEL 9 fixture host before any check runs.
func targetOtherPlatformRule(id string) *api.Rule {
	rule := targetCompliantRule(id)
	rule.Platforms = []api.Platform{{Family: "rhel", MinVersion: 10}}
	return rule
}

// targetSELinuxOnlyRule has no default implementation, so it has no
// applicable implementation unless selinux is detected or overridden.
func targetSELinuxOnlyRule(id string) *api.Rule {
	rule := targetCompliantRule(id)
	rule.Implementations[0].Default = false
	rule.Implementations[0].When = "selinux"
	return rule
}
