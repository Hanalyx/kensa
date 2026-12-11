// Package detect runs SSH probes to determine which capabilities a
// remote host has. Capabilities gate which [api.Implementation] is
// selected from a rule's implementations list.
package detect

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/Hanalyx/kensa/api"
)

// probe is a single capability probe: a name and the shell command to
// run on the target host.
type probe struct {
	name string
	cmd  string
}

// probes is the canonical list of capability probes. Each probe runs
// via [api.Transport.Run]; exit code 0 means the capability is present.
var probes = []probe{
	{
		"sshd_config_d",
		`[ -d /etc/ssh/sshd_config.d ] && grep -qiE '^\s*Include\s+/etc/ssh/sshd_config\.d' /etc/ssh/sshd_config`,
	},
	{
		"authselect",
		`command -v authselect >/dev/null 2>&1`,
	},
	{
		"crypto_policies",
		`command -v update-crypto-policies >/dev/null 2>&1`,
	},
	{
		"fips_mode",
		// RHEL: fips-mode-setup --check. Ubuntu Pro: same binary exists.
		// Universal fallback: /proc/sys/crypto/fips_enabled = 1.
		`fips-mode-setup --check 2>/dev/null | grep -q 'FIPS mode is enabled' || [ "$(cat /proc/sys/crypto/fips_enabled 2>/dev/null)" = "1" ]`,
	},
	{
		"firewalld_nftables",
		`systemctl is-active firewalld >/dev/null 2>&1 && command -v nft >/dev/null 2>&1`,
	},
	{
		"pam_faillock",
		`[ -f /etc/security/faillock.conf ]`,
	},
	{
		// pam_tally2 is the legacy account-lockout module that predates
		// pam_faillock. It survives on older Debian/Ubuntu (≤18.04, pam
		// < 1.4) and RHEL 7, exactly the hosts where pam_faillock is
		// absent, so rules can fall back to it when [pam_faillock] is
		// false. Detected via the pam_tally2 CLI or the module .so under
		// the multiarch / lib64 PAM security dirs.
		"pam_tally2",
		`command -v pam_tally2 >/dev/null 2>&1 || ls /lib/security/pam_tally2.so /lib/*/security/pam_tally2.so /lib64/security/pam_tally2.so /usr/lib/*/security/pam_tally2.so /usr/lib64/security/pam_tally2.so 2>/dev/null | grep -q .`,
	},
	{
		"pam_pwquality",
		`[ -f /etc/security/pwquality.conf ]`,
	},
	{
		"grub_bls",
		`[ -d /boot/loader/entries ]`,
	},
	{
		"selinux",
		`getenforce 2>/dev/null | grep -q Enforcing`,
	},
	{
		"aide",
		`command -v aide >/dev/null 2>&1`,
	},
	{
		"fapolicyd",
		`systemctl list-unit-files fapolicyd.service 2>/dev/null | grep -q fapolicyd`,
	},
	{
		"usbguard",
		`systemctl list-unit-files usbguard.service 2>/dev/null | grep -q usbguard`,
	},
	{
		// dconf is the GNOME configuration backend; the dconf_set mechanism
		// needs the `dconf` binary (for `dconf update`). Absent on a
		// server/minimal install with no GNOME.
		"dconf",
		`command -v dconf >/dev/null 2>&1`,
	},
	{
		// GDM (GNOME Display Manager). The gdm-* dconf_set rules configure
		// its login screen, so their `when: gdm` implementation must select
		// only where GDM is actually present — otherwise they fall through to
		// a default that treats GDM as something to remove.
		"gdm",
		`command -v gdm >/dev/null 2>&1 || command -v gdm3 >/dev/null 2>&1 || systemctl list-unit-files 2>/dev/null | grep -qiE 'gdm[0-9]*\.service'`,
	},
	{
		"systemd_resolved",
		`systemctl is-active systemd-resolved >/dev/null 2>&1`,
	},
	{
		// ACTIVE, not merely installed. Four rules gated on "nftables_active" and
		// "rsyslog_active" before these probes existed, so the gate could never
		// match and every host fell through to a default that answered a
		// different question. See the rules' own comments.
		"nftables_active",
		`systemctl is-active nftables >/dev/null 2>&1`,
	},
	{
		"rsyslog_active",
		`systemctl is-active rsyslog >/dev/null 2>&1`,
	},
	{
		"nftables",
		`command -v nft >/dev/null 2>&1`,
	},
	{
		"firewalld",
		`systemctl list-unit-files firewalld.service 2>/dev/null | grep -q firewalld`,
	},
	{
		"rsyslog",
		`systemctl list-unit-files rsyslog.service 2>/dev/null | grep -q rsyslog`,
	},
	{
		"journald",
		`systemctl is-active systemd-journald >/dev/null 2>&1`,
	},
	{
		"auditd",
		`systemctl is-active auditd >/dev/null 2>&1`,
	},
	{
		"cron",
		`systemctl list-unit-files crond.service cron.service 2>/dev/null | grep -qE '(crond|cron)\.service'`,
	},
	{
		"at",
		`command -v at >/dev/null 2>&1`,
	},
	{
		"coredump_systemd",
		`systemctl list-unit-files systemd-coredump.socket 2>/dev/null | grep -q coredump`,
	},
	{
		// Installed, NOT joined. A base image ships the unit file, so this says
		// only that SSSD could be configured. Use directory_joined to ask whether
		// identity actually lives off-box.
		"sssd",
		`systemctl list-unit-files sssd.service 2>/dev/null | grep -q sssd`,
	},
	{
		// SSSD is CONFIGURED on this host, for anything. Distinct from
		// directory_joined, which asks where identity comes from. Certificate and
		// smart-card authentication use SSSD with no directory at all, so a rule
		// that says "SSSD must be running" belongs on this capability and a rule
		// about deferring to a directory belongs on the other one. Gating the
		// first question on the second answer is what this split fixes.
		//
		// "Configured" means a human or a hardening process put a file here.
		// Measured on a fresh almalinux:9 with sssd and sssd-ldap installed: the
		// package ships /etc/sssd/ holding only an EMPTY conf.d and pki, and NO
		// sssd.conf. Ubuntu's package ships no sssd.conf either. So the presence
		// of a non-empty sssd.conf, or of any drop-in, is a deliberate act rather
		// than packaging noise.
		//
		// That was checked because the opposite was assumed first and was wrong. A
		// hardened RHEL 9 host in the fleet carries an sssd.conf holding only
		// "[pam] pam_cert_auth=True" plus a conf.d/certificate_verification.conf,
		// and it was read as a harmless package default. It is not: rpm -V flags
		// the file as modified, its mtime is long after install, and the host runs
		// a custom authselect hardening profile. It is evidence that certificate
		// authentication was deliberately configured, which makes a stopped sssd
		// there a real finding rather than noise to gate away.
		//
		// Like directory_joined, the file tests need root, which a probe has under
		// --sudo but not without it. is-active is the fallback that still answers
		// in an unprivileged scan.
		"sssd_configured",
		`[ -s /etc/sssd/sssd.conf ] || ` +
			`ls /etc/sssd/conf.d/*.conf >/dev/null 2>&1 || ` +
			`systemctl is-active sssd >/dev/null 2>&1`,
	},
	{
		// The host resolves user identity from a directory rather than from local
		// files, so /etc/passwd is not the authority for who may log in.
		//
		// Deliberately biased toward reporting JOINED. The two errors are not
		// symmetric: calling a joined host local makes a rule compare /etc/passwd
		// against an operator's declared user list, which on a joined host is
		// meaningless and yields a confident wrong verdict. Calling a local host
		// joined only makes identity rules skip, and a skip states its reason.
		//
		// "sss" in nsswitch is NOT sufficient on its own: RHEL 9 ships it through the
		// authselect default profile on a host that has never been joined. It counts
		// only alongside evidence that a domain was actually configured.
		//
		// That evidence is a [domain/...] SECTION in the SSSD config, not the presence
		// of the config file. Two earlier attempts at this were wrong, and both are
		// worth recording because the second looked convincing:
		//
		//   Grepping sssd.conf for id_provider was dropped on the belief that probes
		//   run unprivileged and the file is 0600 root. Measured since: with --sudo
		//   the probe runs as root and reads it fine.
		//
		//   Testing that sssd.conf EXISTS looked like a permission-free substitute and
		//   is wrong twice over. /etc/sssd is mode 0700, so the test answers "no" for
		//   an unprivileged caller whatever the truth is; and RHEL 9's sssd package
		//   ships a default sssd.conf, so on a never-joined host the answer is "yes"
		//   for root. It reported a measured local host as joined.
		//
		// A configured domain is the thing that actually differs. A never-joined RHEL
		// host has an sssd.conf holding only "[pam] pam_cert_auth=True"; a joined host
		// declares "[domain/<name>]" with an id_provider. conf.d is included because
		// a domain may be dropped in there instead.
		//
		// The is-active clause stays as a second path, for a scan without sudo where
		// the config cannot be read at all. It is also why a crashed sssd no longer
		// hides a join: the config section survives the daemon. That mattered, because
		// reporting "local" for a joined host whose sssd died would skip the identity
		// rules on the host most likely to be broken, and a skip reads like a clean
		// answer.
		//
		// `systemctl is-enabled sssd` is deliberately NOT in this list. It reads
		// "enabled" on both fleet hosts and on an unjoined container, so it separates
		// nothing. Measured, not assumed.
		//
		// "ldap" and "winbind" in nsswitch are not defaults anywhere, so they stand
		// alone.
		"directory_joined",
		`realm list 2>/dev/null | grep -q 'domain-name:' || ` +
			`grep -qE '^[[:space:]]*passwd:.*(ldap|winbind)' /etc/nsswitch.conf 2>/dev/null || ` +
			`{ grep -qE '^[[:space:]]*passwd:.*sss' /etc/nsswitch.conf 2>/dev/null && ` +
			`{ grep -qhE '^[[:space:]]*\[domain/' /etc/sssd/sssd.conf /etc/sssd/conf.d/*.conf 2>/dev/null || ` +
			`systemctl is-active sssd >/dev/null 2>&1; }; } || ` +
			`systemctl is-active nslcd >/dev/null 2>&1`,
	},
	{
		"chronyd",
		`systemctl list-unit-files chronyd.service 2>/dev/null | grep -q chronyd`,
	},
	{
		"dnf_automatic",
		`systemctl list-unit-files dnf-automatic.timer 2>/dev/null | grep -q dnf-automatic`,
	},
	{
		"subscription_manager",
		`command -v subscription-manager >/dev/null 2>&1`,
	},

	// ── Ubuntu / Debian-specific probes ──────────────────────────────────

	// dpkg is the primary distro discriminator: present on all Debian-
	// family systems, absent on RHEL/EL. Rules gate Ubuntu implementations
	// on requires: [dpkg].
	{
		"dpkg",
		`command -v dpkg >/dev/null 2>&1`,
	},
	// apt gates package_present/package_absent Ubuntu implementations.
	{
		"apt",
		`command -v apt-get >/dev/null 2>&1`,
	},
	// apparmor is the Ubuntu equivalent of SELinux mandatory access control.
	// Detected independently of selinux so rules can require one or the other.
	{
		"apparmor",
		`aa-status 2>/dev/null | grep -q 'apparmor module is loaded'`,
	},
	// ufw is Ubuntu's front-end to nftables/iptables, analogous to firewalld.
	{
		"ufw",
		`systemctl list-unit-files ufw.service 2>/dev/null | grep -q ufw`,
	},
	// apt_unattended_upgrades is the Ubuntu equivalent of dnf_automatic.
	{
		"apt_unattended_upgrades",
		`dpkg -l unattended-upgrades 2>/dev/null | grep -q '^ii'`,
	},
	// ubuntu_advantage detects Ubuntu Pro / Ubuntu Advantage tooling,
	// analogous to subscription_manager on RHEL.
	{
		"ubuntu_advantage",
		`command -v ua >/dev/null 2>&1 || command -v pro >/dev/null 2>&1`,
	},
	// systemd_dbus is true when (a) systemd is the init system,
	// (b) the system D-Bus socket exists, AND (c) the
	// kensa-systemd-helper binary is installed at the FHS path.
	// The probe runs as the SSH user (kensa-svc);
	// the helper does the actual privileged D-Bus call via sudo.
	// All three conditions must hold for the agent-mode D-Bus
	// path to be exercisable; if any is false, handlers fall
	// back to their direct-SSH shell-out path.
	{
		"systemd_dbus",
		`[ -S /run/dbus/system_bus_socket ] && [ -x /usr/libexec/kensa-systemd-helper ] && systemctl --version >/dev/null 2>&1`,
	},
}

// Detect runs all capability probes against the host reachable via
// transport and returns the resulting [api.CapabilitySet]. Each
// capability is true when its probe exits with code 0 and false when it
// exits nonzero. A probe the transport could not run (a Go error, such as
// a lost or refused connection) is not an answer: Detect returns that
// error, because reading it as "capability absent" would skip or misselect
// every rule that depends on the capability.
func Detect(ctx context.Context, transport api.Transport) (api.CapabilitySet, error) {
	caps := make(api.CapabilitySet, len(probes))
	for _, p := range probes {
		ok, err := runProbe(ctx, transport, p.cmd)
		if err != nil {
			return nil, fmt.Errorf("capability probe %s: %w", p.name, err)
		}
		caps[p.name] = ok
	}
	return caps, nil
}

// runProbe executes one probe command and reports whether it exited with
// code 0. A transport error is returned, never read as a negative result.
func runProbe(ctx context.Context, transport api.Transport, cmd string) (bool, error) {
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return false, err
	}
	if res == nil {
		return false, errors.New("the transport returned no result and no error")
	}
	return res.ExitCode == 0, nil
}

// KnownCapabilities returns the set of capability names that Detect
// can probe for, sorted alphabetically. Used by the --capability /
// -C flag to validate operator-provided KEY=VALUE pairs against
// the canonical vocabulary.
func KnownCapabilities() []string {
	names := make([]string, 0, len(probes))
	for _, p := range probes {
		names = append(names, p.name)
	}
	sort.Strings(names)
	return names
}

// ApplyOverrides returns a copy of detected with every key in
// overrides set to the override value. Keys present in overrides
// but not in detected are still applied — operators may legitimately
// force a capability that wasn't probed (e.g., behind a fake
// transport in tests). Validation that the keys are in
// KnownCapabilities() is the caller's responsibility.
func ApplyOverrides(detected api.CapabilitySet, overrides api.CapabilitySet) api.CapabilitySet {
	if len(overrides) == 0 {
		return detected
	}
	out := make(api.CapabilitySet, len(detected)+len(overrides))
	for k, v := range detected {
		out[k] = v
	}
	for k, v := range overrides {
		out[k] = v
	}
	return out
}
