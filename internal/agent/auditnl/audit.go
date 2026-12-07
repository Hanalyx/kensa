// Package auditnl holds the agent-side AUDIT_NETLINK primitives: the
// audit_rule_set handler uses them to load/unload audit rules via the
// kernel's netlink interface (the auditctl mechanism) instead of shelling
// out to augenrules, and the engine uses EmitPhaseEvent to write
// transaction-phase records into auditd. Netlink AUDIT requires
// CAP_AUDIT_CONTROL (root); when the socket cannot be opened the
// primitives return ErrAuditUnavailable so callers fall back to the shell
// path — mirroring systemd.ErrHelperNotFound.
package auditnl

import (
	"errors"
	"fmt"
	"strings"
	"syscall"

	libaudit "github.com/elastic/go-libaudit/v2"
	"github.com/elastic/go-libaudit/v2/rule"
	"github.com/elastic/go-libaudit/v2/rule/flags"
)

// ErrAuditUnavailable is returned when the AUDIT netlink socket cannot be
// opened (no privilege, or audit not compiled in). A handler treats it as
// the signal to fall back to its shell path, exactly as the systemd
// handlers treat systemd.ErrHelperNotFound.
var ErrAuditUnavailable = errors.New("auditnl: audit netlink unavailable")

// AuditClient is the subset of the go-libaudit client the handler uses,
// defined as an interface so tests can inject an in-memory fake without a
// real netlink socket. *libaudit.AuditClient satisfies it.
type AuditClient interface {
	// AddRule loads a rule (in kernel wire format) into the kernel.
	AddRule(rule []byte) error
	// DeleteRule unloads a rule (in kernel wire format) from the kernel.
	DeleteRule(rule []byte) error
	// GetRules returns the currently-loaded rules in kernel wire format.
	GetRules() ([][]byte, error)
	// GetStatus returns the audit subsystem's enabled flag: 0=disabled,
	// 1=enabled (mutable), 2=immutable. The audit_rule_set handler reads it
	// to positively detect an immutable config BEFORE attempting a runtime
	// load that the kernel would refuse with EPERM until reboot.
	GetStatus() (enabled int, err error)
	// Close releases the netlink socket.
	Close() error
}

// IsRuleExists reports whether err is the kernel refusing to load a rule
// because the same rule is already loaded. go-libaudit v2.6.2's AddRule
// replaces the kernel's EEXIST with errors.New("rule exists"), which no
// longer wraps EEXIST, so the text is matched as well as the errno.
func IsRuleExists(err error) bool {
	return err != nil && (errors.Is(err, syscall.EEXIST) || err.Error() == "rule exists")
}

// AddRuleRefused reports whether an AddRule error is the kernel's own answer
// to the load, a parsed NLMSG_ERROR carrying an errno, which means the rule
// was not loaded: "rule exists", or "error adding audit rule: <errno>" that
// wraps a syscall.Errno. Every other AddRule error leaves unknown whether the
// kernel loaded the rule: a failed send or receive, no reply, an unexpected
// ACK type or sequence number, and an NLMSG_ERROR too short to hold an errno.
func AddRuleRefused(err error) bool {
	if err == nil {
		return false
	}
	if IsRuleExists(err) {
		return true
	}
	var errno syscall.Errno
	return strings.HasPrefix(err.Error(), "error adding audit rule: ") && errors.As(err, &errno)
}

// realClient adapts *libaudit.AuditClient to AuditClient. AddRule/DeleteRule/
// GetRules/Close are satisfied by the embedded client directly; only GetStatus
// needs an adapter because libaudit returns a *AuditStatus struct where the
// interface returns the enabled flag as an int.
type realClient struct{ *libaudit.AuditClient }

// GetStatus returns the kernel's audit enabled flag (0/1/2).
func (c realClient) GetStatus() (int, error) {
	st, err := c.AuditClient.GetStatus()
	if err != nil {
		return 0, err
	}
	return int(st.Enabled), nil
}

var _ AuditClient = realClient{}

// Open opens a real AUDIT netlink client. A failure to open (the common
// non-root / no-audit case) is wrapped as ErrAuditUnavailable so callers
// can branch to their shell fallback.
func Open() (AuditClient, error) {
	c, err := libaudit.NewAuditClient(nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	return realClient{c}, nil
}

// BuildRule parses one auditctl-syntax rule line (e.g.
// "-w /etc/passwd -p wa -k identity" or
// "-a always,exit -F arch=b64 -S execve -k exec") and returns its kernel
// wire format, suitable for AddRule/DeleteRule and for byte-equality
// comparison against GetRules output. The go-libaudit parser is the same
// grammar auditctl implements, so we do not reimplement it.
func BuildRule(line string) ([]byte, error) {
	r, err := flags.Parse(line)
	if err != nil {
		return nil, fmt.Errorf("auditnl: parse %q: %w", line, err)
	}
	wire, err := rule.Build(r)
	if err != nil {
		return nil, fmt.Errorf("auditnl: build %q: %w", line, err)
	}
	return []byte(wire), nil
}

// RuleLines splits a rule-set body into the individual audit-rule lines
// to load, dropping blank lines and comments (and the Kensa header). Each
// returned line is fed to BuildRule.
func RuleLines(body string) []string {
	var out []string
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}
