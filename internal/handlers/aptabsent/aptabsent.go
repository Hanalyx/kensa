// Package aptabsent implements the apt_absent handler:
// ensure a Debian/Ubuntu package is removed via apt-get.
// Rollback reinstalls the package when it was present at capture time.
// This is the Ubuntu equivalent of package_absent (which uses dnf).
// Gate rules on requires: [apt] to select this implementation on Ubuntu.
package aptabsent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/prestate"
)

const mechanism = "apt_absent"

var errMissingName = errors.New("apt_absent: params missing required 'name'")

type params struct{ Name string }

func decodeParams(p api.Params) (*params, error) {
	if p == nil {
		return nil, errMissingName
	}
	v, ok := p["name"]
	if !ok {
		return nil, errMissingName
	}
	name, ok := v.(string)
	if !ok || name == "" {
		return nil, errMissingName
	}
	return &params{Name: name}, nil
}

// Handler implements the apt_absent mechanism.
type Handler struct{}

// New returns a fresh Handler.
func New() *Handler { return &Handler{} }

// Name returns "apt_absent".
func (h *Handler) Name() string { return mechanism }

// Capturable reports true.
func (h *Handler) Capturable() bool { return true }

// Apply removes the package with `apt-get remove -y`. Idempotent.
func (h *Handler) Apply(ctx context.Context, transport api.Transport, p api.Params, _ *api.PreState) (*api.StepResult, error) {
	pr, err := decodeParams(p)
	if err != nil {
		return nil, err
	}
	cmd := fmt.Sprintf("DEBIAN_FRONTEND=noninteractive apt-get remove -y %s", shellEscape(pr.Name))
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("apt_absent: apply transport error: %w", err)
	}
	if !res.OK() {
		return &api.StepResult{
			Success: false,
			Detail:  fmt.Sprintf("apt_absent: apt-get remove failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
		}, nil
	}
	return &api.StepResult{
		Success: true,
		Detail:  fmt.Sprintf("apt_absent: %s removed", pr.Name),
	}, nil
}

// Capture records pkg_installed and prior_version via dpkg -l.
func (h *Handler) Capture(ctx context.Context, transport api.Transport, p api.Params) (*api.PreState, error) {
	pr, err := decodeParams(p)
	if err != nil {
		return nil, err
	}
	// -a: without it, in a UTF-8 locale grep treats a line holding bytes that
	// are not valid UTF-8 (a package description) as binary and, depending on
	// its version, prints a "Binary file ... matches" message or nothing in
	// its place, so Capture recorded a wrong package state or version.
	cmd := fmt.Sprintf("dpkg -l %s 2>/dev/null | grep -a '^ii' || true", shellEscape(pr.Name))
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("apt_absent: capture transport error: %w", err)
	}
	line := strings.TrimSpace(res.Stdout)
	installed := line != ""
	version := ""
	if installed {
		fields := strings.Fields(line)
		if len(fields) >= 3 {
			version = fields[2]
		}
	}
	return &api.PreState{
		Mechanism:  mechanism,
		Capturable: true,
		CapturedAt: time.Now().UTC(),
		Data: map[string]interface{}{
			"name":          pr.Name,
			"pkg_installed": installed,
			"prior_version": version,
		},
	}, nil
}

// DescribePreState renders the captured package state as one line. The
// capture holds a name, an installed flag, and a version string, so there
// is no file body to elide here.
func (h *Handler) DescribePreState(pre *api.PreState) string {
	name := prestate.Field(pre.Data, "name", "package")
	installed, known := prestate.Bool(pre.Data, "pkg_installed")
	switch {
	case !known:
		return name + ", install state not captured"
	case !installed:
		return name + " not installed"
	}
	if version := prestate.Field(pre.Data, "prior_version", ""); version != "" {
		return name + " installed (" + version + ")"
	}
	return name + " installed"
}

// Rollback reinstalls the package when it was present at capture time.
func (h *Handler) Rollback(ctx context.Context, transport api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	if pre == nil || pre.Data == nil {
		return nil, errors.New("apt_absent: rollback called with nil pre-state")
	}
	name, _ := pre.Data["name"].(string)
	if name == "" {
		return nil, errors.New("apt_absent: pre-state missing 'name'")
	}
	pkgInstalled, _ := pre.Data["pkg_installed"].(bool)
	if !pkgInstalled {
		return &api.RollbackResult{
			Success:    true,
			Detail:     fmt.Sprintf("apt_absent: no-op rollback for %s (was absent at capture)", name),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	cmd := fmt.Sprintf("DEBIAN_FRONTEND=noninteractive apt-get install -y %s", shellEscape(name))
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("apt_absent: rollback transport error: %w", err)
	}
	if !res.OK() {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("apt_absent: rollback reinstall failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	return &api.RollbackResult{
		Success:    true,
		Detail:     fmt.Sprintf("apt_absent: reinstalled %s (was present at capture)", name),
		ExecutedAt: time.Now().UTC(),
	}, nil
}

func shellEscape(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
