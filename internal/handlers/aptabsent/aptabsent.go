// Package aptabsent implements the apt_absent handler:
// ensure a Debian/Ubuntu package is removed via apt-get.
// Rollback reinstalls the exact version present at capture time, and Apply
// refuses before removing anything when that version could not be
// installed again or removing the package would change other packages.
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
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/pkgstate"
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

// Apply removes the package with `apt-get remove -y`. Idempotent. When
// the capture recorded the package installed, Apply first asks the host
// whether the rollback could restore it and refuses, before any change,
// when it could not: the removal would remove or install other packages,
// or the captured version is not available from the configured
// repositories, or their metadata cannot be read.
func (h *Handler) Apply(ctx context.Context, transport api.Transport, p api.Params, pre *api.PreState) (*api.StepResult, error) {
	pr, err := decodeParams(p)
	if err != nil {
		return nil, err
	}
	if err := refuseUnrestorable(ctx, transport, pr.Name, pre); err != nil {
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

// Capture records pkg_installed and prior_version from the dpkg database.
// A package dpkg does not list as installed, or lists as not installed
// or with only its configuration files, is a valid capture result
// (pkg_installed=false). A held or partly installed package, a name that
// is not a plain Debian package name, a name another installed package
// provides, or a dpkg answer that is not definite, returns
// api.ErrCaptureIncomplete; see package pkgstate.
func (h *Handler) Capture(ctx context.Context, transport api.Transport, p api.Params) (*api.PreState, error) {
	pr, err := decodeParams(p)
	if err != nil {
		return nil, err
	}
	cmd, err := pkgstate.DpkgQuery(pr.Name)
	if err != nil {
		return nil, fmt.Errorf("apt_absent: %w", err)
	}
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("apt_absent: capture transport error: %w", err)
	}
	st, err := pkgstate.ParseDpkg(pr.Name, res)
	if err != nil {
		return nil, fmt.Errorf("apt_absent: %w", err)
	}
	installed, version := st.Installed, st.Version
	data := map[string]interface{}{
		"name":          pr.Name,
		"pkg_installed": installed,
		"prior_version": version,
	}
	if installed {
		if err := pkgstate.CaptureRemoval(ctx, transport, false, pr.Name, version, data); err != nil {
			return nil, fmt.Errorf("apt_absent: %w", err)
		}
	}
	return &api.PreState{
		Mechanism:  mechanism,
		Capturable: true,
		CapturedAt: time.Now().UTC(),
		Data:       data,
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

// refuseUnrestorable returns the refusal for a package the rollback could
// not restore, nil when it could or when there is nothing to restore, and
// an error when the host could not be asked.
func refuseUnrestorable(ctx context.Context, transport api.Transport, name string, pre *api.PreState) error {
	if pre == nil || pre.Data == nil {
		return nil
	}
	if installed, _ := pre.Data["pkg_installed"].(bool); !installed {
		return nil
	}
	if err := pkgstate.RefuseUnplannedReinstall(ctx, transport, false, pre.Data); err != nil {
		return handler.RefuseUnrestorable(fmt.Sprintf("apt_absent: %s: %v", name, err))
	}
	ver, _ := pre.Data["prior_version"].(string)
	cmd, err := pkgstate.DpkgRemovalCheck(name, ver)
	if err != nil {
		return handler.RefuseUnrestorable(fmt.Sprintf("apt_absent: %s: %v", name, err))
	}
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return fmt.Errorf("apt_absent: removal check transport error: %w", err)
	}
	if reason := pkgstate.ParseDpkgRemovalCheck(name, ver, res); reason != "" {
		return handler.RefuseUnrestorable(fmt.Sprintf("apt_absent: %s: %s", name, reason))
	}
	return nil
}

// Rollback reinstalls the exact version recorded at capture time
// (name=prior_version). A capture with no recorded version is not
// reinstalled: it fails, since no version can be named.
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
	ver, _ := pre.Data["prior_version"].(string)
	if ver == "" {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("apt_absent: rollback cannot reinstall %s: the capture recorded no version", name),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	cmd := fmt.Sprintf("DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends %s", shellEscape(name+"="+ver))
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
		Detail:     fmt.Sprintf("apt_absent: reinstalled %s %s (was present at capture)", name, ver),
		ExecutedAt: time.Now().UTC(),
	}, nil
}

func shellEscape(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
