// Package aptpresent implements the apt_present handler:
// ensure a Debian/Ubuntu package is installed via apt-get.
// Rollback removes the package only when it was absent at capture time.
// This is the Ubuntu equivalent of package_present (which uses dnf).
// Gate rules on requires: [apt] to select this implementation on Ubuntu.
package aptpresent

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

const mechanism = "apt_present"

var errMissingName = errors.New("apt_present: params missing required 'name'")

type params struct {
	Name         string
	Preinstalled bool
}

func decodeParams(p api.Params) (*params, error) {
	if p == nil {
		return nil, errMissingName
	}
	v, ok := p["name"]
	alt, restricted := p["preinstalled_name"]
	if restricted {
		if ok {
			return nil, errors.New(mechanism + ": choose only one package name")
		}
		v = alt
	} else if !ok {
		return nil, errMissingName
	}
	name, ok := v.(string)
	if !ok || name == "" {
		return nil, errMissingName
	}
	return &params{Name: name, Preinstalled: restricted}, nil
}

// Handler implements the apt_present mechanism.
type Handler struct{}

// New returns a fresh Handler.
func New() *Handler { return &Handler{} }

// Name returns "apt_present".
func (h *Handler) Name() string { return mechanism }

// Capturable reports true.
func (h *Handler) Capturable() bool { return true }

// Apply installs the package with `apt-get install -y`. Idempotent.
func (h *Handler) Apply(ctx context.Context, transport api.Transport, p api.Params, pre *api.PreState) (*api.StepResult, error) {
	pr, err := decodeParams(p)
	if err != nil {
		return nil, err
	}
	// A fresh package install can add dependencies and configuration that
	// removing the package leaves behind. Capture records neither. The
	// scanner already handles an installed package as a check-only success.
	if pr.Preinstalled {
		return nil, fmt.Errorf("apt_present: %s must be preinstalled because installation can leave dependencies and configuration behind: %w", pr.Name, api.ErrRefused)
	}
	// A capture with the package absent carries the install plan: refuse
	// before any change when there is none, or when the package database
	// is no longer the captured one, since a rollback could not tell what
	// the install added.
	plan, before, planned := pkgstate.Plan(nil), pkgstate.Set{}, false
	if pre != nil && pre.Data != nil {
		if installed, _ := pre.Data["pkg_installed"].(bool); !installed {
			var reason string
			if plan, before, reason = pkgstate.InstallPlanOf(false, pre.Data); reason != "" {
				return nil, handler.RefuseUnrestorable(fmt.Sprintf("apt_present: %s: %s", pr.Name, reason))
			}
			planned = true
			diff, err := pkgstate.CheckUnchanged(ctx, transport, false, before)
			if err != nil {
				return nil, fmt.Errorf("apt_present: the package list before the install could not be read: %w", err)
			}
			if diff != "" {
				return nil, handler.RefuseUnrestorable(fmt.Sprintf("apt_present: %s: the package database changed since capture (%s)", pr.Name, diff))
			}
		}
	}
	cmd := fmt.Sprintf("DEBIAN_FRONTEND=noninteractive apt-get install -y %s", shellEscape(pr.Name))
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("apt_present: apply transport error: %w", err)
	}
	if !res.OK() {
		return &api.StepResult{
			Success: false,
			Detail:  fmt.Sprintf("apt_present: apt-get install failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
		}, nil
	}
	if planned {
		diff, err := pkgstate.CheckInstalled(ctx, transport, false, plan, before)
		if err != nil {
			return nil, fmt.Errorf("apt_present: the package list after the install could not be read: %w", err)
		}
		if diff != "" {
			return &api.StepResult{
				Success: false,
				Detail:  fmt.Sprintf("apt_present: the install of %s did not match its plan: %s", pr.Name, diff),
			}, nil
		}
		return &api.StepResult{
			Success: true,
			Detail:  fmt.Sprintf("apt_present: %s installed with %d package(s) as planned: %s", pr.Name, len(plan), strings.Join(plan, ", ")),
		}, nil
	}
	return &api.StepResult{
		Success: true,
		Detail:  fmt.Sprintf("apt_present: %s installed", pr.Name),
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
	// Older recovery code requires name before removal. Omit that target
	// and all package state because restricted Apply cannot mutate the host.
	if pr.Preinstalled {
		return &api.PreState{
			Mechanism: mechanism, Capturable: true, CapturedAt: time.Now().UTC(),
			Data: map[string]any{"preinstalled_name": pr.Name},
		}, nil
	}
	cmd, err := pkgstate.DpkgQuery(pr.Name)
	if err != nil {
		return nil, fmt.Errorf("apt_present: %w", err)
	}
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("apt_present: capture transport error: %w", err)
	}
	st, err := pkgstate.ParseDpkg(pr.Name, res)
	if err != nil {
		return nil, fmt.Errorf("apt_present: %w", err)
	}
	installed, version := st.Installed, st.Version
	data := map[string]interface{}{
		"name":          pr.Name,
		"pkg_installed": installed,
		"prior_version": version,
	}
	if !installed {
		if err := pkgstate.CaptureInstall(ctx, transport, false, pr.Name, data); err != nil {
			return nil, fmt.Errorf("apt_present: %w", err)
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
	if name := prestate.Field(pre.Data, "preinstalled_name", ""); name != "" {
		return name + " requires prior provisioning"
	}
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

// Rollback removes the package when it was absent at capture time.
func (h *Handler) Rollback(ctx context.Context, transport api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	if pre == nil || pre.Data == nil {
		return nil, errors.New("apt_present: rollback called with nil pre-state")
	}
	if _, restricted := pre.Data["preinstalled_name"]; restricted {
		return &api.RollbackResult{
			Success: true, Detail: mechanism + ": no installation permitted", ExecutedAt: time.Now().UTC(),
		}, nil
	}
	name, _ := pre.Data["name"].(string)
	if name == "" {
		return nil, errors.New("apt_present: pre-state missing 'name'")
	}
	if pkgInstalled, _ := pre.Data["pkg_installed"].(bool); pkgInstalled {
		return &api.RollbackResult{
			Success:    true,
			Detail:     fmt.Sprintf("apt_present: no-op rollback for %s (was installed at capture)", name),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	// The package was absent at capture: remove exactly what the install
	// added, the package and every package it pulled in, and nothing that
	// was installed before.
	plan, before, reason := pkgstate.InstallPlanOf(false, pre.Data)
	if reason != "" {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("apt_present: rollback of %s not attempted: %s", name, reason),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	removed, failure, err := pkgstate.UndoInstall(ctx, transport, false, plan, before)
	if err != nil {
		return nil, fmt.Errorf("apt_present: %w", err)
	}
	if failure != "" {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("apt_present: rollback of %s failed: %s", name, failure),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	return &api.RollbackResult{
		Success:    true,
		Detail:     fmt.Sprintf("apt_present: %s was absent at capture; %s", name, pkgstate.RemovedDetail(removed)),
		ExecutedAt: time.Now().UTC(),
	}, nil
}

func shellEscape(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// DeadmanRollback supplies the deadman's rollback script: Rollback reads
// the package database before it removes anything, which a script that runs
// without Kensa cannot do (see pkgstate.UndoInstallScript).
func (h *Handler) DeadmanRollback(ctx context.Context, transport api.Transport, pre *api.PreState) error {
	if pre == nil || pre.Data == nil {
		return errors.New("apt_present: deadman rollback called with nil pre-state")
	}
	return pkgstate.DeadmanUndoInstall(ctx, transport, false, pre.Data)
}

var _ handler.DeadmanRollbacker = (*Handler)(nil)
