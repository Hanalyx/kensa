// Package packagepresent implements the package_present handler:
// ensure an RPM package is installed via dnf. Rollback removes the
// package only when it was absent at capture time.
// Spec: specs/handlers/package_present.spec.yaml.
package packagepresent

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

// mechanism is the canonical handler name.
const mechanism = "package_present"

// Params is the decoded parameter struct for package_present.
type Params struct {
	// Name is the RPM package name (e.g. "aide", "auditd"). Required.
	Name         string
	Preinstalled bool
}

// errMissingName is returned when params lacks the required name.
var errMissingName = errors.New("package_present: params missing required 'name'")

// decodeParams converts api.Params into the typed Params struct.
func decodeParams(p api.Params) (*Params, error) {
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
	return &Params{Name: name, Preinstalled: restricted}, nil
}

// Handler implements the package_present mechanism.
type Handler struct{}

// New returns a fresh Handler.
func New() *Handler { return &Handler{} }

// Name returns the mechanism identifier "package_present".
func (h *Handler) Name() string { return mechanism }

// Capturable reports true.
func (h *Handler) Capturable() bool { return true }

// Apply installs the package with `dnf install -y`. Idempotent: dnf
// install of an already-installed package exits 0 with no change.
func (h *Handler) Apply(ctx context.Context, transport api.Transport, params api.Params, pre *api.PreState) (*api.StepResult, error) {
	p, err := decodeParams(params)
	if err != nil {
		return nil, err
	}
	if p.Preinstalled {
		return nil, fmt.Errorf("package_present: %s must be preinstalled because installation can leave dependencies and configuration behind: %w", p.Name, api.ErrRefused)
	}
	// A capture with the package absent carries the install plan: refuse
	// before any change when there is none, or when the package database
	// is no longer the captured one, since a rollback could not tell what
	// the install added.
	plan, before, planned := pkgstate.Plan(nil), pkgstate.Set{}, false
	if pre != nil && pre.Data != nil {
		if installed, _ := pre.Data["pkg_installed"].(bool); !installed {
			var reason string
			if plan, before, reason = pkgstate.InstallPlanOf(true, pre.Data); reason != "" {
				return nil, handler.RefuseUnrestorable(fmt.Sprintf("package_present: %s: %s", p.Name, reason))
			}
			planned = true
			diff, err := pkgstate.CheckUnchanged(ctx, transport, true, before)
			if err != nil {
				return nil, fmt.Errorf("package_present: the package list before the install could not be read: %w", err)
			}
			if diff != "" {
				return nil, handler.RefuseUnrestorable(fmt.Sprintf("package_present: %s: the package database changed since capture (%s)", p.Name, diff))
			}
		}
	}
	cmd := fmt.Sprintf("dnf install -y %s", shellEscape(p.Name))
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("package_present: apply transport error: %w", err)
	}
	if !res.OK() {
		return &api.StepResult{
			Success: false,
			Detail:  fmt.Sprintf("package_present: dnf install failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
		}, nil
	}
	if planned {
		diff, err := pkgstate.CheckInstalled(ctx, transport, true, plan, before)
		if err != nil {
			return nil, fmt.Errorf("package_present: the package list after the install could not be read: %w", err)
		}
		if diff != "" {
			return &api.StepResult{
				Success: false,
				Detail:  fmt.Sprintf("package_present: the install of %s did not match its plan: %s", p.Name, diff),
			}, nil
		}
		return &api.StepResult{
			Success: true,
			Detail:  fmt.Sprintf("package_present: %s installed with %d package(s) as planned: %s", p.Name, len(plan), strings.Join(plan, ", ")),
		}, nil
	}
	return &api.StepResult{
		Success: true,
		Detail:  fmt.Sprintf("package_present: %s installed", p.Name),
	}, nil
}

// Capture records pkg_installed and prior_version from the rpm database.
// A not-installed package is a valid capture result (pkg_installed=false).
// A name that is not a plain package name (a wildcard, path, option or
// versioned expression), a name that only another installed package
// provides, or an rpm answer that is not definite, returns
// api.ErrCaptureIncomplete; see package pkgstate.
func (h *Handler) Capture(ctx context.Context, transport api.Transport, params api.Params) (*api.PreState, error) {
	p, err := decodeParams(params)
	if err != nil {
		return nil, err
	}
	// Older recovery code requires name before removal. Omit that target
	// and all package state because restricted Apply cannot mutate the host.
	if p.Preinstalled {
		return &api.PreState{
			Mechanism: mechanism, Capturable: true, CapturedAt: time.Now().UTC(),
			Data: map[string]any{"preinstalled_name": p.Name},
		}, nil
	}

	cmd, err := pkgstate.RPMQuery(p.Name)
	if err != nil {
		return nil, fmt.Errorf("package_present: %w", err)
	}
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("package_present: capture transport error: %w", err)
	}
	st, err := pkgstate.ParseRPM(p.Name, res)
	if err != nil {
		return nil, fmt.Errorf("package_present: %w", err)
	}

	data := map[string]interface{}{
		"name":          p.Name,
		"pkg_installed": st.Installed,
		"prior_version": st.Version,
	}
	if !st.Installed {
		if err := pkgstate.CaptureInstall(ctx, transport, true, p.Name, data); err != nil {
			return nil, fmt.Errorf("package_present: %w", err)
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

// Rollback removes the package when it was absent at capture time
// per spec C-03. When pkg_installed=true, the package was already
// present; rollback is a no-op.
func (h *Handler) Rollback(ctx context.Context, transport api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	if pre == nil || pre.Data == nil {
		return nil, errors.New("package_present: rollback called with nil pre-state")
	}
	if _, restricted := pre.Data["preinstalled_name"]; restricted {
		return &api.RollbackResult{
			Success: true, Detail: mechanism + ": no installation permitted", ExecutedAt: time.Now().UTC(),
		}, nil
	}
	name, _ := pre.Data["name"].(string)
	if name == "" {
		return nil, errors.New("package_present: pre-state missing 'name'")
	}
	pkgInstalled, _ := pre.Data["pkg_installed"].(bool)

	if pkgInstalled {
		return &api.RollbackResult{
			Success:    true,
			Detail:     fmt.Sprintf("package_present: no-op rollback for %s (was installed at capture)", name),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}

	// The package was absent at capture: remove exactly what the install
	// added, the package and every package it pulled in, and nothing that
	// was installed before.
	plan, before, reason := pkgstate.InstallPlanOf(true, pre.Data)
	if reason != "" {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("package_present: rollback of %s not attempted: %s", name, reason),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	removed, failure, err := pkgstate.UndoInstall(ctx, transport, true, plan, before)
	if err != nil {
		return nil, fmt.Errorf("package_present: %w", err)
	}
	if failure != "" {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("package_present: rollback of %s failed: %s", name, failure),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	return &api.RollbackResult{
		Success:    true,
		Detail:     fmt.Sprintf("package_present: %s was absent at capture; %s", name, pkgstate.RemovedDetail(removed)),
		ExecutedAt: time.Now().UTC(),
	}, nil
}

// shellEscape wraps s in single quotes for safe shell inclusion.
func shellEscape(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// DeadmanRollback supplies the deadman's rollback script: Rollback reads
// the package database before it removes anything, which a script that runs
// without Kensa cannot do (see pkgstate.UndoInstallScript).
func (h *Handler) DeadmanRollback(ctx context.Context, transport api.Transport, pre *api.PreState) error {
	if pre == nil || pre.Data == nil {
		return errors.New("package_present: deadman rollback called with nil pre-state")
	}
	return pkgstate.DeadmanUndoInstall(ctx, transport, true, pre.Data)
}

var _ handler.DeadmanRollbacker = (*Handler)(nil)
