// Package packageabsent implements the package_absent handler:
// ensure an RPM package is removed via dnf. Rollback reinstalls the exact
// version present at capture time. Apply refuses before removing anything
// when that version could not be installed again or other installed
// packages depend on the package.
// Spec: specs/handlers/package_absent.spec.yaml.
package packageabsent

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
const mechanism = "package_absent"

// Params is the decoded parameter struct for package_absent.
type Params struct {
	// Name is the RPM package name (e.g. "telnet", "rsh"). Required.
	Name string
}

// errMissingName is returned when params lacks the required name.
var errMissingName = errors.New("package_absent: params missing required 'name'")

// decodeParams converts api.Params into the typed Params struct.
func decodeParams(p api.Params) (*Params, error) {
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
	return &Params{Name: name}, nil
}

// Handler implements the package_absent mechanism.
type Handler struct{}

// New returns a fresh Handler.
func New() *Handler { return &Handler{} }

// Name returns the mechanism identifier "package_absent".
func (h *Handler) Name() string { return mechanism }

// Capturable reports true.
func (h *Handler) Capturable() bool { return true }

// removeCmd is the removal Apply runs. clean_requirements_on_remove is off
// so dnf removes only the package and not the dependencies it alone
// needed, which the rollback would not reinstall.
const removeCmd = "dnf remove -y --setopt=clean_requirements_on_remove=False %s"

// Apply removes the package with dnf remove. Idempotent: dnf remove of an
// already-absent package exits 0 with no change. When the capture recorded
// the package installed, Apply first asks the host whether the rollback
// could restore it and refuses, before any change, when it could not: an
// installed package depends on it, or the captured version is not
// available from the configured repositories, or their metadata cannot be
// read.
func (h *Handler) Apply(ctx context.Context, transport api.Transport, params api.Params, pre *api.PreState) (*api.StepResult, error) {
	p, err := decodeParams(params)
	if err != nil {
		return nil, err
	}
	if err := refuseUnrestorable(ctx, transport, p.Name, pre); err != nil {
		return nil, err
	}
	cmd := fmt.Sprintf(removeCmd, shellEscape(p.Name))
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("package_absent: apply transport error: %w", err)
	}
	if !res.OK() {
		return &api.StepResult{
			Success: false,
			Detail:  fmt.Sprintf("package_absent: dnf remove failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
		}, nil
	}
	return &api.StepResult{
		Success: true,
		Detail:  fmt.Sprintf("package_absent: %s removed", p.Name),
	}, nil
}

// Capture records pkg_installed and prior_version from the rpm database.
// A not-installed package is a valid capture result (pkg_installed=false,
// rollback is a no-op).
// A name that is not a plain package name (a wildcard, path, option or
// versioned expression), a name that only another installed package
// provides, or an rpm answer that is not definite, returns
// api.ErrCaptureIncomplete; see package pkgstate.
func (h *Handler) Capture(ctx context.Context, transport api.Transport, params api.Params) (*api.PreState, error) {
	p, err := decodeParams(params)
	if err != nil {
		return nil, err
	}
	cmd, err := pkgstate.RPMQuery(p.Name)
	if err != nil {
		return nil, fmt.Errorf("package_absent: %w", err)
	}
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("package_absent: capture transport error: %w", err)
	}
	st, err := pkgstate.ParseRPM(p.Name, res)
	if err != nil {
		return nil, fmt.Errorf("package_absent: %w", err)
	}
	installed, version := st.Installed, st.Version
	data := map[string]interface{}{
		"name":          p.Name,
		"pkg_installed": installed,
		"prior_version": version,
	}
	if installed {
		if err := pkgstate.CaptureRemoval(ctx, transport, true, p.Name, version, data); err != nil {
			return nil, fmt.Errorf("package_absent: %w", err)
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
	if err := pkgstate.RefuseUnplannedReinstall(ctx, transport, true, pre.Data); err != nil {
		return handler.RefuseUnrestorable(fmt.Sprintf("package_absent: %s: %v", name, err))
	}
	nevra, _ := pre.Data["prior_version"].(string)
	cmd, err := pkgstate.RPMRemovalCheck(name, nevra)
	if err != nil {
		return handler.RefuseUnrestorable(fmt.Sprintf("package_absent: %s: %v", name, err))
	}
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return fmt.Errorf("package_absent: removal check transport error: %w", err)
	}
	if reason := pkgstate.ParseRPMRemovalCheck(nevra, res); reason != "" {
		return handler.RefuseUnrestorable(fmt.Sprintf("package_absent: %s: %s", name, reason))
	}
	cfg, err := pkgstate.RPMConfigCheck(strings.Fields(nevra))
	if err != nil {
		return handler.RefuseUnrestorable(fmt.Sprintf("package_absent: %s: %v", name, err))
	}
	res, err = transport.Run(ctx, cfg)
	if err != nil {
		return fmt.Errorf("package_absent: configuration check transport error: %w", err)
	}
	if reason := pkgstate.ParseRPMConfigCheck(res); reason != "" {
		return handler.RefuseUnrestorable(fmt.Sprintf("package_absent: %s: %s", name, reason))
	}
	return nil
}

// Rollback reinstalls the exact version recorded at capture time
// (prior_version, NAME-VERSION-RELEASE.ARCH), per spec C-03. When
// pkg_installed=false, rollback is a no-op. A capture with no recorded
// version is not reinstalled: it fails, since no version can be named.
func (h *Handler) Rollback(ctx context.Context, transport api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	if pre == nil || pre.Data == nil {
		return nil, errors.New("package_absent: rollback called with nil pre-state")
	}
	name, _ := pre.Data["name"].(string)
	if name == "" {
		return nil, errors.New("package_absent: pre-state missing 'name'")
	}
	pkgInstalled, _ := pre.Data["pkg_installed"].(bool)

	if !pkgInstalled {
		return &api.RollbackResult{
			Success:    true,
			Detail:     fmt.Sprintf("package_absent: no-op rollback for %s (was absent at capture)", name),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}

	nevras := strings.Fields(prestate.Field(pre.Data, "prior_version", ""))
	if len(nevras) == 0 {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("package_absent: rollback cannot reinstall %s: the capture recorded no version", name),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	quoted := make([]string, len(nevras))
	for i, v := range nevras {
		quoted[i] = shellEscape(v)
	}
	cmd := "dnf install -y --setopt=install_weak_deps=False " + strings.Join(quoted, " ")
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("package_absent: rollback transport error: %w", err)
	}
	if !res.OK() {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("package_absent: rollback reinstall failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	return pkgstate.ReinstalledResult(ctx, transport, fmt.Sprintf("package_absent: reinstalled %s (was present at capture)", strings.Join(nevras, ", ")), pre.Data), nil
}

// shellEscape wraps s in single quotes for safe shell inclusion.
func shellEscape(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
