// Package pammoduleconfigure implements the pam_module_configure
// handler: add or replace a PAM module line in a PAM service file
// (/etc/pam.d/<service>). Capture records the prior file content for
// exact rollback. PAM changes can affect authentication; this handler
// is flagged for control-channel review before production use.
// Spec: specs/handlers/pam_module_configure.spec.yaml.
package pammoduleconfigure

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/pathguard"
	"github.com/Hanalyx/kensa/internal/prestate"
	"github.com/Hanalyx/kensa/internal/shellcapture"
	"github.com/Hanalyx/kensa/internal/valueguard"
)

// mechanism is the canonical handler name.
const mechanism = "pam_module_configure"

// Params is the decoded parameter struct for pam_module_configure.
type Params struct {
	// Service is the PAM service name (e.g. "sshd", "system-auth").
	// The file /etc/pam.d/<service> is edited. Required.
	Service string
	// ModuleType is the PAM type: "auth", "account", "password",
	// "session". Required.
	ModuleType string
	// Control is the PAM control flag: "required", "requisite",
	// "sufficient", "optional", "[key=value...]". Required.
	Control string
	// Module is the PAM module path
	// (e.g. "pam_faillock.so"). Required.
	Module string
	// Options is the optional arguments string
	// (e.g. "preauth silent deny=5"). Optional.
	Options string
}

var (
	errMissingService    = errors.New("pam_module_configure: params missing required 'service'")
	errMissingModuleType = errors.New("pam_module_configure: params missing required 'type'")
	errMissingControl    = errors.New("pam_module_configure: params missing required 'control'")
	errMissingModule     = errors.New("pam_module_configure: params missing required 'module'")
)

// decodeParams converts api.Params into the typed Params struct.
//
// Input parameter keys follow the mechanism param contract
// (internal/mechanism): "service", "module", "type", "control" (required)
// and "args" (optional).
// The internal Params field names and pre.Data map keys are left unchanged
// so the capture/rollback round-trip stays byte-identical.
func decodeParams(p api.Params) (*Params, error) {
	if p == nil {
		return nil, errMissingService
	}
	service, _ := p["service"].(string)
	if service == "" {
		return nil, errMissingService
	}
	modType, _ := p["type"].(string)
	if modType == "" {
		return nil, errMissingModuleType
	}
	control, _ := p["control"].(string)
	if control == "" {
		return nil, errMissingControl
	}
	module, _ := p["module"].(string)
	if module == "" {
		return nil, errMissingModule
	}
	options, _ := p["args"].(string)
	// service/type/control/module/args are spliced into a PAM directive line
	// written to /etc/pam.d/<service> (sed/echo); a newline in any injects an
	// extra PAM directive into the auth stack (the same class as
	// pam_module_arg).
	if err := valueguard.NoControlCharsIn(map[string]string{
		"pam_module_configure service": service, "pam_module_configure type": modType,
		"pam_module_configure control": control, "pam_module_configure module": module,
		"pam_module_configure args": options,
	}); err != nil {
		return nil, err
	}
	return &Params{
		Service: service, ModuleType: modType,
		Control: control, Module: module, Options: options,
	}, nil
}

// pamPath returns the /etc/pam.d/ path for a service.
func pamPath(service string) string { return "/etc/pam.d/" + service }

// Handler implements the pam_module_configure mechanism.
type Handler struct{}

// New returns a fresh Handler.
func New() *Handler { return &Handler{} }

// Name returns the mechanism identifier "pam_module_configure".
func (h *Handler) Name() string { return mechanism }

// Capturable reports true.
func (h *Handler) Capturable() bool { return true }

// Apply adds or replaces the PAM module line. If a line for the same
// module_type+module already exists it is replaced; otherwise the line
// is appended after the last line of the same module_type block.
//
// Strategy: capture the whole file before apply; on apply rewrite the
// file atomically via a tmp file so the PAM daemon sees an atomic swap.
//
// Idempotent: replacing the same line with the same content is a no-op.
func (h *Handler) Apply(ctx context.Context, transport api.Transport, params api.Params, _ *api.PreState) (*api.StepResult, error) {
	p, err := decodeParams(params)
	if err != nil {
		return nil, err
	}
	path := pamPath(p.Service)
	pamLine := buildPAMLine(p)

	// Use sed to replace an existing module_type+module line, or append.
	pattern := fmt.Sprintf("^%s[[:space:]].*%s", sedEscape(p.ModuleType), sedEscape(p.Module))
	sedReplace := fmt.Sprintf("s|%s|%s|", pattern, sedEscape(pamLine))

	cmd := fmt.Sprintf(
		`if grep -qE %s %s 2>/dev/null; then `+
			`sed -i -E %s %s; `+
			`else echo %s >> %s; fi`,
		shellEscape(pattern),
		shellEscape(path),
		shellEscape(sedReplace),
		shellEscape(path),
		shellEscape(pamLine),
		shellEscape(path),
	)
	// sed -i replaces a symbolic link (authselect-managed files on RHEL 8, 9 and 10)
	// with a regular file and leaves the file it pointed to unedited.
	cmd = pathguard.Wrap(cmd, pathguard.Leaf(path), pathguard.IdentityKept(path))
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("pam_module_configure: apply transport error: %w", err)
	}
	if !res.OK() {
		return &api.StepResult{
			Success: false,
			Detail:  fmt.Sprintf("pam_module_configure: apply failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
		}, nil
	}
	return &api.StepResult{
		Success: true,
		Detail:  fmt.Sprintf("pam_module_configure: configured %s in %s", p.Module, path),
	}, nil
}

// buildPAMLine constructs the PAM line from the params.
func buildPAMLine(p *Params) string {
	line := p.ModuleType + "\t" + p.Control + "\t" + p.Module
	if p.Options != "" {
		line += " " + p.Options
	}
	return line
}

// Capture records the full prior content of the PAM service file.
// Returns ErrCaptureIncomplete if the file does not exist (required by spec).
func (h *Handler) Capture(ctx context.Context, transport api.Transport, params api.Params) (*api.PreState, error) {
	p, err := decodeParams(params)
	if err != nil {
		return nil, err
	}
	path := pamPath(p.Service)
	// PAM files must exist — a missing service file is a capture failure.
	// base64 (not cat): the transport trims stdout's trailing newline, which
	// dropped the PAM file's final \n and rewrote a security-critical
	// /etc/pam.d/* auth file one byte short on rollback (#247).
	res, err := transport.Run(ctx, pathguard.Wrap(fmt.Sprintf("base64 %s", shellEscape(path)), pathguard.Leaf(path), pathguard.IdentityKept(path)))
	if err != nil {
		return nil, fmt.Errorf("pam_module_configure: capture transport error: %w", err)
	}
	if !res.OK() {
		return nil, fmt.Errorf("pam_module_configure: capture failed for %s: %w (stderr: %s)",
			path, api.ErrCaptureIncomplete, strings.TrimSpace(res.Stderr))
	}
	priorContent, decErr := shellcapture.DecodeContent(res.Stdout)
	if decErr != nil {
		return nil, fmt.Errorf("pam_module_configure: capture decode failed for %s: %w", path, decErr)
	}
	return &api.PreState{
		Mechanism:  mechanism,
		Capturable: true,
		CapturedAt: time.Now().UTC(),
		Data: map[string]interface{}{
			"service":       p.Service,
			"path":          path,
			"prior_content": priorContent,
		},
	}, nil
}

// DescribePreState renders the captured PAM stack as one line. A PAM file's
// content is authentication policy: it is reported as a size and never
// rendered into a summary.
func (h *Handler) DescribePreState(pre *api.PreState) string {
	path := prestate.Field(pre.Data, "path", "PAM file")
	head := path
	if service := prestate.Field(pre.Data, "service", ""); service != "" {
		head = service + " stack " + path
	}
	return prestate.Join(head, prestate.Size(pre.Data, "prior_content"))
}

// Rollback restores the full prior PAM file content verbatim.
func (h *Handler) Rollback(ctx context.Context, transport api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	if pre == nil || pre.Data == nil {
		return nil, errors.New("pam_module_configure: rollback called with nil pre-state")
	}
	path, _ := pre.Data["path"].(string)
	priorContent, _ := pre.Data["prior_content"].(string)
	if path == "" {
		return nil, errors.New("pam_module_configure: pre-state missing 'path'")
	}

	cmd := pathguard.Wrap(fmt.Sprintf("printf '%%s' %s > %s", shellEscape(priorContent), shellEscape(path)), pathguard.Leaf(path))
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("pam_module_configure: rollback transport error: %w", err)
	}
	if !res.OK() {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("pam_module_configure: rollback failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	return &api.RollbackResult{
		Success:    true,
		Detail:     fmt.Sprintf("pam_module_configure: restored %s to prior content", path),
		ExecutedAt: time.Now().UTC(),
	}, nil
}

// sedEscape escapes special regex characters for POSIX ERE.
func sedEscape(s string) string {
	r := strings.NewReplacer(
		`\`, `\\`, `|`, `\|`, `.`, `\.`, `[`, `\[`, `]`, `\]`,
		`^`, `\^`, `$`, `\$`, `*`, `\*`, `+`, `\+`, `?`, `\?`,
		`(`, `\(`, `)`, `\)`,
	)
	return r.Replace(s)
}

// shellEscape wraps s in single quotes for safe shell inclusion.
func shellEscape(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
