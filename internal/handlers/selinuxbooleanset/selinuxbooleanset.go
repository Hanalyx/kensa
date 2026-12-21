// Package selinuxbooleanset implements the selinux_boolean_set handler:
// set an SELinux boolean persistently via setsebool -P.
// Spec: specs/handlers/selinux_boolean_set.spec.yaml.
package selinuxbooleanset

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/prestate"
	"github.com/Hanalyx/kensa/internal/restoration"
)

// mechanism is the canonical handler name.
const mechanism = "selinux_boolean_set"

const (
	localCustomizationCommand = "LC_ALL=C semanage boolean -l -C -n"
	maxCustomizationOutput    = 1 << 20
)

// seobjectPythonPaths is an ordered trust boundary, not a PATH search.
// Enterprise Linux 9/10 ship /usr/bin/python3; stock EL8 exposes its system
// SELinux bindings through platform-python instead.
var seobjectPythonPaths = [...]string{
	"/usr/bin/python3",
	"/usr/libexec/platform-python",
}

var localCustomizationLine = regexp.MustCompile(
	`^(\S+)[[:space:]]+\([[:space:]]*(on|off)[[:space:]]*,[[:space:]]*(on|off)[[:space:]]*\)([[:space:]]|$)`,
)

// Params is the decoded parameter struct for the selinux_boolean_set
// mechanism.
type Params struct {
	// Boolean is the SELinux boolean name
	// (e.g. "httpd_can_network_connect"). Required.
	Boolean string
	// Value is the desired state: "on" or "off". Required.
	Value string
}

var (
	errMissingBoolean = errors.New("selinux_boolean_set: params missing required 'boolean'")
	errMissingValue   = errors.New("selinux_boolean_set: params missing required 'value'")
	errInvalidValue   = errors.New("selinux_boolean_set: 'value' must be 'on' or 'off'")
)

// decodeParams converts api.Params into the typed Params struct.
func decodeParams(p api.Params) (*Params, error) {
	if p == nil {
		return nil, errMissingBoolean
	}
	boolRaw, ok := p["boolean"]
	if !ok {
		return nil, errMissingBoolean
	}
	boolean, ok := boolRaw.(string)
	if !ok || boolean == "" {
		return nil, errMissingBoolean
	}
	valRaw, ok := p["value"]
	if !ok {
		return nil, errMissingValue
	}
	value, ok := valRaw.(string)
	if !ok {
		return nil, errMissingValue
	}
	if value != "on" && value != "off" {
		return nil, fmt.Errorf("%w: got %q", errInvalidValue, value)
	}
	return &Params{Boolean: boolean, Value: value}, nil
}

// Handler implements the selinux_boolean_set mechanism.
type Handler struct{}

// New returns a fresh Handler.
func New() *Handler { return &Handler{} }

// Name returns the mechanism identifier "selinux_boolean_set".
func (h *Handler) Name() string { return mechanism }

// Capturable reports true.
func (h *Handler) Capturable() bool { return true }

// Apply sets the SELinux boolean persistently via `setsebool -P`.
// Idempotent per spec C-01: setsebool -P with the same value is a no-op.
func (h *Handler) Apply(ctx context.Context, transport api.Transport, params api.Params, _ *api.PreState) (*api.StepResult, error) {
	p, err := decodeParams(params)
	if err != nil {
		return nil, err
	}
	cmd := fmt.Sprintf("setsebool -P %s %s", shellEscape(p.Boolean), p.Value)
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("selinux_boolean_set: apply transport error: %w", err)
	}
	if !res.OK() {
		return &api.StepResult{
			Success: false,
			Detail:  fmt.Sprintf("selinux_boolean_set: setsebool failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
		}, nil
	}
	return &api.StepResult{
		Success: true,
		Detail:  fmt.Sprintf("selinux_boolean_set: %s=%s", p.Boolean, p.Value),
	}, nil
}

// Capture records the current boolean value via `getsebool`.
// Returns ErrCaptureIncomplete when getsebool fails (SELinux disabled
// or boolean unknown) per spec C-02.
func (h *Handler) Capture(ctx context.Context, transport api.Transport, params api.Params) (*api.PreState, error) {
	p, err := decodeParams(params)
	if err != nil {
		return nil, err
	}
	// getsebool output: "<boolean> --> on" or "<boolean> --> off"
	cmd := fmt.Sprintf("getsebool %s", shellEscape(p.Boolean))
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("selinux_boolean_set: capture transport error: %w",
			errors.Join(api.ErrCaptureIncomplete, err))
	}
	if !res.OK() {
		return nil, fmt.Errorf("selinux_boolean_set: capture failed for %s: %w (stderr: %s)",
			p.Boolean, api.ErrCaptureIncomplete, strings.TrimSpace(res.Stderr))
	}
	value, parseErr := parseGetsebool(res.Stdout, p.Boolean)
	if parseErr != nil {
		return nil, fmt.Errorf("selinux_boolean_set: capture parse failed for %s: %w",
			p.Boolean, errors.Join(api.ErrCaptureIncomplete, parseErr))
	}

	customized, localValue, err := readLocalCustomization(ctx, transport, p.Boolean)
	if err != nil {
		return nil, fmt.Errorf("selinux_boolean_set: capture local customization for %s: %w",
			p.Boolean, errors.Join(api.ErrCaptureIncomplete, err))
	}
	seobjectPython := ""
	if !customized {
		seobjectPython, err = selectSeobjectPython(ctx, transport)
		if err != nil {
			return nil, fmt.Errorf("selinux_boolean_set: capture local-delete capability: %w",
				errors.Join(api.ErrCaptureIncomplete, err))
		}
	}
	return &api.PreState{
		Mechanism:  mechanism,
		Capturable: true,
		CapturedAt: time.Now().UTC(),
		Data: map[string]interface{}{
			"boolean":                p.Boolean,
			"prior_value":            value,
			"prior_local_customized": customized,
			"prior_local_value":      localValue,
			"applied_value":          p.Value,
			"seobject_python":        seobjectPython,
		},
	}, nil
}

func selectSeobjectPython(ctx context.Context, transport api.Transport) (string, error) {
	var failures []string
	for _, path := range seobjectPythonPaths {
		res, err := transport.Run(ctx, seobjectProbeCommand(path))
		if err != nil {
			return "", fmt.Errorf("probe %s transport error: %w", path, err)
		}
		if res.OK() {
			return path, nil
		}
		failures = append(failures, fmt.Sprintf("%s exit %d: %s", path, res.ExitCode, boundedDetail(res.Stderr)))
	}
	return "", fmt.Errorf("no trusted SELinux Python binding (%s)", strings.Join(failures, "; "))
}

func seobjectProbeCommand(path string) string {
	// Construct the same record API rollback needs and perform a read-only
	// local-customization query. Import success alone does not prove that a
	// platform's binding exposes the target-delete contract.
	const script = `import seobject,sys; r=seobject.booleanRecords(); g=getattr(r,"get_all",None); d=getattr(r,"delete",None); sys.exit(0 if callable(g) and callable(d) and isinstance(g(True),dict) else 1)`
	return "LC_ALL=C " + shellEscape(path) + " -I -c " + shellEscape(script)
}

func boundedDetail(s string) string {
	const limit = 512
	s = strings.TrimSpace(s)
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "..."
}

// DescribePreState renders the boolean and its prior value.
func (h *Handler) DescribePreState(pre *api.PreState) string {
	name := prestate.Field(pre.Data, "boolean", "SELinux boolean")
	value := prestate.Field(pre.Data, "prior_value", "")
	if value == "" {
		return name + ", prior value not captured"
	}
	return name + " " + value
}

// parseGetsebool parses `getsebool <name>` output: "name --> on/off".
func parseGetsebool(stdout, boolean string) (string, error) {
	line := strings.TrimSpace(stdout)
	// Expected format: "<boolean> --> on" or "<boolean> --> off"
	parts := strings.Fields(line)
	if len(parts) != 3 || parts[0] != boolean || parts[1] != "-->" {
		return "", fmt.Errorf("unexpected getsebool output: %q", line)
	}
	value := parts[len(parts)-1]
	if value != "on" && value != "off" {
		return "", fmt.Errorf("unexpected getsebool value %q (want on/off)", value)
	}
	return value, nil
}

func readLocalCustomization(ctx context.Context, transport api.Transport, boolean string) (bool, string, error) {
	res, err := transport.Run(ctx, localCustomizationCommand)
	if err != nil {
		return false, "", fmt.Errorf("transport error: %w", err)
	}
	if !res.OK() {
		return false, "", fmt.Errorf("list failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return parseLocalCustomization(res.Stdout, boolean)
}

func parseLocalCustomization(stdout, boolean string) (bool, string, error) {
	if len(stdout) > maxCustomizationOutput {
		return false, "", fmt.Errorf("list output is %d bytes, limit is %d", len(stdout), maxCustomizationOutput)
	}
	found := false
	value := ""
	for _, line := range strings.Split(stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != boolean {
			continue
		}
		if found {
			return false, "", fmt.Errorf("duplicate local customization for %s", boolean)
		}
		match := localCustomizationLine.FindStringSubmatch(line)
		if match == nil || match[1] != boolean {
			return false, "", fmt.Errorf("malformed local customization for %s", boolean)
		}
		found = true
		// semanage's tuple is (State, Default). For a local listing,
		// booleanRecords.list renders active as State and the local
		// semanage_bool value as Default, so the second tuple value is the
		// persistent local customization we must restore.
		value = match[3]
	}
	return found, value, nil
}

// Rollback restores the prior boolean value with `setsebool -P`.
func (h *Handler) Rollback(ctx context.Context, transport api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	if pre == nil || pre.Data == nil {
		return nil, errors.New("selinux_boolean_set: rollback called with nil pre-state")
	}
	boolean, _ := pre.Data["boolean"].(string)
	priorValue, _ := pre.Data["prior_value"].(string)
	if boolean == "" {
		return nil, errors.New("selinux_boolean_set: pre-state missing 'boolean'")
	}
	if priorValue != "on" && priorValue != "off" {
		return nil, fmt.Errorf("selinux_boolean_set: pre-state 'prior_value' is %q, want on/off", priorValue)
	}
	priorCustomized, ok := pre.Data["prior_local_customized"].(bool)
	if !ok {
		return nil, errors.New("selinux_boolean_set: pre-state missing boolean 'prior_local_customized'")
	}
	priorLocalValue, ok := pre.Data["prior_local_value"].(string)
	if !ok || (priorCustomized && priorLocalValue != "on" && priorLocalValue != "off") ||
		(!priorCustomized && priorLocalValue != "") {
		return nil, fmt.Errorf("selinux_boolean_set: pre-state 'prior_local_value' is %q, inconsistent with customized=%t",
			priorLocalValue, priorCustomized)
	}
	appliedValue, _ := pre.Data["applied_value"].(string)
	if appliedValue != "on" && appliedValue != "off" {
		return nil, fmt.Errorf("selinux_boolean_set: pre-state 'applied_value' is %q, want on/off", appliedValue)
	}
	seobjectPython, ok := pre.Data["seobject_python"].(string)
	if !ok || (priorCustomized && seobjectPython != "") || (!priorCustomized && !trustedSeobjectPython(seobjectPython)) {
		return nil, fmt.Errorf("selinux_boolean_set: pre-state 'seobject_python' is %q, inconsistent or untrusted", seobjectPython)
	}

	currentCustomized, currentLocalValue, inspectErr := readLocalCustomization(ctx, transport, boolean)
	if inspectErr != nil {
		return rollbackFailure("cannot read current local customization: "+inspectErr.Error(), false), nil
	}
	if currentCustomized {
		allowed := currentLocalValue == appliedValue || (priorCustomized && currentLocalValue == priorLocalValue)
		if !allowed {
			return rollbackFailure(fmt.Sprintf("local customization changed since apply: got %s", currentLocalValue), false), nil
		}
	} else if priorCustomized {
		return rollbackFailure("local customization changed since apply: expected target record", false), nil
	}

	currentRuntime, runtimeErr := readRuntimeValue(ctx, transport, boolean)
	if runtimeErr != nil {
		return rollbackFailure("cannot read current runtime value: "+runtimeErr.Error(), false), nil
	}
	localRestored := currentCustomized == priorCustomized && currentLocalValue == priorLocalValue
	runtimeRestored := currentRuntime == priorValue
	if localRestored && runtimeRestored {
		return rollbackSuccess(boolean, priorValue), nil
	}

	persistentRestored := localRestored
	persistentMutated := false
	if priorCustomized {
		if !localRestored {
			res, err := transport.Run(ctx, fmt.Sprintf("setsebool -P %s %s", shellEscape(boolean), priorLocalValue))
			if err != nil {
				return nil, fmt.Errorf("selinux_boolean_set: rollback persistent transport error: %w", err)
			}
			if !res.OK() {
				return rollbackFailure(fmt.Sprintf("persistent restore failed (exit %d): %s", res.ExitCode,
					strings.TrimSpace(res.Stderr)), false), nil
			}
			persistentMutated = true
		}
	} else if currentCustomized {
		res, err := transport.Run(ctx, deleteLocalCustomizationCommand(seobjectPython, boolean, appliedValue))
		if err != nil {
			return nil, fmt.Errorf("selinux_boolean_set: rollback local-delete transport error: %w", err)
		}
		if !res.OK() {
			return rollbackFailure(fmt.Sprintf("local customization removal failed (exit %d): %s", res.ExitCode,
				strings.TrimSpace(res.Stderr)), false), nil
		}
		persistentMutated = true
	}

	if persistentMutated {
		// Exit zero is not proof that setsebool/libsemanage changed the local
		// policy store. Confirm the persistent axis before changing runtime or
		// classifying any later runtime failure as RunningStateOnly.
		gotCustomized, gotLocalValue, verifyErr := readLocalCustomization(ctx, transport, boolean)
		if verifyErr != nil {
			return rollbackFailure("persistent local customization could not be read back: "+verifyErr.Error(), false), nil
		}
		if gotCustomized != priorCustomized || gotLocalValue != priorLocalValue {
			return rollbackFailure(fmt.Sprintf("persistent local customization not restored: present=%t value=%q, want present=%t value=%q",
				gotCustomized, gotLocalValue, priorCustomized, priorLocalValue), false), nil
		}
		persistentRestored = true
		// Both persistent operations may load/reset active policy. Always
		// restore the independently captured runtime value after confirmation.
		runtimeRestored = false
	}

	if !runtimeRestored {
		res, err := transport.Run(ctx, fmt.Sprintf("setsebool %s %s", shellEscape(boolean), priorValue))
		if err != nil {
			return runtimeRestoreFailure(ctx, fmt.Sprintf("transport error: %v", err), persistentRestored), nil
		}
		if !res.OK() {
			return runtimeRestoreFailure(ctx, fmt.Sprintf("exit %d: %s", res.ExitCode,
				strings.TrimSpace(res.Stderr)), persistentRestored), nil
		}
	}

	// Both commands can report success without proving the two logical axes.
	// Read them back independently so recovery evidence does not claim an exact
	// restore from exit status alone.
	gotCustomized, gotLocalValue, verifyLocalErr := readLocalCustomization(ctx, transport, boolean)
	if verifyLocalErr != nil {
		return rollbackFailure("local customization restored but could not be read back: "+verifyLocalErr.Error(), false), nil
	}
	if gotCustomized != priorCustomized || gotLocalValue != priorLocalValue {
		return rollbackFailure(fmt.Sprintf("local customization not restored: present=%t value=%q, want present=%t value=%q",
			gotCustomized, gotLocalValue, priorCustomized, priorLocalValue), false), nil
	}
	gotRuntime, verifyRuntimeErr := readRuntimeValue(ctx, transport, boolean)
	if verifyRuntimeErr != nil {
		return runtimeRestoreFailure(ctx, "value could not be read back: "+verifyRuntimeErr.Error(), true), nil
	}
	if gotRuntime != priorValue {
		return runtimeRestoreFailure(ctx, fmt.Sprintf("read back %q, want %q", gotRuntime, priorValue), true), nil
	}
	return rollbackSuccess(boolean, priorValue), nil
}

func readRuntimeValue(ctx context.Context, transport api.Transport, boolean string) (string, error) {
	res, err := transport.Run(ctx, fmt.Sprintf("getsebool %s", shellEscape(boolean)))
	if err != nil {
		return "", fmt.Errorf("transport error: %w", err)
	}
	if !res.OK() {
		return "", fmt.Errorf("getsebool failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return parseGetsebool(res.Stdout, boolean)
}

func trustedSeobjectPython(path string) bool {
	for _, allowed := range seobjectPythonPaths {
		if path == allowed {
			return true
		}
	}
	return false
}

func deleteLocalCustomizationCommand(python, boolean, expectedValue string) string {
	const script = `import seobject,sys
r=seobject.booleanRecords()
v=r.get_all(True).get(sys.argv[1])
want=1 if sys.argv[2] == "on" else 0
if v is None or v[0] != want:
    raise SystemExit("SELinux boolean local customization changed before delete")
r.delete(sys.argv[1])`
	return "LC_ALL=C " + shellEscape(python) + " -I -c " + shellEscape(script) + " " + shellEscape(boolean) + " " + shellEscape(expectedValue)
}

func runtimeRestoreFailure(ctx context.Context, detail string, persistentRestored bool) *api.RollbackResult {
	if !persistentRestored {
		return rollbackFailure("runtime restore failed before persistent state was confirmed: "+detail, false)
	}
	restoration.RunningStateOnly(ctx)
	return rollbackFailure("persistent local customization restored but runtime restore failed: "+detail, true)
}

func rollbackFailure(detail string, partial bool) *api.RollbackResult {
	return &api.RollbackResult{
		Success:        false,
		Detail:         "selinux_boolean_set: rollback failed: " + detail,
		PartialRestore: partial,
		ExecutedAt:     time.Now().UTC(),
	}
}

func rollbackSuccess(boolean, priorValue string) *api.RollbackResult {
	return &api.RollbackResult{
		Success:    true,
		Detail:     fmt.Sprintf("selinux_boolean_set: restored %s=%s and its local customization", boolean, priorValue),
		ExecutedAt: time.Now().UTC(),
	}
}

// shellEscape wraps s in single quotes for safe shell inclusion.
func shellEscape(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
