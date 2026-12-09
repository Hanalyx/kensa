// Package sysctlset implements the sysctl_set handler: set a kernel
// parameter both at runtime and persistently (via a drop-in file under
// /etc/sysctl.d/). Spec: specs/handlers/sysctl_set.spec.yaml.
//
// Dual path: when the transport implements kernelio.SysctlTransport
// (agent mode on the target host) the handler applies the runtime value
// by writing /proc/sys directly and the persist drop-in via the atomic
// file primitives — no sysctl(8)/shell. Otherwise it falls back to the
// `sysctl -w` + shell file-write path. The two paths write a
// byte-identical drop-in file and record an identical PreState shape, so
// capture/rollback are path-agnostic. Because the kernel-IO primitives
// are syscalls (always available in agent mode), the type assertion
// alone selects the path — there is no "primitive absent" fallback.
package sysctlset

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/fsatomic"
	"github.com/Hanalyx/kensa/internal/agent/kernelio"
	"github.com/Hanalyx/kensa/internal/pathguard"
	"github.com/Hanalyx/kensa/internal/prestate"
	"github.com/Hanalyx/kensa/internal/restoration"
	"github.com/Hanalyx/kensa/internal/shellcapture"
	"github.com/Hanalyx/kensa/internal/valueguard"
)

// persistMode is the drop-in file mode (root-readable config).
const persistMode = 0o644

// persistContent renders the canonical drop-in body for a key/value, so
// the kernel-IO and shell paths write byte-identical files.
func persistContent(key, value string) string {
	return fmt.Sprintf("# Managed by Kensa.\n%s = %s\n", key, value)
}

// mechanism is the canonical handler name.
const mechanism = "sysctl_set"

// defaultPersistFile returns the default drop-in path for one sysctl key.
// Each key gets its OWN file so remediating several sysctl rules never
// clobbers a shared file (the whole-file writer would otherwise leave only
// the last key persisted — the rest set at runtime but lost on reboot) and
// rolling one rule back never disturbs another's persisted value. Because a
// file is owned by exactly one rule, capture/apply/rollback are byte-perfect
// and order-independent. 99-* keeps CIS-style highest precedence.
//
// The "_" after "kensa" is load-bearing: sysctl.d applies files in
// lexicographic order and the latest filename wins for a duplicate key. A host
// remediated by the prior handler has a legacy shared /etc/sysctl.d/99-kensa.conf
// this code never touches; "_" (0x5F) sorts AFTER "." (0x2E), so 99-kensa_<key>.conf
// is read after — and overrides — any stale key still in 99-kensa.conf,
// regardless of the key name.
func defaultPersistFile(key string) string {
	return "/etc/sysctl.d/99-kensa_" + sanitizeKeyForFilename(key) + ".conf"
}

// sanitizeKeyForFilename maps a sysctl key to a safe filename component. Real
// sysctl keys are [a-z0-9._] (dot-separated), so this is a defensive no-op for
// them; it only rewrites characters that could otherwise escape the path.
func sanitizeKeyForFilename(key string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '-':
			return r
		default:
			return '_'
		}
	}, key)
}

// Params is the decoded parameter struct for the sysctl_set
// mechanism.
type Params struct {
	// Key is the sysctl parameter name (e.g. "net.ipv4.ip_forward"). Required.
	Key string
	// Value is the desired runtime value as a string (sysctl values
	// are string-typed at the syscall layer). Required.
	Value string
	// PersistFile is the drop-in path. Defaults to a per-key file
	// /etc/sysctl.d/99-kensa-<key>.conf when empty (see defaultPersistFile).
	PersistFile string
}

// errMissingKey is returned when params lacks the required key.
var errMissingKey = errors.New("sysctl_set: params missing required 'key'")

// errMissingValue is returned when params lacks the required value.
var errMissingValue = errors.New("sysctl_set: params missing required 'value'")

// decodeParams converts api.Params into the typed Params struct.
func decodeParams(p api.Params) (*Params, error) {
	if p == nil {
		return nil, errMissingKey
	}
	keyRaw, ok := p["key"]
	if !ok {
		return nil, errMissingKey
	}
	key, ok := keyRaw.(string)
	if !ok || key == "" {
		return nil, errMissingKey
	}
	valRaw, ok := p["value"]
	if !ok {
		return nil, errMissingValue
	}
	val, ok := valRaw.(string)
	if !ok {
		return nil, fmt.Errorf("sysctl_set: 'value' must be a string, got %T", valRaw)
	}
	// Both key and value are written into a "key = value" line in the persist
	// drop-in; a newline in either injects extra sysctl directives.
	// Reject control characters at the boundary.
	if err := valueguard.NoControlCharsIn(map[string]string{
		"sysctl_set key": key, "sysctl_set value": val,
	}); err != nil {
		return nil, err
	}
	out := &Params{Key: key, Value: val, PersistFile: defaultPersistFile(key)}
	if v, ok := p["persist_file"]; ok {
		s, ok := v.(string)
		if !ok || s == "" {
			return nil, fmt.Errorf("sysctl_set: 'persist_file' must be a non-empty string, got %T", v)
		}
		out.PersistFile = s
	}
	return out, nil
}

// Handler implements the sysctl_set mechanism.
type Handler struct{}

// New returns a fresh Handler.
func New() *Handler { return &Handler{} }

// Name returns the mechanism identifier "sysctl_set".
func (h *Handler) Name() string { return mechanism }

// Capturable reports true.
func (h *Handler) Capturable() bool { return true }

// Apply sets the kernel parameter at runtime via `sysctl -w` and
// writes the persistent assignment to the drop-in file.
//
// Per handler-sysctl-set spec C-02 / AC-02, both operations are
// idempotent: sysctl -w with the same value is a no-op, and the
// drop-in writer overwrites the file with the canonical "key = value"
// form.
func (h *Handler) Apply(ctx context.Context, transport api.Transport, params api.Params, _ *api.PreState) (*api.StepResult, error) {
	p, err := decodeParams(params)
	if err != nil {
		return nil, err
	}
	if k, ok := transport.(kernelio.SysctlTransport); ok {
		return h.applyKernel(ctx, k, p)
	}
	return h.applyShell(ctx, transport, p)
}

// applyKernel sets the runtime value via a direct /proc/sys write and
// writes the persist drop-in atomically. Runtime first: if the kernel
// rejects the value the write errors and we abort before touching the
// persist file (handler-sysctl-set spec AC-06).
func (h *Handler) applyKernel(_ context.Context, k kernelio.SysctlTransport, p *Params) (*api.StepResult, error) {
	// The persist write publishes a new inode. Refuse first, before even the
	// runtime write, if the existing drop-in would lose hard links or extended
	// attributes that rollback cannot put back.
	if step := refuseIdentityLoss(p.PersistFile); step != nil {
		return step, nil
	}
	if err := k.WriteSysctl(p.Key, p.Value); err != nil {
		// A rejected value (kernel EINVAL) is a non-compliant outcome,
		// not a transport failure — surface it as a failed step, mirroring
		// the shell path's non-zero sysctl -w exit.
		return &api.StepResult{
			Success: false,
			Detail:  fmt.Sprintf("sysctl_set: runtime apply failed: %v", err),
		}, nil
	}
	if err := kernelio.WriteFile(context.Background(), k, p.PersistFile, persistMode, []byte(persistContent(p.Key, p.Value))); err != nil {
		return nil, fmt.Errorf("sysctl_set: persist write failed: %w", err)
	}
	return &api.StepResult{
		Success: true,
		Detail:  fmt.Sprintf("sysctl_set: %s=%s applied to runtime + %s (kernel-io)", p.Key, p.Value, p.PersistFile),
	}, nil
}

// applyShell sets the runtime value via `sysctl -w` and writes the
// persist drop-in via a shell redirect.
func (h *Handler) applyShell(ctx context.Context, transport api.Transport, p *Params) (*api.StepResult, error) {
	// Runtime first. If the kernel rejects the value, we abort before
	// touching the persist file (handler-sysctl-set spec AC-06).
	// The persist file's guard runs with the runtime write, so a link at the
	// drop-in is refused before the runtime value changes.
	runtimeCmd := pathguard.Wrap(fmt.Sprintf("sysctl -w %s=%s", shellEscape(p.Key), shellEscape(p.Value)), pathguard.Leaf(p.PersistFile))
	res, err := transport.Run(ctx, runtimeCmd)
	if err != nil {
		return nil, fmt.Errorf("sysctl_set: runtime apply transport error: %w", err)
	}
	if !res.OK() {
		return &api.StepResult{
			Success: false,
			Detail:  fmt.Sprintf("sysctl_set: runtime apply failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
		}, nil
	}

	// Persist. Atomically overwrite the file with a single canonical
	// "key = value\n" line, plus a header so future reviewers know
	// who wrote it.
	persistCmd := pathguard.Wrap(fmt.Sprintf("printf '%%s' %s > %s", shellEscape(persistContent(p.Key, p.Value)), shellEscape(p.PersistFile)), pathguard.Leaf(p.PersistFile))
	res, err = transport.Run(ctx, persistCmd)
	if err != nil {
		return nil, fmt.Errorf("sysctl_set: persist write transport error: %w", err)
	}
	if !res.OK() {
		return &api.StepResult{
			Success: false,
			Detail:  fmt.Sprintf("sysctl_set: persist write failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
		}, nil
	}

	return &api.StepResult{
		Success: true,
		Detail:  fmt.Sprintf("sysctl_set: %s=%s applied to runtime + %s", p.Key, p.Value, p.PersistFile),
	}, nil
}

// Capture records the runtime value and the persist-file content.
//
// Per handler-sysctl-set spec AC-03, Capture distinguishes "file does
// not exist" from "file is empty" via a separate persist_file_existed
// boolean; rollback uses this to decide between rewrite-with-content
// and remove-the-file.
func (h *Handler) Capture(ctx context.Context, transport api.Transport, params api.Params) (*api.PreState, error) {
	p, err := decodeParams(params)
	if err != nil {
		return nil, err
	}
	if k, ok := transport.(kernelio.SysctlTransport); ok {
		return h.captureKernel(k, p)
	}
	return h.captureShell(ctx, transport, p)
}

// captureKernel records the runtime value (direct /proc/sys read) and the
// persist-file content/existence (direct file read).
func (h *Handler) captureKernel(k kernelio.SysctlTransport, p *Params) (*api.PreState, error) {
	runtimeValue, err := k.ReadSysctl(p.Key)
	if err != nil {
		return nil, fmt.Errorf("sysctl_set: capture runtime failed for %s: %w (%v)",
			p.Key, api.ErrCaptureIncomplete, err)
	}
	content, existed, err := k.ReadFileIfExists(p.PersistFile)
	if err != nil {
		return nil, fmt.Errorf("sysctl_set: capture persist failed for %s: %w (%v)",
			p.PersistFile, api.ErrCaptureIncomplete, err)
	}
	return h.preState(p, runtimeValue, content, existed), nil
}

// captureShell records the runtime value and persist-file content via shell.
func (h *Handler) captureShell(ctx context.Context, transport api.Transport, p *Params) (*api.PreState, error) {
	// Runtime value via `sysctl -n` (no key prefix in output).
	runtimeRes, err := transport.Run(ctx, fmt.Sprintf("sysctl -n %s", shellEscape(p.Key)))
	if err != nil {
		return nil, fmt.Errorf("sysctl_set: capture runtime transport error: %w", err)
	}
	if !runtimeRes.OK() {
		return nil, fmt.Errorf("sysctl_set: capture runtime failed for %s: %w (stderr: %s)",
			p.Key, api.ErrCaptureIncomplete, strings.TrimSpace(runtimeRes.Stderr))
	}

	// Persist-file content: read with cat; check existence with test
	// -e first so we can distinguish absent-vs-empty.
	checkCmd := pathguard.Wrap(shellcapture.ExistenceReadCmd("-e", shellEscape(p.PersistFile), "__KENSA_ABSENT__"), pathguard.Leaf(p.PersistFile))
	persistRes, err := transport.Run(ctx, checkCmd)
	if err != nil {
		return nil, fmt.Errorf("sysctl_set: capture persist transport error: %w", err)
	}
	// MUST check OK before trusting stdout: the if-form propagates a base64 read
	// failure as a non-zero exit; without this guard an existing file whose base64
	// failed would be recorded existed=true/content="" and rollback would rewrite
	// it EMPTY (destructive). This is the safety contract shellcapture.ExistenceReadCmd documents.
	if !persistRes.OK() {
		return nil, fmt.Errorf("sysctl_set: capture persist failed for %s: %w (stderr: %s)",
			p.PersistFile, api.ErrCaptureIncomplete, strings.TrimSpace(persistRes.Stderr))
	}
	content := ""
	existed := persistRes.Stdout != "__KENSA_ABSENT__"
	if existed {
		content, err = shellcapture.DecodeContent(persistRes.Stdout)
		if err != nil {
			return nil, fmt.Errorf("sysctl_set: capture decode failed for %s: %w", p.PersistFile, err)
		}
	}
	return h.preState(p, strings.TrimSpace(runtimeRes.Stdout), content, existed), nil
}

// preState builds the canonical PreState shape used by both capture
// paths, so Rollback is path-agnostic.
func (h *Handler) preState(p *Params, runtimeValue, persistFileContent string, persistFileExisted bool) *api.PreState {
	return &api.PreState{
		Mechanism:  mechanism,
		Capturable: true,
		CapturedAt: time.Now().UTC(),
		Data: map[string]interface{}{
			"key":                  p.Key,
			"persist_file":         p.PersistFile,
			"runtime_value":        runtimeValue,
			"persist_file_content": persistFileContent,
			"persist_file_existed": persistFileExisted,
		},
	}
}

// DescribePreState renders both halves of what this mechanism captures: the
// live kernel value and the state of the file that persists it across
// reboots. Operators read the runtime value; rollback needs both.
func (h *Handler) DescribePreState(pre *api.PreState) string {
	key := prestate.Field(pre.Data, "key", "sysctl")
	runtime := "runtime value not captured"
	if v, ok := prestate.String(pre.Data, "runtime_value"); ok {
		if strings.TrimSpace(v) == "" {
			runtime = "unset at runtime"
		} else {
			runtime = "= " + prestate.Text(strings.TrimSpace(v))
		}
	}
	return prestate.Join(key+" "+runtime, persistFile(pre))
}

// persistFile renders the drop-in that persists the key, which rollback
// restores separately from the runtime value.
func persistFile(pre *api.PreState) string {
	path := prestate.Field(pre.Data, "persist_file", "")
	if path == "" {
		return ""
	}
	switch existed, known := prestate.Bool(pre.Data, "persist_file_existed"); {
	case !known:
		return path
	case existed:
		return prestate.Join(path+" present", prestate.Size(pre.Data, "persist_file_content"))
	default:
		return path + " absent"
	}
}

// Rollback restores the runtime value and the persist file from
// captured pre-state. Idempotent.
//
// Per handler-sysctl-set spec AC-04 / AC-05:
//   - persist_file_existed=true: rewrite the file with captured content.
//   - persist_file_existed=false: remove the file.
//   - runtime: always re-apply via `sysctl -w` from the captured runtime value.
func (h *Handler) Rollback(ctx context.Context, transport api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	if pre == nil || pre.Data == nil {
		return nil, errors.New("sysctl_set: rollback called with nil pre-state")
	}
	key, _ := pre.Data["key"].(string)
	persistFile, _ := pre.Data["persist_file"].(string)
	runtimeValue, _ := pre.Data["runtime_value"].(string)
	persistContent, _ := pre.Data["persist_file_content"].(string)
	persistExisted, _ := pre.Data["persist_file_existed"].(bool)

	if key == "" || persistFile == "" {
		return nil, fmt.Errorf("sysctl_set: pre-state missing 'key' or 'persist_file'")
	}

	if k, ok := transport.(kernelio.SysctlTransport); ok {
		return h.rollbackKernel(ctx, k, key, persistFile, runtimeValue, persistContent, persistExisted)
	}
	return h.rollbackShell(ctx, transport, key, persistFile, runtimeValue, persistContent, persistExisted)
}

// rollbackKernel restores the persist drop-in (atomic rewrite or remove)
// and the runtime value (direct /proc/sys write).
func (h *Handler) rollbackKernel(ctx context.Context, k kernelio.SysctlTransport, key, persistFile, runtimeValue, persistFileContent string, persistFileExisted bool) (*api.RollbackResult, error) {
	// Restore persist layer first; the runtime write then sets the
	// captured runtime value (which may differ from the file's value).
	if persistFileExisted {
		if err := kernelio.WriteFile(context.Background(), k, persistFile, persistMode, []byte(persistFileContent)); err != nil {
			return nil, fmt.Errorf("sysctl_set: rollback persist write failed: %w", err)
		}
	} else if err := kernelio.RemoveFile(context.Background(), k, persistFile); err != nil {
		return nil, fmt.Errorf("sysctl_set: rollback persist remove failed: %w", err)
	}
	if err := k.WriteSysctl(key, runtimeValue); err != nil {
		// Persist already restored; runtime failed → PartialRestore.
		restoration.RunningStateOnly(ctx)
		return &api.RollbackResult{
			Success:        false,
			PartialRestore: true,
			Detail:         fmt.Sprintf("sysctl_set: persist restored but runtime restore failed: %v", err),
			ExecutedAt:     time.Now().UTC(),
		}, nil
	}
	// The write returned no error; read the value back all the same, so a
	// write the kernel accepted without changing the value is not reported
	// restored.
	got, err := k.ReadSysctl(key)
	if err != nil {
		return runtimeNotConfirmed(ctx, key, runtimeValue, persistFile, err.Error()), nil
	}
	if !sameSysctlValue(got, runtimeValue) {
		return runtimeNotRestored(ctx, key, runtimeValue, got, persistFile), nil
	}
	return &api.RollbackResult{
		Success:    true,
		Detail:     fmt.Sprintf("sysctl_set: restored %s=%s and %s (kernel-io)", key, runtimeValue, persistFile),
		ExecutedAt: time.Now().UTC(),
	}, nil
}

// rollbackShell restores the persist file and runtime value via shell.
func (h *Handler) rollbackShell(ctx context.Context, transport api.Transport, key, persistFile, runtimeValue, persistFileContent string, persistFileExisted bool) (*api.RollbackResult, error) {
	// Restore persist layer first; the next sysctl -w then overrides
	// with the runtime value (which may differ from what's in the file
	// if the file used a different value than runtime at capture time).
	var persistCmd string
	if persistFileExisted {
		persistCmd = fmt.Sprintf("printf '%%s' %s > %s", shellEscape(persistFileContent), shellEscape(persistFile))
	} else {
		persistCmd = fmt.Sprintf("rm -f %s", shellEscape(persistFile))
	}
	persistCmd = pathguard.Wrap(persistCmd, pathguard.Leaf(persistFile))
	if res, err := transport.Run(ctx, persistCmd); err != nil {
		return nil, fmt.Errorf("sysctl_set: rollback persist transport error: %w", err)
	} else if !res.OK() {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("sysctl_set: rollback persist failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}

	// Restore runtime.
	// The persist file's guard runs with the runtime write, as in Apply, so a
	// link at the drop-in stops it also when the recorded commands run one
	// at a time.
	runtimeCmd := pathguard.Wrap(fmt.Sprintf("sysctl -w %s=%s", shellEscape(key), shellEscape(runtimeValue)), pathguard.Leaf(persistFile))
	if res, err := transport.Run(ctx, runtimeCmd); err != nil {
		return nil, fmt.Errorf("sysctl_set: rollback runtime transport error: %w", err)
	} else if !res.OK() {
		// Persist already restored; runtime failed. Surface as
		// PartialRestore so the operator knows to investigate.
		restoration.RunningStateOnly(ctx)
		return &api.RollbackResult{
			Success:        false,
			PartialRestore: true,
			Detail:         fmt.Sprintf("sysctl_set: persist restored but runtime restore failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
			ExecutedAt:     time.Now().UTC(),
		}, nil
	}

	// sysctl -w can exit 0 when the kernel refused the write (procps-ng
	// 3.3.17 does on EINVAL), so its exit status does not show that the
	// value was set. Read it back. The read carries the persist file's guard
	// too: the agent deadman runs each recorded command alone and goes on
	// after a refused one, and no command of the step runs after a link
	// refusal.
	readback, err := transport.Run(ctx, readbackCommand(key, persistFile))
	if err != nil {
		return nil, fmt.Errorf("sysctl_set: rollback runtime read-back transport error: %w", err)
	}
	if !readback.OK() {
		return runtimeNotConfirmed(ctx, key, runtimeValue, persistFile, fmt.Sprintf("exit %d: %s", readback.ExitCode, strings.TrimSpace(readback.Stderr))), nil
	}
	if got := strings.TrimSpace(readback.Stdout); !sameSysctlValue(got, runtimeValue) {
		return runtimeNotRestored(ctx, key, runtimeValue, got, persistFile), nil
	}

	return &api.RollbackResult{
		Success:    true,
		Detail:     fmt.Sprintf("sysctl_set: restored %s=%s and %s", key, runtimeValue, persistFile),
		ExecutedAt: time.Now().UTC(),
	}, nil
}

// readbackCommand reads key's running value, behind the persist file's
// guard.
func readbackCommand(key, persistFile string) string {
	return pathguard.Wrap(fmt.Sprintf("sysctl -n %s", shellEscape(key)), pathguard.Leaf(persistFile))
}

// sameSysctlValue compares two runtime values field by field, as sysctl
// prints a multi-value key with tabs and a captured value may carry other
// whitespace.
func sameSysctlValue(a, b string) bool {
	return strings.Join(strings.Fields(a), " ") == strings.Join(strings.Fields(b), " ")
}

// oneWayKeys are kernel parameters the kernel does not change at runtime
// once they hold the locked value, which a reboot clears.
var oneWayKeys = map[string]string{
	"kernel.kexec_load_disabled":       "1",
	"kernel.modules_disabled":          "1",
	"kernel.unprivileged_bpf_disabled": "1",
	"kernel.yama.ptrace_scope":         "3",
}

// runtimeNotRestored is the partial result of a rollback that restored the
// persist file and read back a running value other than the captured one.
// It names the key and both values. When the key is one-way and holds its
// locked value, it says the value holds until a reboot.
func runtimeNotRestored(ctx context.Context, key, want, got, persistFile string) *api.RollbackResult {
	restoration.RunningStateOnly(ctx)
	note := ""
	if locked, ok := oneWayKeys[key]; ok && sameSysctlValue(got, locked) {
		note = fmt.Sprintf(" (the kernel does not change it at runtime once it is %s, so it holds until a reboot)", locked)
	}
	return &api.RollbackResult{
		Success:        false,
		PartialRestore: true,
		Detail: fmt.Sprintf("sysctl_set: persist restored (%s) but runtime value not restored: %s should be %q, it is %q%s",
			persistFile, key, want, got, note),
		ExecutedAt: time.Now().UTC(),
	}
}

// runtimeNotConfirmed is the partial result of a rollback that restored the
// persist file and wrote the running value but could not read it back, so
// whether the value was restored is unknown.
func runtimeNotConfirmed(ctx context.Context, key, want, persistFile, why string) *api.RollbackResult {
	restoration.RunningStateOnly(ctx)
	return &api.RollbackResult{
		Success:        false,
		PartialRestore: true,
		Detail: fmt.Sprintf("sysctl_set: persist restored (%s) but runtime value not confirmed: %s should be %q, and it could not be read back: %q",
			persistFile, key, want, why),
		ExecutedAt: time.Now().UTC(),
	}
}

// shellEscape wraps s in single quotes for safe shell inclusion.
func shellEscape(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// identityLoss reports what an existing file would lose when the kernel-IO
// path replaces it with a new inode. Tests substitute it.
var identityLoss = fsatomic.IdentityLoss

// refuseIdentityLoss returns a failed step when path exists and replacing it
// would lose part of its identity, or when that cannot be determined.
func refuseIdentityLoss(path string) *api.StepResult {
	reason, err := identityLoss(path)
	switch {
	case err != nil:
		return &api.StepResult{Success: false, Detail: fmt.Sprintf("sysctl_set: refusing: cannot read the hard links and extended attributes of %s, so rollback could not be sure to restore it: %v", path, err)}
	case reason != "":
		return &api.StepResult{Success: false, Detail: fmt.Sprintf("sysctl_set: refusing: %s %s", path, reason)}
	}
	return nil
}
