package filepermissions

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/pathguard"
	"github.com/Hanalyx/kensa/internal/shellcapture"
)

// Rollback restores owner, group, mode, and SELinux context from the
// captured pre-state. Idempotent per handler-file-permissions spec
// AC-06: a second invocation against already-restored state is a no-op
// because chown/chmod/chcon are themselves idempotent.
//
// Per spec C-04 / AC-08, restoration uses chcon with the captured
// context verbatim. The implementation never invokes restorecon;
// default-policy fallback is explicitly out of scope.
func (h *Handler) Rollback(ctx context.Context, transport api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	if pre == nil || pre.Data == nil {
		return nil, fmt.Errorf("file_permissions: rollback called with nil pre-state")
	}
	if isFindBasedPreState(pre) {
		return h.rollbackFindBased(ctx, transport, pre)
	}

	path, ok := pre.Data["path"].(string)
	if !ok || path == "" {
		return nil, fmt.Errorf("file_permissions: pre-state missing 'path'")
	}
	owner, _ := pre.Data["owner"].(string)
	group, _ := pre.Data["group"].(string)
	uid, _ := pre.Data["uid"].(string)
	gid, _ := pre.Data["gid"].(string)
	mode, _ := pre.Data["mode"].(string)
	selinux, _ := pre.Data["selinux_context"].(string)

	cmds, err := buildRollbackCommands(path, owner, group, uid, gid, mode, selinux)
	if err != nil {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("file_permissions: rollback refused before any change to %s: %v", path, err),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	if check := shellcapture.NamesResolveCommand(owner, group, uid, gid); check != "" {
		res, runErr := transport.Run(ctx, check)
		if runErr != nil {
			return nil, fmt.Errorf("file_permissions: rollback owner check transport error: %w", runErr)
		}
		if !res.OK() {
			return &api.RollbackResult{
				Success:    false,
				Detail:     fmt.Sprintf("file_permissions: rollback refused before any change to %s: the recorded owner %q or group %q no longer exists on the host, and the pre-state has no numeric ids", path, owner, group),
				ExecutedAt: time.Now().UTC(),
			}, nil
		}
	}
	if len(cmds) == 0 {
		return &api.RollbackResult{
			Success:    true,
			Detail:     fmt.Sprintf("file_permissions: nothing to rollback for %s", path),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}

	// Refuse a target that is now a symbolic link rather than chmod through it.
	// This also covers pre-states an earlier release captured through a link,
	// which hold the link's own mode.
	if check := shellcapture.NamesResolveCommand(owner, group, uid, gid); check != "" {
		// The names check runs again in the command it protects: a deadman
		// runs recorded commands one by one and may go on past the first.
		cmds = append([]string{check}, cmds...)
	}
	pipeline := pathguard.Wrap(strings.Join(cmds, " && "), pathguard.Leaf(path))
	res, err := transport.Run(ctx, pipeline)
	if err != nil {
		return nil, fmt.Errorf("file_permissions: rollback transport error: %w", err)
	}
	if !res.OK() {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("file_permissions: rollback failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	return &api.RollbackResult{
		Success:    true,
		Detail:     fmt.Sprintf("file_permissions: restored %s to captured pre-state", path),
		ExecutedAt: time.Now().UTC(),
	}, nil
}

// buildRollbackCommands assembles the ordered shell commands to
// restore captured pre-state. Empty owner/group/mode/selinux are
// skipped — the captured value was empty at capture time, so there is
// nothing to restore.
func buildRollbackCommands(path, owner, group, uid, gid, mode, selinux string) ([]string, error) {
	cmds := make([]string, 0, 3)
	c, err := restoreOwnerCommand(path, owner, group, uid, gid)
	if err != nil {
		return nil, err
	}
	if c != "" {
		cmds = append(cmds, c)
	}
	if mode != "" {
		cmds = append(cmds, fmt.Sprintf("chmod %s %s", shellQuote(mode), shellQuote(path)))
	}
	if selinux != "" {
		cmds = append(cmds, fmt.Sprintf("chcon --no-dereference %s %s", shellQuote(selinux), shellQuote(path)))
	}
	return cmds, nil
}

// restoreOwnerCommand returns a command that puts back the captured owner and
// group, running chown only when they differ from the file's current ones.
// The kernel clears a file capability (security.capability) on every chown,
// even one that changes nothing, and no capture records it; an unconditional
// chown would strip it from a file whose rule changed only the mode. The
// comparison uses the captured numeric ids when the pre-state has them, and
// the names otherwise. The chown itself takes the numeric ids too
// (shellcapture.ChownSpec): stat prints UNKNOWN for an id with no name, and
// chown UNKNOWN fails, which stopped the restore before its chmod. A
// pre-state with only a name of UNKNOWN returns an error, so the caller
// refuses before any change. It returns "" when nothing was captured.
func restoreOwnerCommand(path, owner, group, uid, gid string) (string, error) {
	if owner == "" && group == "" {
		return "", nil
	}
	// spec is shell-quoted: although the captured owner/group come from a stat
	// at capture, quoting keeps the construction injection-proof and symmetric
	// with Apply (defense-in-depth on the root-privileged path).
	spec, err := shellcapture.ChownSpec(owner, group, uid, gid)
	if err != nil {
		return "", err
	}
	var format, want []string
	if owner != "" {
		if uid != "" {
			format, want = append(format, "%u"), append(want, uid)
		} else {
			format, want = append(format, "%U"), append(want, owner)
		}
	}
	if group != "" {
		if gid != "" {
			format, want = append(format, "%g"), append(want, gid)
		} else {
			format, want = append(format, "%G"), append(want, group)
		}
	}
	q := shellQuote(path)
	return fmt.Sprintf(`{ [ "$(stat -c %s %s)" = %s ] || chown %s %s; }`,
		strings.Join(format, ":"), q, shellQuote(strings.Join(want, ":")), shellQuote(spec), q), nil
}
