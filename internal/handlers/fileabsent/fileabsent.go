// Package fileabsent implements the file_absent handler: ensure a file
// does not exist on the target host. Capture records the full prior
// file state so rollback can recreate it exactly.
// Spec: specs/handlers/file_absent.spec.yaml.
package fileabsent

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/fsatomic"
	"github.com/Hanalyx/kensa/internal/pathguard"
	"github.com/Hanalyx/kensa/internal/prestate"
	"github.com/Hanalyx/kensa/internal/shellcapture"
)

// mechanism is the canonical handler name.
const mechanism = "file_absent"

// Params is the decoded parameter struct for the file_absent mechanism.
type Params struct {
	// Path is the absolute target path on the host. Required.
	Path string
	// ExpectedContent optionally restricts removal to an exact byte sequence.
	ExpectedContent *string
}

// errMissingPath is returned when params lacks the required path field.
var errMissingPath = errors.New("file_absent: params missing required 'path'")

// decodeParams converts api.Params into the typed Params struct.
func decodeParams(p api.Params) (*Params, error) {
	if p == nil {
		return nil, errMissingPath
	}
	v, ok := p["path"]
	if !ok {
		return nil, errMissingPath
	}
	path, ok := v.(string)
	if !ok || path == "" {
		return nil, errMissingPath
	}
	params := &Params{Path: path}
	if raw, ok := p["expected_content"]; ok {
		content, valid := raw.(string)
		if !valid {
			return nil, errors.New("file_absent: expected_content must be a string")
		}
		params.ExpectedContent = &content
	}
	return params, nil
}

// Handler implements the file_absent mechanism.
type Handler struct{}

// New returns a fresh Handler.
func New() *Handler { return &Handler{} }

// Name returns the mechanism identifier "file_absent".
func (h *Handler) Name() string { return mechanism }

// Capturable reports true.
func (h *Handler) Capturable() bool { return true }

// Apply removes the target file. Idempotent: an already-absent file
// is not an error.
//
// When transport satisfies
// fsatomic.Transport (agent-mode), uses `AtomicRemove` for
// kernel-atomic unlink + parent-dir Fsync. Direct-SSH transport
// falls back to `rm -f` (best-effort shell pipeline). The
// post-migration ErrNotExist case is explicitly translated to
// idempotent success — `rm -f` is silently idempotent on absent
// paths; `AtomicRemove` returns `ErrNotExist` which the handler
// must convert to success here.
func (h *Handler) Apply(ctx context.Context, transport api.Transport, params api.Params, pre *api.PreState) (*api.StepResult, error) {
	p, err := decodeParams(params)
	if err != nil {
		return nil, err
	}
	if vErr := fsatomic.ValidatePath(p.Path); vErr != nil {
		return &api.StepResult{
			Success: false,
			Detail:  fmt.Sprintf("file_absent: %v", vErr),
		}, nil
	}

	// The earlier capture cannot authorize deleting a later site edit.
	// Recheck both transports before removal. If nothing was captured,
	// deleting a newly appeared file would leave rollback unable to restore it.
	if p.ExpectedContent != nil {
		live, readErr := h.Capture(ctx, transport, params)
		if readErr != nil {
			return nil, fmt.Errorf("file_absent: cannot confirm %s: %v: %w", p.Path, readErr, api.ErrRefused)
		}
		if live.Data["file_existed"] == false {
			return &api.StepResult{Success: true, Detail: fmt.Sprintf("file_absent: %s already absent", p.Path)}, nil
		}
		if pre == nil || pre.Data["path"] != p.Path || pre.Data["file_existed"] != true || pre.Data["content"] != *p.ExpectedContent {
			return nil, fmt.Errorf("file_absent: no matching capture for %s: %w", p.Path, api.ErrRefused)
		}
	}

	if afs, ok := transport.(fsatomic.Transport); ok {
		// Agent-mode path: kernel-atomic Unlinkat + Fsync.
		if rmErr := afs.AtomicRemove(ctx, p.Path); rmErr != nil {
			// ErrNotExist is the idempotent-success case
			// (file_absent on an already-absent path is OK).
			// Any other error (permission, EROFS, etc.) is a
			// real failure.
			if errors.Is(rmErr, fsatomic.ErrNotExist) {
				return &api.StepResult{
					Success: true,
					Detail:  fmt.Sprintf("file_absent: %s already absent (idempotent)", p.Path),
				}, nil
			}
			return &api.StepResult{
				Success: false,
				Detail:  fmt.Sprintf("file_absent: AtomicRemove %s failed: %v", p.Path, rmErr),
			}, nil
		}
		return &api.StepResult{
			Success: true,
			Detail:  fmt.Sprintf("file_absent: atomically removed %s", p.Path),
		}, nil
	}

	// Direct-SSH fallback: shell pipeline (best-effort).
	res, err := transport.Run(ctx, pathguard.Wrap(fmt.Sprintf("rm -f %s", shellEscape(p.Path)), pathguard.Leaf(p.Path)))
	if err != nil {
		return nil, fmt.Errorf("file_absent: apply transport error: %w", err)
	}
	if !res.OK() {
		return &api.StepResult{
			Success: false,
			Detail:  fmt.Sprintf("file_absent: rm -f %s failed (exit %d): %s", p.Path, res.ExitCode, strings.TrimSpace(res.Stderr)),
		}, nil
	}
	return &api.StepResult{
		Success: true,
		Detail:  fmt.Sprintf("file_absent: removed %s", p.Path),
	}, nil
}

// Capture records whether the file exists and, if so, its full content
// and attributes. An absent file is a valid capture (file_existed=false)
// and is NOT an error per spec C-04.
func (h *Handler) Capture(ctx context.Context, transport api.Transport, params api.Params) (*api.PreState, error) {
	p, err := decodeParams(params)
	if err != nil {
		return nil, err
	}

	cmd := fmt.Sprintf(
		`if [ -e %[1]s ]; then `+
			`printf 'EXISTS\n'; `+
			`stat -c '%%a|%%U|%%G|%%u|%%g' %[1]s; `+
			`ls -Zd %[1]s 2>/dev/null | awk '{print $1}'; `+
			`base64 %[1]s; `+ // base64 (not cat): the transport trims stdout's
			// trailing newline, dropping a file's final \n and restoring it one
			// byte short on rollback (#247). base64 round-trips the exact bytes.
			`else printf 'ABSENT\n'; fi`,
		shellEscape(p.Path),
	)
	// Refuse a symlinked target before reading it: stat -c records the link's
	// own mode while the shell tools follow it. Over the shell, Apply removes
	// the file and rollback re-creates it as a new inode, which carries none
	// of its hard links, ACLs or other extended attributes, so a direct-SSH
	// capture refuses a file that has any. (In agent mode the pre-apply
	// restorability gate makes the same refusal.)
	guards := []string{pathguard.Leaf(p.Path)}
	if p.ExpectedContent != nil {
		// Reading a FIFO could block, and a device has no restorable file content.
		guards = append(guards, fmt.Sprintf("if [ -e %[1]s ] && [ ! -f %[1]s ]; then exit 1; fi", shellEscape(p.Path)))
	}
	if _, agent := transport.(fsatomic.Transport); !agent {
		guards = append(guards, pathguard.IdentityKept(p.Path))
	}
	cmd = pathguard.Wrap(cmd, guards...)
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("file_absent: capture transport error: %w", err)
	}
	if !res.OK() {
		return nil, fmt.Errorf("file_absent: capture failed for %s: %w (stderr: %s)",
			p.Path, api.ErrCaptureIncomplete, strings.TrimSpace(res.Stderr))
	}

	// Match the trimmed sentinel: transports strip the trailing newline, so
	// the absent marker arrives as "ABSENT" (not "ABSENT\n"). HasPrefix on the
	// newline-terminated form mis-classified an absent file as EXISTS and
	// errored — the same bug fixed in file_content's Capture. Reachable here
	// via plan/dry-run, a race, or a forced re-apply against an already-gone
	// file.
	if strings.TrimSpace(res.Stdout) == "ABSENT" {
		return &api.PreState{
			Mechanism:  mechanism,
			Capturable: true,
			CapturedAt: time.Now().UTC(),
			Data: map[string]interface{}{
				"path":         p.Path,
				"file_existed": false,
				"content":      "",
				"mode":         "",
				"owner":        "",
				"group":        "",
				"selinux":      "",
				"leaf_checked": true,
			},
		}, nil
	}

	rest := strings.TrimPrefix(res.Stdout, "EXISTS\n")
	mode, owner, group, uid, gid, selinux, content, parseErr := parseCaptureOutput(rest)
	if parseErr != nil {
		return nil, fmt.Errorf("file_absent: capture parse failed for %s: %w", p.Path, parseErr)
	}
	// The content portion is base64 (see the capture command): decode to the
	// file's EXACT bytes so rollback re-creates it byte-perfect (#247).
	content, decErr := shellcapture.DecodeContent(content)
	if decErr != nil {
		return nil, fmt.Errorf("file_absent: capture decode failed for %s: %w", p.Path, decErr)
	}
	if p.ExpectedContent != nil && content != *p.ExpectedContent {
		return nil, fmt.Errorf("file_absent: %s differs from expected_content: %w", p.Path, api.ErrCaptureIncomplete)
	}
	return &api.PreState{
		Mechanism:  mechanism,
		Capturable: true,
		CapturedAt: time.Now().UTC(),
		Data: map[string]interface{}{
			"path":         p.Path,
			"file_existed": true,
			"content":      content,
			"mode":         mode,
			"owner":        owner,
			"group":        group,
			"uid":          uid,
			"gid":          gid,
			"selinux":      selinux,
			"leaf_checked": true,
		},
	}, nil
}

// DescribePreState renders the captured file as one line. The capture holds
// the file's whole prior content under "content" — that is what rollback
// re-creates the file from — so it is reported as a size and never
// rendered.
func (h *Handler) DescribePreState(pre *api.PreState) string {
	path := prestate.Field(pre.Data, "path", "file")
	existed, known := prestate.Bool(pre.Data, "file_existed")
	switch {
	case !known:
		return path + ", existence not captured"
	case !existed:
		return path + " already absent"
	}
	mode := prestate.Field(pre.Data, "mode", "")
	owner := prestate.Field(pre.Data, "owner", "")
	group := prestate.Field(pre.Data, "group", "")
	who := owner
	if group != "" {
		who = owner + ":" + group
	}
	return prestate.Join(
		path+" present",
		strings.TrimSpace(mode+" "+who),
		prestate.Size(pre.Data, "content"),
	)
}

// parseCaptureOutput parses: stat-line, SELinux-line, then file content.
func parseCaptureOutput(s string) (mode, owner, group, uid, gid, selinux, content string, err error) {
	idx := strings.Index(s, "\n")
	if idx < 0 {
		return "", "", "", "", "", "", "", fmt.Errorf("expected stat line in capture output")
	}
	statLine := s[:idx]
	rest := s[idx+1:]

	// mode|owner|group|uid|gid; the ids let rollback chown a file whose owner
	// or group has no name (stat prints UNKNOWN for it).
	fields := strings.SplitN(statLine, "|", 5)
	if len(fields) != 5 {
		return "", "", "", "", "", "", "", fmt.Errorf("expected 5 stat fields, got %d (line=%q)", len(fields), statLine)
	}
	mode, owner, group, uid, gid = fields[0], fields[1], fields[2], fields[3], fields[4]
	if len(mode) < 4 {
		mode = strings.Repeat("0", 4-len(mode)) + mode
	}

	idx = strings.Index(rest, "\n")
	if idx < 0 {
		selinux = strings.TrimSpace(rest)
		if selinux == "?" {
			selinux = ""
		}
		return mode, owner, group, uid, gid, selinux, "", nil
	}
	selinux = strings.TrimSpace(rest[:idx])
	if selinux == "?" {
		selinux = ""
	}
	content = rest[idx+1:]
	return mode, owner, group, uid, gid, selinux, content, nil
}

// Rollback recreates the file when file_existed=true. When
// file_existed=false, rollback is a no-op (file was already absent).
func (h *Handler) Rollback(ctx context.Context, transport api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	if pre == nil || pre.Data == nil {
		return nil, errors.New("file_absent: rollback called with nil pre-state")
	}
	path, _ := pre.Data["path"].(string)
	if path == "" {
		return nil, errors.New("file_absent: pre-state missing 'path'")
	}
	fileExisted, _ := pre.Data["file_existed"].(bool)
	// The owner is restored by the captured numeric ids when there are any:
	// chown UNKNOWN (what stat prints for an id with no name) fails after the
	// content is written. A pre-state with only that name cannot be put back,
	// so it is refused before any change.
	var chownSpec, namesCheck string
	if fileExisted {
		o, _ := pre.Data["owner"].(string)
		g, _ := pre.Data["group"].(string)
		u, _ := pre.Data["uid"].(string)
		gi, _ := pre.Data["gid"].(string)
		spec, specErr := shellcapture.ChownSpec(o, g, u, gi)
		if specErr != nil {
			return &api.RollbackResult{
				Success:    false,
				Detail:     fmt.Sprintf("file_absent: rollback refused before any change to %s: %v", path, specErr),
				ExecutedAt: time.Now().UTC(),
			}, nil
		}
		chownSpec = spec
		// A pre-state from an earlier release has names only; a name that no
		// longer resolves would fail at the chown after the write. Check it
		// first, read-only.
		if check := shellcapture.NamesResolveCommand(o, g, u, gi); check != "" {
			namesCheck = check
			res, runErr := transport.Run(ctx, check)
			if runErr != nil {
				return nil, fmt.Errorf("file_absent: rollback owner check transport error: %w", runErr)
			}
			if !res.OK() {
				return &api.RollbackResult{
					Success:    false,
					Detail:     fmt.Sprintf("file_absent: rollback refused before any change to %s: the recorded owner %q or group %q no longer exists on the host, and the pre-state has no numeric ids", path, o, g),
					ExecutedAt: time.Now().UTC(),
				}, nil
			}
		}
	}

	if !fileExisted {
		return &api.RollbackResult{
			Success:    true,
			Detail:     fmt.Sprintf("file_absent: no-op rollback for %s (was absent at capture)", path),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}

	content, _ := pre.Data["content"].(string)
	mode, _ := pre.Data["mode"].(string)
	selinux, _ := pre.Data["selinux"].(string)

	// A release before this one did not refuse a link at capture, and stat -c
	// records a link's own mode, 777; its Apply then removed the link. Such a
	// pre-state looks like a real file at 0777, and re-creating it would make
	// a world-writable file. Refuse a pre-state without this release's marker
	// that holds that mode: a real 0777 file is rare, and unsafe anyway.
	if checked, _ := pre.Data["leaf_checked"].(bool); !checked && (mode == "777" || mode == "0777") {
		return &api.RollbackResult{
			Success: false,
			Detail: fmt.Sprintf("file_absent: rollback refused: the pre-state for %s was recorded by an earlier release with mode 0777, "+
				"the mode that release recorded for a symbolic link, so %s was most likely a symbolic link that its Apply removed; "+
				"re-creating a regular file at 0777 would leave a world-writable file, so re-create %s by hand as a link to its original target", path, path, path),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}

	// When transport is
	// fsatomic.Transport, use AtomicWrite for crash-safe file
	// re-creation. The attr commands (chmod/chown/chcon) remain
	// transport.Run because no atomic-attrs primitive exists at
	// the syscall level for these (chmod IS already a single
	// atomic syscall; chcon and chown are also atomic per-path).
	if afs, ok := transport.(fsatomic.Transport); ok {
		fileMode, modeSpecified, modeErr := fsatomic.ParseMode(mode)
		if modeErr != nil {
			return &api.RollbackResult{
				Success:    false,
				Detail:     fmt.Sprintf("file_absent: rollback parse mode %q: %v", mode, modeErr),
				ExecutedAt: time.Now().UTC(),
			}, nil
		}
		if !modeSpecified {
			// Captured mode empty — Capture failed to record
			// it. The previous local parseFileMode silently
			// defaulted to 0o644 here, which would widen perms
			// on rollback of a tightened file. Fail loudly so
			// the operator re-runs capture.
			return &api.RollbackResult{
				Success:    false,
				Detail:     fmt.Sprintf("file_absent: rollback %s: captured mode missing; refusing to default (state is bad — re-issue the rule via `kensa remediate` to regenerate capture, or `kensa rollback --info <txn>` to inspect)", path),
				ExecutedAt: time.Now().UTC(),
			}, nil
		}
		dir := filepath.Dir(path)
		base := filepath.Base(path)
		// Create-or-replace: AtomicReplace handles the case where the file
		// is still present (Apply never ran, or this rollback already ran —
		// recovery drives rollback for every captured step, even un-applied
		// ones); on ErrNotExist (Apply removed it) fall back to AtomicWrite.
		// Without the fallback, a re-run over an already-restored file
		// returned ErrAlreadyExists and reported a spurious rollback failure.
		writeErr := afs.AtomicReplace(ctx, path, fileMode, []byte(content))
		if writeErr != nil && errors.Is(writeErr, fsatomic.ErrNotExist) {
			writeErr = afs.AtomicWrite(ctx, dir, base, fileMode, []byte(content))
		}
		if writeErr != nil {
			return &api.RollbackResult{
				Success:    false,
				Detail:     fmt.Sprintf("file_absent: rollback restore %s: %v", path, writeErr),
				ExecutedAt: time.Now().UTC(),
			}, nil
		}
		// chown/chcon via shell — single-syscall ops, no
		// atomicity advantage from rewriting in Go today.
		var attrCmds []string
		if chownSpec != "" {
			spec := chownSpec
			// chown clears setuid, and setgid on a group-executable file,
			// so the captured mode is set again after it.
			attrCmds = append(attrCmds, fmt.Sprintf("chown %s %s", shellEscape(spec), shellEscape(path)),
				fmt.Sprintf("chmod %s %s", shellEscape(mode), shellEscape(path)))
		}
		if selinux != "" {
			attrCmds = append(attrCmds, fmt.Sprintf("chcon --no-dereference %s %s", shellEscape(selinux), shellEscape(path)))
		}
		if len(attrCmds) > 0 {
			// The link check sits in the same command as the chown, chmod
			// and chcon it protects: the write above refused a link, but the
			// path is named again here.
			res, err := transport.Run(ctx, pathguard.Wrap(strings.Join(attrCmds, " && "), pathguard.Leaf(path)))
			if err != nil {
				return nil, fmt.Errorf("file_absent: rollback attr-restore transport error: %w", err)
			}
			if !res.OK() {
				return &api.RollbackResult{
					Success: false,
					// The content is back but the owner, mode or label is not:
					// a failed rollback, not a partial restore (PartialRestore
					// means the primary state was restored).
					Detail:     fmt.Sprintf("file_absent: rollback wrote the content but restoring the owner, mode or label failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
					ExecutedAt: time.Now().UTC(),
				}, nil
			}
		}
		return &api.RollbackResult{
			Success:    true,
			Detail:     fmt.Sprintf("file_absent: atomically recreated %s from captured pre-state", path),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}

	// Direct-SSH fallback: shell pipeline.
	cmds := []string{fmt.Sprintf("printf '%%s' %s > %s", shellEscape(content), shellEscape(path))}
	// chown before chmod: chown clears setuid, and setgid on a
	// group-executable file.
	if chownSpec != "" {
		spec := chownSpec
		cmds = append(cmds, fmt.Sprintf("chown %s %s", shellEscape(spec), shellEscape(path)))
	}
	if mode != "" {
		cmds = append(cmds, fmt.Sprintf("chmod %s %s", shellEscape(mode), shellEscape(path)))
	}
	if selinux != "" {
		cmds = append(cmds, fmt.Sprintf("chcon --no-dereference %s %s", shellEscape(selinux), shellEscape(path)))
	}

	// Refuse a target that is now a symbolic link rather than write and
	// chmod through it. A pre-state an earlier release captured through a
	// link is refused above by its mode: that release's Apply removed the
	// link, so the path is absent here and this guard passes.
	if namesCheck != "" {
		// The names check runs again in the command it protects: a deadman
		// runs recorded commands one by one and may go on past the first.
		cmds = append([]string{namesCheck}, cmds...)
	}
	res, err := transport.Run(ctx, pathguard.Wrap(strings.Join(cmds, " && "), pathguard.Leaf(path)))
	if err != nil {
		return nil, fmt.Errorf("file_absent: rollback transport error: %w", err)
	}
	if !res.OK() {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("file_absent: rollback failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	return &api.RollbackResult{
		Success:    true,
		Detail:     fmt.Sprintf("file_absent: recreated %s from captured pre-state", path),
		ExecutedAt: time.Now().UTC(),
	}, nil
}

// parseFileMode moved to internal/agent/fsatomic/mode.go
// (shared with file_content, config_set, config_set_dropin).

// shellEscape wraps s in single quotes for safe shell inclusion.
func shellEscape(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
