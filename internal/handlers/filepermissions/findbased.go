package filepermissions

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/pathguard"
	"github.com/Hanalyx/kensa/internal/shellcapture"
)

// maxFindFiles caps how many files a single find-based file_permissions step
// may touch. Above this the handler REFUSES at capture (ErrCaptureIncomplete)
// rather than capture a partial pre-state it could not fully roll back — the
// atomicity contract favors a loud refusal over an un-revertable change. The
// find_args filter normally bounds the set to the VIOLATIONS (e.g. only the
// world-readable files), so a real hardened host stays far below this.
const maxFindFiles = 4096

// fileState is one captured target's prior ownership and mode.
type fileState struct {
	Path  string
	Mode  string // 4-digit octal
	Owner string
	UID   string
	Group string
	GID   string
}

// captureFindBased resolves the find selection, records each matched file's
// prior owner/group/mode, and returns a PreState carrying the whole list so
// Apply touches exactly this set and Rollback restores each one. SELinux is
// not captured: the find-based rules set owner/group/mode only, so Apply never
// relabels and there is nothing to restore.
func (h *Handler) captureFindBased(ctx context.Context, transport api.Transport, p *Params) (*api.PreState, error) {
	// `-exec stat … {} +` batches the stat into one (or few) invocations.
	// A find root may be a symbolic link only under the same rule as a parent
	// component (merged-usr /lib, /bin and so on pass). find -P does not
	// descend through a symlinked root, and the selected members are never
	// links, since every corpus rule passes -type f or -type d.
	for _, fp := range p.FindPaths {
		if hasDotDot(fp) {
			return nil, fmt.Errorf("file_permissions: capture (find) refused: find root %q has a '..' component: %w", fp, api.ErrCaptureIncomplete)
		}
	}
	findRoots := cleanRoots(p.FindPaths)
	roots := make([]string, len(findRoots))
	for i, fp := range findRoots {
		roots[i] = pathguard.Root(fp)
	}
	// Each field ends in a NUL, the path last, so each file name is read
	// whole.
	cmd := pathguard.Wrap(h.findCommand(p, `-exec stat --printf '%a\0%U\0%u\0%G\0%g\0%n\0' {} +`), roots...)
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("file_permissions: capture (find) transport error: %w", err)
	}
	if !res.OK() {
		return nil, fmt.Errorf("file_permissions: capture (find) failed for %v: %w (stderr: %s)",
			p.FindPaths, api.ErrCaptureIncomplete, strings.TrimSpace(res.Stderr))
	}

	files, err := parseFindStat(res.Stdout)
	if err != nil {
		return nil, fmt.Errorf("file_permissions: capture (find) parse failed: %w (%v)", api.ErrCaptureIncomplete, err)
	}
	if err := checkMembers(files, findRoots); err != nil {
		return nil, fmt.Errorf("file_permissions: capture (find) refused: %v: %w", err, api.ErrCaptureIncomplete)
	}
	if len(files) > maxFindFiles {
		return nil, fmt.Errorf("file_permissions: find matched %d files, exceeding the %d cap: refusing to capture a pre-state that could not be fully rolled back: %w",
			len(files), maxFindFiles, api.ErrCaptureIncomplete)
	}

	// chown makes the kernel clear a file capability, which rollback cannot
	// restore. Only regular files carry one, so a directory selection skips
	// the check.
	if (p.Owner != "" || p.Group != "") && p.FindType != "d" && len(files) > 0 {
		paths := make([]string, len(files))
		for i, f := range files {
			paths[i] = f.Path
		}
		capRes, capErr := runGuardChunks(ctx, transport, paths, pathguard.NoCapabilities)
		if capErr != nil {
			return nil, fmt.Errorf("file_permissions: capture (find) capability check transport error: %w", capErr)
		}
		if !capRes.OK() {
			return nil, fmt.Errorf("file_permissions: capture (find) refused: %w (stderr: %s)",
				api.ErrCaptureIncomplete, strings.TrimSpace(capRes.Stderr))
		}
	}

	// Each member's restore runs whole inside one command, and its path
	// appears four times there, so under --sudo a path made mostly of single
	// quotes can build an entry too long to execute even alone, while the
	// shorter Apply still runs. Refuse such a member now, before any change.
	for _, f := range files {
		if n := restoreEntryCost(f); n > guardArgBudget-restoreWrapperBudget {
			return nil, fmt.Errorf("file_permissions: capture (find) refused: restoring %s would need a %d-byte command after sudo quoting, over the %d-byte limit, so it could not be rolled back: %w",
				shortPath(f.Path), n, guardArgBudget-restoreWrapperBudget, api.ErrCaptureIncomplete)
		}
	}

	records := make([]interface{}, 0, len(files))
	for _, f := range files {
		records = append(records, map[string]interface{}{
			"path": f.Path, "mode": f.Mode, "owner": f.Owner,
			"uid": f.UID, "group": f.Group, "gid": f.GID,
		})
	}
	return &api.PreState{
		Mechanism:  mechanism,
		Capturable: true,
		CapturedAt: time.Now().UTC(),
		Data: map[string]interface{}{
			"find_based": true,
			"find_paths": stringsToIfaces(findRoots),
			"files":      records,
		},
	}, nil
}

// applyFindBased sets the target owner/group/mode on every file the matching
// Capture recorded. Acting on the CAPTURED set (not a fresh find) keeps
// capture, apply, and rollback over exactly the same files — so rollback is
// complete even though find_args (e.g. -perm /o+r) no longer matches the files
// after they are fixed.
func (h *Handler) applyFindBased(ctx context.Context, transport api.Transport, p *Params, pre *api.PreState) (*api.StepResult, error) {
	files, err := checkPreStateMembers(pre, cleanRoots(p.FindPaths))
	if err != nil {
		return nil, fmt.Errorf("file_permissions: apply (find) refused before any change: %v: %w", err, api.ErrRefused)
	}
	if len(files) == 0 {
		return &api.StepResult{Success: true, Detail: "file_permissions: find matched no files; nothing to apply"}, nil
	}
	paths := make([]string, len(files))
	for i, f := range files {
		paths[i] = f.Path
	}

	quoted := quoteAll(paths)
	var cmds []string
	if p.Owner != "" || p.Group != "" {
		// spec is shell-quoted: owner/group come from rule content, untrusted
		// on the apply path, so an unquoted "root; rm -rf /" would inject.
		spec := p.Owner
		if p.Group != "" {
			spec += ":" + p.Group
		}
		cmds = append(cmds, fmt.Sprintf("chown %s %s", shellQuote(spec), quoted))
	}
	if p.Mode != "" {
		// Mode may be absolute octal or symbolic (e.g. "o-r"); chmod accepts
		// both. Quoted for the same injection reason as the spec.
		cmds = append(cmds, fmt.Sprintf("chmod %s %s", shellQuote(p.Mode), quoted))
	}
	if len(cmds) == 0 {
		return &api.StepResult{Success: true, Detail: "file_permissions: no owner/group/mode to set"}, nil
	}

	// Refuse if a captured member has become a symbolic link since capture.
	// The check runs as its own commands, so the apply command keeps its size.
	if res, err := runGuardChunks(ctx, transport, paths, pathguard.Leaves); err != nil {
		return nil, fmt.Errorf("file_permissions: apply (find) transport error: %w", err)
	} else if !res.OK() {
		return &api.StepResult{
			Success: false,
			Detail:  fmt.Sprintf("file_permissions: apply (find) refused (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
		}, nil
	}
	res, err := transport.Run(ctx, strings.Join(cmds, " && "))
	if err != nil {
		return nil, fmt.Errorf("file_permissions: apply (find) transport error: %w", err)
	}
	if !res.OK() {
		return &api.StepResult{
			Success: false,
			Detail:  fmt.Sprintf("file_permissions: apply (find) failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
		}, nil
	}
	return &api.StepResult{
		Success: true,
		Detail:  fmt.Sprintf("file_permissions: applied to %d file(s) under %v", len(paths), p.FindPaths),
	}, nil
}

// rollbackFindBased restores each captured file's own prior owner/group/mode.
// Per-file (modes differ across the set), order-independent because the files
// are independent.
func (h *Handler) rollbackFindBased(ctx context.Context, transport api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	// Every recorded member is checked before the first restore, and a
	// pre-state that cannot be checked is refused before it is read as empty.
	files, err := checkPreStateMembers(pre, nil)
	if err != nil {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("file_permissions: rollback (find) refused before any change: %v", err),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	if len(files) == 0 {
		return &api.RollbackResult{Success: true, Detail: "file_permissions: nothing to rollback (no captured files)", ExecutedAt: time.Now().UTC()}, nil
	}
	// Every entry is built before anything runs, so a member whose owner
	// cannot be put back refuses the whole rollback before any change.
	cmds := make([]string, len(files))
	for i, f := range files {
		c, err := findRestoreEntry(f, i)
		if err != nil {
			return &api.RollbackResult{
				Success:    false,
				Detail:     fmt.Sprintf("file_permissions: rollback (find) refused before any change: %s: %v", shortPath(f.Path), err),
				ExecutedAt: time.Now().UTC(),
			}, nil
		}
		cmds[i] = c
	}
	// A member recorded with a name and no id (no release writes one) must
	// still resolve, checked read-only before the first restore.
	var nameChecks []string
	seenCheck := map[string]bool{}
	for _, f := range files {
		if c := shellcapture.NamesResolveCommand(f.Owner, f.Group, f.UID, f.GID); c != "" && !seenCheck[c] {
			seenCheck[c] = true
			nameChecks = append(nameChecks, c)
		}
	}
	if len(nameChecks) > 0 {
		res, runErr := transport.Run(ctx, strings.Join(nameChecks, " && "))
		if runErr != nil {
			return nil, fmt.Errorf("file_permissions: rollback (find) owner check transport error: %w", runErr)
		}
		if !res.OK() {
			return &api.RollbackResult{
				Success:    false,
				Detail:     "file_permissions: rollback (find) refused before any change: a recorded owner or group no longer exists on the host, and the pre-state has no numeric ids for it",
				ExecutedAt: time.Now().UTC(),
			}, nil
		}
	}
	// Refuse if a captured member has become a symbolic link since capture,
	// rather than chown and chmod whatever it now points to. Every member is
	// checked before the first is restored.
	paths := make([]string, len(files))
	for i, f := range files {
		paths[i] = f.Path
	}
	if res, err := runGuardChunks(ctx, transport, paths, pathguard.Leaves); err != nil {
		return nil, fmt.Errorf("file_permissions: rollback (find) transport error: %w", err)
	} else if !res.OK() {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("file_permissions: rollback (find) refused (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	// Each file restores independently, so the restore runs in commands that
	// each stay under the kernel's single-argument limit: one command for a
	// large selection could not be executed at all, leaving the host changed.
	// Each entry records its own completion in n, so a command that stops part
	// way reports exactly how many files it restored.
	entries := make([]string, len(cmds))
	for i, c := range cmds {
		entries[i] = fmt.Sprintf("%s && n=%d", c, i+1)
	}
	chunks := chunkCommands(entries, guardArgBudget-restoreWrapperBudget)
	restored := 0
	gone := map[int]bool{}
	for i, chunk := range chunks {
		nonce := markerNonce()
		res, err := transport.Run(ctx, restoreCommand(restored, nonce, chunk))
		if err == nil && res != nil {
			goneMembers(res.Stdout, len(files), gone)
		}
		failed := ""
		switch {
		case err != nil:
			failed = err.Error()
		case !res.OK():
			failed = fmt.Sprintf("exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
		}
		if failed == "" {
			restored += len(chunk)
			continue
		}
		var done int
		var known bool
		if err == nil {
			done, known = restoredMarker(res.Stdout, nonce, restored, restored+len(chunk))
		}
		if !known {
			// The command reported no progress: some of its files may have
			// been restored before it stopped. PartialRestore stays false:
			// the API reserves it for a restored primary state, and an
			// unrestored member means the files themselves are not back.
			return &api.RollbackResult{
				Success:        false,
				PartialRestore: false,
				Detail: fmt.Sprintf("file_permissions: rollback (find) restored at least %d and at most %d of %d file(s); command %d (of %d) failed (%s) without reporting its progress; the rest are not restored",
					restored, restored+len(chunk), len(files), i+1, len(chunks), failed),
				ExecutedAt: time.Now().UTC(),
			}, nil
		}
		return &api.RollbackResult{
			Success:        false,
			PartialRestore: false,
			Detail: fmt.Sprintf("file_permissions: rollback (find) restored %d of %d file(s); command %d (of %d) failed (%s); the remaining %d file(s) are not restored",
				done, len(files), i+1, len(chunks), failed, len(files)-done),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	return &api.RollbackResult{
		Success:    true,
		Detail:     restoredDetail(files, gone),
		ExecutedAt: time.Now().UTC(),
	}, nil
}

// goneMarker is what a restore entry prints, with the member's index, for a
// captured member that no longer exists.
const goneMarker = "kensa-removed-since-capture="

// goneMembers adds to gone the index of every member restore output
// reported removed since capture.
func goneMembers(stdout string, members int, gone map[int]bool) {
	for _, line := range strings.Split(stdout, "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(line), goneMarker)
		if !ok {
			continue
		}
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n < members {
			gone[n] = true
		}
	}
}

// restoredDetail is a successful find-based rollback's Detail. Members that
// no longer existed are listed, after removedMarker, as a JSON list the
// restoration equivalence reads.
func restoredDetail(files []fileState, gone map[int]bool) string {
	if len(gone) == 0 {
		return fmt.Sprintf("file_permissions: restored %d file(s) to captured pre-state", len(files))
	}
	paths := make([]string, 0, len(gone))
	for i, f := range files {
		if gone[i] {
			paths = append(paths, f.Path)
		}
	}
	list, _ := json.Marshal(paths)
	return fmt.Sprintf("file_permissions: restored %d file(s) to captured pre-state; %d captured file(s) no longer exist and had nothing to restore, %s%s",
		len(files)-len(paths), len(paths), removedMarker, list)
}

// findCommand builds `find <paths> [-type T] [-name N] <find_args> <suffix>`.
// Paths and -name are shell-quoted; find_args is spliced verbatim (it is
// shell-level find syntax, validated by validateFindArgs at decode).
func (h *Handler) findCommand(p *Params, suffix string) string {
	var b strings.Builder
	b.WriteString("find")
	// The cleaned roots, so find prints its members under the same roots
	// that are recorded and checked.
	for _, fp := range cleanRoots(p.FindPaths) {
		b.WriteString(" ")
		b.WriteString(shellQuote(fp))
	}
	if p.FindType != "" {
		b.WriteString(" -type ")
		b.WriteString(p.FindType)
	}
	if p.FindName != "" {
		b.WriteString(" -name ")
		b.WriteString(shellQuote(p.FindName))
	}
	if p.FindArgs != "" {
		b.WriteString(" ")
		b.WriteString(p.FindArgs)
	}
	b.WriteString(" ")
	b.WriteString(suffix)
	return b.String()
}

// parseFindStat parses stat output of NUL-terminated fields, six per member:
// mode, owner, uid, group, gid and the path last. Output that does not end in
// a NUL or does not divide into whole six-field records is an error, so
// capture refuses rather than records part of a member.
func parseFindStat(stdout string) ([]fileState, error) {
	out := []fileState{}
	// Fields are NUL-terminated, six per member, the path last. Transports
	// trim trailing newlines only, so the final NUL survives.
	if stdout == "" {
		return out, nil
	}
	if !strings.HasSuffix(stdout, "\x00") {
		return nil, fmt.Errorf("stat output does not end in a NUL (%d bytes)", len(stdout))
	}
	fields := strings.Split(strings.TrimSuffix(stdout, "\x00"), "\x00")
	if len(fields)%6 != 0 {
		return nil, fmt.Errorf("expected 6 stat fields per member, got %d fields", len(fields))
	}
	for i := 0; i < len(fields); i += 6 {
		mode := fields[i]
		if len(mode) < 4 {
			mode = strings.Repeat("0", 4-len(mode)) + mode
		}
		out = append(out, fileState{
			Mode: mode, Owner: fields[i+1], UID: fields[i+2],
			Group: fields[i+3], GID: fields[i+4], Path: fields[i+5],
		})
	}
	return out, nil
}

// cleanRoots returns the rule's find roots in their cleaned form, the form
// find prints its members under.
func cleanRoots(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = filepath.Clean(p)
	}
	return out
}

// hasDotDot reports whether p has a ".." component. Cleaning would remove
// it lexically, which is not where the kernel resolves it through a link.
func hasDotDot(p string) bool {
	for _, c := range strings.Split(p, "/") {
		if c == ".." {
			return true
		}
	}
	return false
}

func stringsToIfaces(ss []string) []interface{} {
	out := make([]interface{}, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// checkPreStateMembers returns a recorded find pre-state's members after
// checking them against its recorded roots, and refuses a pre-state that
// cannot be checked: one without recorded roots, as an earlier release wrote,
// or with a malformed root or member entry. When want is not nil, the recorded
// roots must also equal it, the rule's cleaned roots.
func checkPreStateMembers(pre *api.PreState, want []string) ([]fileState, error) {
	var raw []interface{}
	if pre != nil && pre.Data != nil {
		raw, _ = pre.Data["find_paths"].([]interface{})
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("the pre-state has no recorded find roots, so its members cannot be checked against them; restore these files by hand")
	}
	roots := make([]string, 0, len(raw))
	for _, r := range raw {
		s, ok := r.(string)
		if !ok || s == "" {
			return nil, fmt.Errorf("the pre-state has a malformed find root")
		}
		roots = append(roots, s)
	}
	if want != nil && !equalStrings(roots, want) {
		return nil, fmt.Errorf("the pre-state's find roots %v are not the rule's %v", roots, want)
	}
	files, err := capturedFiles(pre)
	if err != nil {
		return nil, err
	}
	if err := checkMembers(files, roots); err != nil {
		return nil, err
	}
	return files, nil
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// checkMembers refuses a member that find could not have selected: a path that
// is not absolute and canonical, or not under one of roots, or a mode that is
// not octal. It also refuses a name that is not valid UTF-8 or holds U+FFFD,
// since it cannot be recorded exactly.
func checkMembers(files []fileState, roots []string) error {
	for _, r := range roots {
		if !filepath.IsAbs(r) || filepath.Clean(r) != r {
			return fmt.Errorf("find root %q is not an absolute, canonical path", shortPath(r))
		}
	}
	for _, f := range files {
		p := f.Path
		if !utf8.ValidString(p) || strings.ContainsRune(p, utf8.RuneError) {
			return fmt.Errorf("member %q is not valid UTF-8 or holds U+FFFD, so it cannot be recorded exactly", shortPath(p))
		}
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return fmt.Errorf("member %q is not an absolute, canonical path", shortPath(p))
		}
		under := false
		for _, r := range roots {
			if p == r || strings.HasPrefix(p, strings.TrimSuffix(r, "/")+"/") {
				under = true
				break
			}
		}
		if !under {
			return fmt.Errorf("member %q is not under the find roots %v", shortPath(p), roots)
		}
		if f.Mode == "" || len(f.Mode) > 4 || strings.Trim(f.Mode, "01234567") != "" {
			return fmt.Errorf("member %q has a mode %q that is not octal", shortPath(p), f.Mode)
		}
	}
	return nil
}

// capturedFiles extracts the captured file states from a find-based PreState,
// in the in-memory shape (Apply, same run) or the JSON-reloaded shape
// (Rollback from `kensa rollback`). A missing list or a malformed entry is an
// error, never an empty selection.
func capturedFiles(pre *api.PreState) ([]fileState, error) {
	if pre == nil || pre.Data == nil {
		return nil, fmt.Errorf("the pre-state has no data")
	}
	raw, ok := pre.Data["files"].([]interface{})
	if !ok {
		return nil, fmt.Errorf("the pre-state's member list is missing or malformed")
	}
	out := make([]fileState, 0, len(raw))
	for i, e := range raw {
		m, ok := e.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("the pre-state's member %d is malformed", i)
		}
		var f fileState
		for k, dst := range map[string]*string{"path": &f.Path, "mode": &f.Mode, "owner": &f.Owner, "uid": &f.UID, "group": &f.Group, "gid": &f.GID} {
			v, present := m[k]
			if !present {
				continue
			}
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("the pre-state's member %d has a malformed %s", i, k)
			}
			*dst = s
		}
		if f.Path == "" {
			return nil, fmt.Errorf("the pre-state's member %d has no path", i)
		}
		out = append(out, f)
	}
	return out, nil
}

// isFindBasedPreState reports whether pre carries a find-based capture.
func isFindBasedPreState(pre *api.PreState) bool {
	if pre == nil || pre.Data == nil {
		return false
	}
	b, _ := pre.Data["find_based"].(bool)
	return b
}

// quoteAll shell-quotes each path and joins them with spaces, for a single
// chown/chmod over the whole set.
func quoteAll(paths []string) string {
	q := make([]string, len(paths))
	for i, p := range paths {
		q[i] = shellQuote(p)
	}
	return strings.Join(q, " ")
}

// guardArgBudget bounds the quoted paths in one guard command. Linux limits a
// single exec argument (MAX_ARG_STRLEN) to 128 KiB, and the shell transport
// passes a whole command as one argument to sh -c; the budget leaves room for
// the guard prelude.
const guardArgBudget = 96 * 1024

// restoreWrapperBudget is held back from guardArgBudget for the text
// restoreCommand puts around a run of entries, the guard prelude included and
// charged at its size after sudo quoting, so the whole command fits.
var restoreWrapperBudget = 128 + sudoCost(pathguard.Prelude())

// restoreMarker begins the line a restore command prints with the number of
// files restored so far, whether or not the command succeeds. The line also
// carries a random nonce per command, and only the last line with that nonce
// counts: output a tool or a shell startup file prints, which comes before
// the command's own final echo, cannot raise the count.
const restoreMarker = "KENSA_RESTORED_"

// markerNonce returns 16 random hex digits.
func markerNonce() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// restoreCommand runs entries (each "<restore> && n=<k>") in order from
// start, stopping at the first failure, then prints how far it got and exits
// with the failure's status. It runs in a subshell, so its exit ends only
// itself: the deadman pastes rollback commands into one script, where a
// top-level exit would end the script after the first successful command.
// The subshell defines the guard functions the entries call.
func restoreCommand(start int, nonce string, entries []string) string {
	return fmt.Sprintf("( %sn=%d; { %s; }; r=$?; echo %s%s=$n; exit $r )", pathguard.Prelude(), start, strings.Join(entries, " && "), restoreMarker, nonce)
}

// restoredMarker reads the count from the last line restoreCommand printed
// with nonce. It is trusted only when it lies within the command's own range.
func restoredMarker(stdout, nonce string, lo, hi int) (int, bool) {
	prefix := restoreMarker + nonce + "="
	lines := strings.Split(stdout, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if v, ok := strings.CutPrefix(strings.TrimSpace(lines[i]), prefix); ok {
			n, err := strconv.Atoi(v)
			if err == nil && n >= lo && n <= hi {
				return n, true
			}
			return 0, false
		}
	}
	return 0, false
}

// findRestoreEntry restores captured member i: its owner and group when
// they differ from the captured ones (restoreOwnerCommand), then its mode.
// A record without an owner or group restores the mode alone. A member whose
// exact path lstat reports does not exist (ENOENT) is not restored: the
// entry prints goneMarker with i and succeeds, since there is no attribute
// left to restore. Any other stat error, and any failure of the restore,
// fails the entry.
func findRestoreEntry(f fileState, i int) (string, error) {
	chmod := fmt.Sprintf("chmod %s \"$_kp\"", shellQuote(f.Mode))
	own, err := restoreOwnerCommand(f.Path, f.Owner, f.Group, f.UID, f.GID)
	if err != nil {
		return "", err
	}
	// The member's own link check runs in its own subshell inside this
	// entry's && chain, after the names check for a member recorded by name
	// only, so a refusal (exit 97) stops the chain inside the same command as
	// the chown and chmod it protects: the agent deadman runs each recorded
	// command alone and goes on after a failed one.
	guard := "( " + pathguard.Leaf(f.Path) + " )"
	// A member recorded with names only checks them first, in its own entry.
	if check := shellcapture.NamesResolveCommand(f.Owner, f.Group, f.UID, f.GID); check != "" {
		guard = check + " && " + guard
	}
	restore := guard + " && " + chmod
	if own != "" {
		restore = guard + " && " + own + " && " + chmod
	}
	// The path is bound once, for the existence test and the chmod, so the
	// entry holds no more copies of it than before the test was added.
	// stat does not follow a link (lstat), so a path that is now a symbolic
	// link, or any other type, exists and goes on to the restore, whose guard
	// refuses a link. Only "No such file or directory" (ENOENT) is a removed
	// member; any other stat error (a permission, or a parent that is no
	// longer a directory) fails the entry.
	return fmt.Sprintf(`{ _kp=%s; if _ks=$(LC_ALL=C stat -c %%F -- "$_kp" 2>&1); then %s; else case $_ks in *": No such file or directory") echo %s%d ;; *) printf 'kensa: cannot stat %%s: %%s\n' "$_kp" "$_ks" >&2; false ;; esac; fi; }`, shellQuote(f.Path), restore, goneMarker, i), nil
}

// restoreEntryCost is the size one member's restore entry, with its progress
// suffix at the largest member number, adds to a command after sudo quoting.
func restoreEntryCost(f fileState) int {
	// Capture records numeric ids for every member, so the entry builds; an
	// entry that could not is refused at rollback, before any change.
	e, _ := findRestoreEntry(f, maxFindFiles)
	return sudoCost(fmt.Sprintf("%s && n=%d", e, maxFindFiles)) + len(" && ")
}

// shortPath trims a path for a message.
func shortPath(p string) string {
	if len(p) <= 160 {
		return p
	}
	return p[:80] + "..." + p[len(p)-77:]
}

// sudoCost is the length s takes once the transport quotes it into
// sudo -n sh -c '…': each single quote becomes four bytes.
func sudoCost(s string) int { return len(s) + 3*strings.Count(s, "'") }

// runGuardChunks runs guard over paths as one or more commands, each within
// guardArgBudget, and stops at the first that does not succeed. A guard only
// reads, so splitting it changes no outcome; repeating the list inside the
// command it protects could push that command past the kernel's limit.
func runGuardChunks(ctx context.Context, transport api.Transport, paths []string, guard func([]string) string) (*api.CommandResult, error) {
	var res *api.CommandResult
	for _, chunk := range chunkByBytes(paths, guardArgBudget) {
		r, err := transport.Run(ctx, pathguard.Wrap(":", guard(chunk)))
		if err != nil {
			return nil, err
		}
		if !r.OK() {
			return r, nil
		}
		res = r
	}
	if res == nil {
		res = &api.CommandResult{}
	}
	return res, nil
}

// chunkByBytes splits paths into runs whose shell-quoted lengths stay within
// budget. A single path longer than budget is its own run.
func chunkByBytes(paths []string, budget int) [][]string {
	var out [][]string
	var cur []string
	size := 0
	for _, p := range paths {
		n := sudoCost(pathguard.Quote(p)) + 1
		if len(cur) > 0 && size+n > budget {
			out = append(out, cur)
			cur, size = nil, 0
		}
		cur = append(cur, p)
		size += n
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// chunkCommands groups per-file commands, joined with " && ", into runs whose
// length stays within budget. A single command longer than budget is its own
// run.
func chunkCommands(cmds []string, budget int) [][]string {
	var out [][]string
	var cur []string
	size := 0
	for _, c := range cmds {
		n := sudoCost(c) + len(" && ")
		if len(cur) > 0 && size+n > budget {
			out = append(out, cur)
			cur, size = nil, 0
		}
		cur = append(cur, c)
		size += n
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}
