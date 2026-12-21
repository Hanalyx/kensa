// Package configset implements the config_set handler: set a key-value
// pair in a configuration file, supporting three separator styles
// ("=", " = ", " "). Capture records the prior lines for exact rollback.
// Spec: specs/handlers/config_set.spec.yaml.
package configset

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/fsatomic"
	"github.com/Hanalyx/kensa/internal/pathguard"
	"github.com/Hanalyx/kensa/internal/prestate"
	"github.com/Hanalyx/kensa/internal/valueguard"
)

// mechanism is the canonical handler name.
const mechanism = "config_set"

// separatorValues is the SSOT for accepted config_set separators. The rule
// value-domain validator consumes it via SeparatorValues() so the handler's
// accepted set and the validator's allowed set cannot drift apart.
var separatorValues = []string{"=", " = ", " "}

// validSeparators lists the accepted separator values, derived from
// separatorValues so there is a single source.
var validSeparators = func() map[string]bool {
	m := make(map[string]bool, len(separatorValues))
	for _, s := range separatorValues {
		m[s] = true
	}
	return m
}()

// SeparatorValues returns the accepted config_set separator values in a stable
// order. It is the single source of truth for the rule value-domain validator.
func SeparatorValues() []string { return append([]string(nil), separatorValues...) }

// Params is the decoded parameter struct for the config_set mechanism.
type Params struct {
	// File is the absolute path of the configuration file, decoded from the
	// rule's `path` param (internal/mechanism). Required.
	File string
	// Key is the configuration key to set. Required.
	Key string
	// Value is the desired value. Required.
	Value string
	// Separator is the key-value separator style. One of "=", " = ",
	// " ". Defaults to "=" when omitted.
	Separator string
}

var (
	errMissingPath  = errors.New("config_set: params missing required 'path'")
	errMissingKey   = errors.New("config_set: params missing required 'key'")
	errMissingValue = errors.New("config_set: params missing required 'value'")
)

// decodeParams converts api.Params into the typed Params struct.
//
// The file path is read from the `path` rule param, the canonical name in the
// mechanism param contract (internal/mechanism) and the name the rule corpus
// uses. Only this input key changed in the alignment; the captured
// pre-state format and the Apply/Rollback logic are unchanged.
func decodeParams(p api.Params) (*Params, error) {
	if p == nil {
		return nil, errMissingPath
	}
	file, err := requireString(p, "path", errMissingPath)
	if err != nil {
		return nil, err
	}
	key, err := requireString(p, "key", errMissingKey)
	if err != nil {
		return nil, err
	}
	value, err := requireString(p, "value", errMissingValue)
	if err != nil {
		return nil, err
	}

	sep := "="
	if v, ok := p["separator"]; ok {
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("config_set: 'separator' must be a string")
		}
		if !validSeparators[s] {
			return nil, fmt.Errorf("config_set: 'separator' must be one of %q, %q, %q; got %q", "=", " = ", " ", s)
		}
		sep = s
	}
	// Key and value are written into a "key<sep>value" line and spliced into a
	// root-run sed on the shell path (sedEscape does not neutralize newlines).
	// Reject control characters so neither can inject a line or break the sed
	// (the sedEscape newline gap).
	if err := valueguard.NoControlCharsIn(map[string]string{
		"config_set key": key, "config_set value": value,
	}); err != nil {
		return nil, err
	}
	return &Params{File: file, Key: key, Value: value, Separator: sep}, nil
}

// requireString extracts a non-empty string field from api.Params.
func requireString(p api.Params, key string, missing error) (string, error) {
	v, ok := p[key]
	if !ok {
		return "", missing
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return "", missing
	}
	return s, nil
}

// Handler implements the config_set mechanism.
type Handler struct{}

// New returns a fresh Handler.
func New() *Handler { return &Handler{} }

// Name returns the mechanism identifier "config_set".
func (h *Handler) Name() string { return mechanism }

// Capturable reports true.
func (h *Handler) Capturable() bool { return true }

// Apply sets key=value in the target file. If the key already
// exists, the matching line is replaced. If absent, the line is appended.
//
// Agent-mode uses Go's
// regexp package + fsatomic.AtomicReplace for crash-safe line
// rewrites. The Go pattern mirrors sed's
// `^[[:space:]]*KEY[[:space:]=]` semantics: line-start, optional
// leading whitespace, literal key, then space-or-equals. Active
// lines (no leading `#`) are replaced; commented lines are left
// alone. Behavioral-parity tests cover the sed semantics this
// path replicates.
//
// Per spec C-01, apply is idempotent.
func (h *Handler) Apply(ctx context.Context, transport api.Transport, params api.Params, _ *api.PreState) (*api.StepResult, error) {
	p, err := decodeParams(params)
	if err != nil {
		return nil, err
	}
	if vErr := fsatomic.ValidatePath(p.File); vErr != nil {
		return &api.StepResult{
			Success: false,
			Detail:  fmt.Sprintf("config_set: %v", vErr),
		}, nil
	}

	targetLine := p.Key + p.Separator + p.Value

	if afs, ok := transport.(fsatomic.Transport); ok {
		// Agent-mode: Go regex + fsatomic.AtomicReplace.
		original, readErr := os.ReadFile(p.File)
		if readErr != nil {
			return &api.StepResult{
				Success: false,
				Detail:  fmt.Sprintf("config_set: read %s: %v", p.File, readErr),
			}, nil
		}
		newContent, changed, replaceErr := setKeyInContent(string(original), p.Key, targetLine)
		if replaceErr != nil {
			return &api.StepResult{
				Success: false,
				Detail:  fmt.Sprintf("config_set: rewrite %s: %v", p.File, replaceErr),
			}, nil
		}
		if !changed && string(original) == newContent {
			// Idempotent: file already has the desired line.
			return &api.StepResult{
				Success: true,
				Detail:  fmt.Sprintf("config_set: %s already had %s%s%s (no change)", p.File, p.Key, p.Separator, p.Value),
			}, nil
		}
		// Preserve the file's existing mode.
		info, statErr := os.Stat(p.File)
		if statErr != nil {
			return &api.StepResult{
				Success: false,
				Detail:  fmt.Sprintf("config_set: stat %s: %v", p.File, statErr),
			}, nil
		}
		// `fsatomic.FileModeBits` preserves setuid/setgid/sticky
		// in addition to the 9 perm bits. A plain `& 0o7777`
		// would silently drop them because Go encodes those
		// special bits in HIGH positions (1<<22, 1<<23, 1<<20),
		// outside the 0o7777 mask. Sed -i preserves all 12.
		if err := afs.AtomicReplace(ctx, p.File, fsatomic.FileModeBits(info.Mode()), []byte(newContent)); err != nil {
			return &api.StepResult{
				Success: false,
				Detail:  fmt.Sprintf("config_set: AtomicReplace %s: %v", p.File, err),
			}, nil
		}
		return &api.StepResult{
			Success: true,
			Detail:  fmt.Sprintf("config_set: atomically set %s%s%s in %s", p.Key, p.Separator, p.Value, p.File),
		}, nil
	}

	// Direct-SSH fallback: shell pipeline.
	sedPattern := shellPattern(p.Key)
	sedReplace := fmt.Sprintf("s|%s.*|%s|", sedPattern, replacement(targetLine))
	cmd := fmt.Sprintf(
		`if LC_ALL=C grep -aqE %s %s; then `+
			`LC_ALL=C sed -i -E %s %s; `+
			`elif [ "$?" = 1 ]; then printf '%%s\n' %s >> %s; else exit 2; fi`,
		shellEscape(sedPattern),
		shellEscape(p.File),
		shellEscape(sedReplace),
		shellEscape(p.File),
		shellEscape(targetLine),
		shellEscape(p.File),
	)
	cmd = pathguard.Wrap(cmd, pathguard.Leaf(p.File), pathguard.IdentityKept(p.File))

	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("config_set: apply transport error: %w", err)
	}
	if !res.OK() {
		return &api.StepResult{
			Success: false,
			Detail:  fmt.Sprintf("config_set: apply failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
		}, nil
	}
	return &api.StepResult{
		Success: true,
		Detail:  fmt.Sprintf("config_set: set %s%s%s in %s", p.Key, p.Separator, p.Value, p.File),
	}, nil
}

// activeLineRegex builds the Go regexp that matches the sed
// pattern `^[[:space:]]*KEY[[:space:]=]` per-line. Returns
// the compiled regex (multi-line mode set via (?m)).
//
// Sed `-E` with default `LC_ALL=C` interprets `[[:space:]]`
// as exactly `\t` and ` `. Go's `[[:space:]]` matches the
// broader set `\t\n\v\f\r ` per regexp/syntax — divergence
// on CRLF files (where `\r` would match in Go but not sed).
// Spelling the class as `[\t ]` makes the Go regex
// byte-equivalent to sed's intent and fixes the post-merge
// security review's P1-5 divergence.
//
// Sed `^` = line-start under -E with default delimiter;
// Go needs (?m). Key is regexp.QuoteMeta'd to handle dotted
// keys safely.
func activeLineRegex(key string) (*regexp.Regexp, error) {
	pat := `(?m)^[\t ]*` + regexp.QuoteMeta(key) + `[\t =].*$`
	return regexp.Compile(pat)
}

// setKeyInContent applies the config_set transformation to
// `content`: if an active (non-commented) line matching `key`
// exists, replace it (all matches; matches sed behavior) with
// `targetLine`. If no match, append `targetLine` (plus a
// trailing newline if needed). Returns (newContent, changed,
// err) — `changed` is true iff bytes differ from input.
//
// Preserves byte-exact content for non-matching lines
// including their line endings (CRLF preserved per FMA Q1.c).
func setKeyInContent(content, key, targetLine string) (string, bool, error) {
	re, err := activeLineRegex(key)
	if err != nil {
		return "", false, err
	}
	// First check if any match exists. ReplaceAllString
	// returns the unchanged string if no match; we want to
	// distinguish that from the all-matches-replaced case
	// so we can append in the no-match branch.
	matches := re.FindAllStringIndex(content, -1)
	if len(matches) > 0 {
		// Replace every matching line with targetLine.
		// Note: targetLine MAY contain regex metacharacters
		// (e.g., $ in `EnableX $value`). ReplaceAllString
		// expands `$N` references; use ReplaceAllLiteralString
		// to disable expansion.
		newContent := re.ReplaceAllLiteralString(content, targetLine)
		return newContent, newContent != content, nil
	}
	// No match — append. Preserve existing trailing-newline
	// state per FMA Q1.b: if content ends with \n, append
	// targetLine + \n; if content has no trailing newline,
	// add a newline before appending so the new line is on
	// its own line.
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	return content + targetLine + "\n", true, nil
}

// Capture records the prior state of the key in the file. Returns
// ErrCaptureIncomplete if the file does not exist.
// When the key is present, line_existed=true and prior_line contains the
// first match. For repeated keys prior_lines holds every match in order.
func (h *Handler) Capture(ctx context.Context, transport api.Transport, params api.Params) (*api.PreState, error) {
	p, err := decodeParams(params)
	if err != nil {
		return nil, err
	}

	// Check file existence first; fail early on absent config files.
	// -a: without it, in a UTF-8 locale grep treats a line holding bytes that
	// are not valid UTF-8 as binary and, depending on its version, prints a
	// "Binary file ... matches" message or nothing in its place, so Capture
	// recorded a wrong prior line. With -a the line's bytes are captured as
	// they are, and the engine refuses them before any change
	// (engine-transaction spec C-24).
	cmd := fmt.Sprintf(
		`if [ ! -e %[1]s ]; then printf '__KENSA_NOFILE__\n'; `+
			`else LC_ALL=C grep -aE %[2]s %[1]s || `+
			`{ [ "$?" = 1 ] && printf '__KENSA_ABSENT__\n'; }; fi`,
		shellEscape(p.File),
		shellEscape(shellPattern(p.Key)),
	)
	if _, agent := transport.(fsatomic.Transport); !agent {
		// sed -i replaces a symbolic link with a regular file and leaves the
		// file it pointed to unedited; refuse a linked target before any step.
		cmd = pathguard.Wrap(cmd, pathguard.Leaf(p.File), pathguard.IdentityKept(p.File))
	}
	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("config_set: capture transport error: %w", err)
	}
	if !res.OK() {
		return nil, fmt.Errorf("config_set: capture failed for %s: %w (stderr: %s)",
			p.File, api.ErrCaptureIncomplete, strings.TrimSpace(res.Stderr))
	}

	stdout := strings.TrimSuffix(res.Stdout, "\n")
	switch stdout {
	case "__KENSA_NOFILE__":
		return nil, fmt.Errorf("config_set: capture failed for %s: %w (file does not exist)",
			p.File, api.ErrCaptureIncomplete)
	case "__KENSA_ABSENT__":
		return &api.PreState{
			Mechanism:  mechanism,
			Capturable: true,
			CapturedAt: time.Now().UTC(),
			Data: map[string]interface{}{
				"file":         p.File,
				"key":          p.Key,
				"separator":    p.Separator,
				"line_existed": false,
				"prior_line":   "",
			},
		}, nil
	default:
		if len(stdout) > rollbackBudget || strings.ContainsRune(stdout, 0) {
			return nil, fmt.Errorf("config_set: invalid or oversized prior lines: %w", api.ErrCaptureIncomplete)
		}
		lines := strings.Split(stdout, "\n")
		if _, err := restoreCommand(p.File, p.Key, lines); err != nil {
			return nil, fmt.Errorf("config_set: %w: %v", api.ErrCaptureIncomplete, err)
		}
		data := map[string]any{"file": p.File, "key": p.Key, "separator": p.Separator, "line_existed": true, "prior_line": lines[0]}
		if len(lines) > 1 {
			values := make([]any, len(lines))
			for i, line := range lines {
				values[i] = line
			}
			data["prior_lines"] = values
		}
		return &api.PreState{Mechanism: mechanism, Capturable: true, CapturedAt: time.Now().UTC(), Data: data}, nil
	}
}

// DescribePreState renders the captured setting as one line: the prior
// config line when the key was set, and which file was searched when it was
// not. The prior line is the value an operator is actually asking for
// ("PASS_MAX_DAYS 99999"), so it is rendered — through [prestate.Line], which
// elides anything file-shaped AND redacts a value whose adjacent key names a
// credential. The latter is not optional here: this mechanism renders an
// arbitrary line from a host config file, and a review of this code on a fleet
// host produced "BindPassword secret-hunter2-abc" from exactly this path.
func (h *Handler) DescribePreState(pre *api.PreState) string {
	file := prestate.Field(pre.Data, "file", "")
	key := prestate.Field(pre.Data, "key", "key")
	existed, known := prestate.Bool(pre.Data, "line_existed")
	if !known {
		return prestate.Join(key, "prior state not captured", inFile(file))
	}
	if !existed {
		return prestate.Join(key+" not set", inFile(file))
	}
	line := prestate.LineField(pre.Data, "prior_line", "")
	if line == "" {
		return prestate.Join(key+" set (prior line not captured)", inFile(file))
	}
	return prestate.Join(line, inFile(file))
}

// inFile renders the "in /etc/login.defs" tail, or nothing when the capture
// did not record a file.
func inFile(file string) string {
	if file == "" {
		return ""
	}
	return "in " + file
}

// Rollback restores the prior line state per spec C-03.
// When line_existed=true, the current key line is replaced with prior_line
// using sed. When line_existed=false, the line appended by Apply is removed.
func (h *Handler) Rollback(ctx context.Context, transport api.Transport, pre *api.PreState) (*api.RollbackResult, error) {
	if pre == nil || pre.Data == nil {
		return nil, errors.New("config_set: rollback called with nil pre-state")
	}
	file, _ := pre.Data["file"].(string)
	key, _ := pre.Data["key"].(string)
	lineExisted, known := pre.Data["line_existed"].(bool)
	if !known {
		return nil, errors.New("config_set: missing line_existed")
	}
	var lines []string
	if lineExisted {
		var err error
		lines, err = savedLines(pre.Data, key)
		if err != nil {
			return nil, fmt.Errorf("config_set: %w", err)
		}
	} else if _, present := pre.Data["prior_lines"]; present {
		return nil, errors.New("config_set: unexpected prior lines")
	}

	if file == "" || key == "" {
		return nil, errors.New("config_set: pre-state missing 'file' or 'key'")
	}

	// Agent-mode uses Go regex +
	// AtomicReplace for symmetric line-oriented rollback.
	// The capture contract is preserved: capture records
	// `prior_line` (the matching line as it was pre-Apply),
	// not full file content. Rollback uses Go regex to find
	// the current key line and restore (or remove) it.
	if afs, ok := transport.(fsatomic.Transport); ok {
		original, readErr := os.ReadFile(file)
		if readErr != nil {
			return &api.RollbackResult{
				Success:    false,
				Detail:     fmt.Sprintf("config_set: rollback read %s: %v", file, readErr),
				ExecutedAt: time.Now().UTC(),
			}, nil
		}
		var newContent string
		var rewriteErr error
		if lineExisted {
			// Replace current key line(s) with priorLine.
			re, reErr := activeLineRegex(key)
			if reErr != nil {
				rewriteErr = reErr
			} else {
				if len(re.FindAllIndex(original, len(lines)+1)) != len(lines) {
					return &api.RollbackResult{Success: false, Detail: "config_set: active line count differs from capture", ExecutedAt: time.Now().UTC()}, nil
				}
				i := 0
				newContent = re.ReplaceAllStringFunc(string(original), func(string) string { line := lines[i]; i++; return line })
			}
		} else {
			// Remove the line that Apply appended. The
			// appended line is an active key line by
			// construction (Apply wrote targetLine without
			// leading whitespace or `#`). Replace the entire
			// matching line including its trailing newline so
			// the file doesn't grow blank-lines on each
			// Apply/Rollback cycle.
			removeRe, removeErr := regexp.Compile(`(?m)^[\t ]*` + regexp.QuoteMeta(key) + `[\t =].*\n?`)
			matchCount := 0
			if removeErr == nil {
				matchCount = len(removeRe.FindAllIndex(original, 2))
			}
			switch {
			case removeErr != nil:
				rewriteErr = removeErr
			case matchCount == 0:
				return &api.RollbackResult{
					Success:    true,
					Detail:     fmt.Sprintf("config_set: %s was already absent", key),
					ExecutedAt: time.Now().UTC(),
				}, nil
			case matchCount > 1:
				return &api.RollbackResult{Success: false, Detail: "config_set: appended line count differs from capture", ExecutedAt: time.Now().UTC()}, nil
			default:
				newContent = removeRe.ReplaceAllString(string(original), "")
			}
		}
		if rewriteErr != nil {
			return &api.RollbackResult{
				Success:    false,
				Detail:     fmt.Sprintf("config_set: rollback regex %s: %v", file, rewriteErr),
				ExecutedAt: time.Now().UTC(),
			}, nil
		}
		info, statErr := os.Stat(file)
		if statErr != nil {
			return &api.RollbackResult{
				Success:    false,
				Detail:     fmt.Sprintf("config_set: rollback stat %s: %v", file, statErr),
				ExecutedAt: time.Now().UTC(),
			}, nil
		}
		// `fsatomic.FileModeBits` preserves setuid/setgid/sticky
		// (see Apply for the same fix).
		if err := afs.AtomicReplace(ctx, file, fsatomic.FileModeBits(info.Mode()), []byte(newContent)); err != nil {
			return &api.RollbackResult{
				Success:    false,
				Detail:     fmt.Sprintf("config_set: rollback AtomicReplace %s: %v", file, err),
				ExecutedAt: time.Now().UTC(),
			}, nil
		}
		return &api.RollbackResult{
			Success:    true,
			Detail:     fmt.Sprintf("config_set: atomically rolled back %s (line_existed=%v)", file, lineExisted),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}

	// Direct-SSH fallback: shell pipeline.
	sedPattern := shellPattern(key)

	var cmd string
	if lineExisted {
		var err error
		cmd, err = restoreCommand(file, key, lines)
		if err != nil {
			return nil, fmt.Errorf("config_set: %w", err)
		}
	} else {
		cmd = fmt.Sprintf(
			`count=$(LC_ALL=C grep -acE %s %s); status=$?; `+
				`if [ "$status" -gt 1 ]; then exit "$status"; `+
				`elif [ "$count" = 0 ]; then :; `+
				`elif [ "$count" = 1 ]; then LC_ALL=C sed -i -E %s %s; `+
				`else exit 1; fi`,
			shellEscape(sedPattern), shellEscape(file),
			shellEscape(fmt.Sprintf("/%s/d", sedPattern)), shellEscape(file),
		)
		cmd = pathguard.Wrap(cmd, pathguard.Leaf(file))
	}

	res, err := transport.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("config_set: rollback transport error: %w", err)
	}
	if !res.OK() {
		return &api.RollbackResult{
			Success:    false,
			Detail:     fmt.Sprintf("config_set: rollback failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr)),
			ExecutedAt: time.Now().UTC(),
		}, nil
	}
	return &api.RollbackResult{
		Success:    true,
		Detail:     fmt.Sprintf("config_set: restored %s in %s (line_existed=%v)", key, file, lineExisted),
		ExecutedAt: time.Now().UTC(),
	}, nil
}

// sedEscape escapes characters that have special meaning in basic sed
// patterns and replacement strings. Covers the common config-key chars.
func sedEscape(s string) string {
	// Escape pipe (our delimiter), backslash, dot, brackets, plus,
	// question mark, caret (within bracket), dollar in replacement.
	r := strings.NewReplacer(
		`\`, `\\`,
		`|`, `\|`,
		`.`, `\.`,
		`[`, `\[`,
		`]`, `\]`,
		`^`, `\^`,
		`$`, `\$`,
		`*`, `\*`,
		`+`, `\+`,
		`?`, `\?`,
		`(`, `\(`,
		`)`, `\)`,
	)
	return r.Replace(s)
}

// shellEscape wraps s in single quotes for safe shell inclusion.
func shellEscape(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
