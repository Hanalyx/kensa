package configset

import (
	"fmt"
	"strings"

	"github.com/Hanalyx/kensa/internal/pathguard"
)

// Keep the old single-line record readable. A legacy capture cannot
// authorize restoring its one saved value over several current entries.
func savedLines(data map[string]any, key string) ([]string, error) {
	first, ok := data["prior_line"].(string)
	if !ok {
		return nil, fmt.Errorf("missing prior line")
	}
	lines := []string{first}
	if raw, found := data["prior_lines"]; found {
		values, ok := raw.([]any)
		if !ok || len(values) < 2 {
			return nil, fmt.Errorf("invalid prior lines")
		}
		lines = make([]string, len(values))
		for i, v := range values {
			lines[i], _ = v.(string)
		}
		if lines[0] != first {
			return nil, fmt.Errorf("inconsistent first line")
		}
	}
	re, err := activeLineRegex(key)
	if err != nil {
		return nil, err
	}
	for _, line := range lines {
		if strings.ContainsAny(line, "\x00\n") || !re.MatchString(line) {
			return nil, fmt.Errorf("invalid prior line")
		}
	}
	return lines, nil
}

// sed replacements have different quoting rules from regular expressions.
func replacement(line string) string {
	return strings.NewReplacer(`\`, `\\`, `&`, `\&`, `|`, `\|`).Replace(line)
}

// Limit the complete script, allowing for the SSH sudo wrapper's quoting
// and leaving headroom below Linux's 128 KiB argument limit. Check this at
// capture, before a change that could not be undone over direct SSH.
const rollbackBudget = 96 * 1024

func restoreCommand(file, key string, lines []string) (string, error) {
	pattern := shellPattern(key)
	var script strings.Builder
	// Each substitution advances to the next search on success. The last
	// loop copies the rest verbatim. sed's n preserves a missing final LF.
	for i, line := range lines {
		if i > 0 {
			fmt.Fprintf(&script, ":next%d\nn\n", i)
		}
		fmt.Fprintf(&script, "s|%s.*|%s|\nt next%d\n", pattern, replacement(line), i+1)
		if i == 0 {
			script.WriteString("b\n")
		} else {
			fmt.Fprintf(&script, "b next%d\n", i)
		}
		if script.Len() > rollbackBudget {
			return "", fmt.Errorf("restore command too large")
		}
	}
	fmt.Fprintf(&script, ":next%d\nn\nb next%d", len(lines), len(lines))
	cmd := fmt.Sprintf(`count=$(LC_ALL=C grep -acE %s %s) && [ "$count" = %d ] && LC_ALL=C sed -i -E %s %s`, shellEscape(pattern), shellEscape(file), len(lines), shellEscape(script.String()), shellEscape(file))
	cmd = pathguard.Wrap(cmd, pathguard.Leaf(file))
	if len(cmd)+3*strings.Count(cmd, "'") > rollbackBudget {
		return "", fmt.Errorf("restore command too large")
	}
	return cmd, nil
}

func shellPattern(key string) string {
	return "^[[:blank:]]*" + sedEscape(key) + "[[:blank:]=]"
}
