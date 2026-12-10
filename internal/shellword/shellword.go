// Package shellword quotes one word for a POSIX shell, so a command Kensa
// prints runs as printed when pasted.
package shellword

import "strings"

// Quote returns s unchanged when it holds only characters from a
// conservative safe set, and otherwise s in single quotes, each single
// quote in s closing the quotes, escaped, and reopening them. The empty
// string is quoted.
func Quote(s string) string {
	safe := s != ""
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("@%+=:,./_-", r)) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
