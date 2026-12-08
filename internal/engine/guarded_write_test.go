package engine_test

import "strings"

// isContentWrite reports whether command writes content to target with the
// file mechanisms' printf form. A write may follow the path guard's shell
// prelude, so the printf need not open the command; it must start a line.
func isContentWrite(command, target string) bool {
	const write = "printf '%s' "
	for i := strings.Index(command, write); i >= 0; {
		if i == 0 || command[i-1] == '\n' {
			return strings.Contains(command[i:], target)
		}
		next := strings.Index(command[i+1:], write)
		if next < 0 {
			return false
		}
		i += 1 + next
	}
	return false
}
