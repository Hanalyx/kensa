//go:build !linux

package diagnostic

// Agent process ownership is unavailable on other platforms.
func write(int, []byte) {}
