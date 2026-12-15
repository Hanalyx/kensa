// Package diagnostic writes best-effort status messages for the Linux agent.
// Diagnostic delivery must never wait for a pipe reader or a socket peer.
package diagnostic

import "os"

// Stderr accepts diagnostics even when the sink is unavailable. A full pipe
// drops a message. No writer goroutine or retry queue survives the attempt.
type Stderr struct{}

func (Stderr) Write(p []byte) (int, error) {
	if raw, err := os.Stderr.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) { write(int(fd), p) })
	}
	return len(p), nil
}

// Println attempts one line on stderr.
func Println(message string) {
	_, _ = (Stderr{}).Write([]byte(message + "\n"))
}
