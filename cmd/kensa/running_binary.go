package main

import (
	"fmt"
	"os"
	"runtime"
	"sync"
)

// heldBinary keeps the running binary open for the life of the process. A
// closed file would let its descriptor number be reused by another file.
var heldBinary *os.File

// runningBinary names the kensa binary that is running, for OpenAgent to hash
// and push. It is never os.Args[0], which names a file relative to the
// current directory when kensa is started through PATH.
//
// On Linux it opens /proc/self/exe once and returns /proc/<pid>/fd/<n> for
// that open file. The digest, read in this process, and the upload, read by
// scp in a child process, both open that path. Both reach the inode that is
// running, which Linux refuses to open for writing while it runs (ETXTBSY),
// and replacing the file at kensa's path does not change it. If
// /proc/self/exe cannot be opened, nothing is sent. Elsewhere it is
// os.Executable().
var runningBinary = sync.OnceValues(func() (string, error) {
	return openRunningBinary(runtime.GOOS, os.Open)
})

// openRunningBinary is runningBinary with the platform and the open call as
// parameters, for tests.
func openRunningBinary(goos string, open func(string) (*os.File, error)) (string, error) {
	if goos != "linux" {
		exe, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("cannot find the running kensa binary to push, so nothing was sent: %w", err)
		}
		return exe, nil
	}
	f, err := open("/proc/self/exe")
	if err != nil {
		return "", fmt.Errorf("cannot open the running kensa binary at /proc/self/exe, so nothing was sent: %w", err)
	}
	heldBinary = f
	return fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), f.Fd()), nil
}
