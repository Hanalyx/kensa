package main

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// markAgentFDs runs first in runAgent. It is a variable so a test can see
// that the agent refuses to start when it fails.
var markAgentFDs = markInheritedFDsCloseOnExec

// closeRangeCloexec marks every descriptor from 3 up close-on-exec in one
// call. A variable so a test can take the fallback on a newer kernel.
var closeRangeCloexec = func() error {
	return unix.CloseRange(3, math.MaxUint32, unix.CLOSE_RANGE_CLOEXEC)
}

// markInheritedFDsCloseOnExec marks every descriptor above 2 close-on-exec.
//
// The start script runs the agent as /proc/self/fd/3 from an unlinked copy
// of the cached binary, and a shell leaves fd 3 open across exec. Go starts
// a command with every descriptor not marked close-on-exec, so without this
// each command the agent runs would hold the copy open. close_range with
// CLOSE_RANGE_CLOEXEC needs Linux 5.11; on an older kernel, such as EL8's
// 4.18, each descriptor listed in /proc/self/fd is marked instead.
func markInheritedFDsCloseOnExec() error {
	rerr := closeRangeCloexec()
	if rerr == nil {
		return nil
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return fmt.Errorf("agent: cannot mark inherited descriptors close-on-exec (close_range: %v): %w", rerr, err)
	}
	for _, e := range entries {
		fd, convErr := strconv.Atoi(e.Name())
		if convErr != nil || fd <= 2 {
			continue
		}
		// The descriptor ReadDir used for the listing is closed by now;
		// marking a closed number fails harmlessly.
		syscall.CloseOnExec(fd)
	}
	return nil
}
