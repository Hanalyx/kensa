package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// protectOutput keeps a closed stdout from ending remediate or rollback
// between two changes to a host, and keeps a stderr that was closed before
// the command started from reaching any process it starts. It returns the
// function that undoes it.
//
// stdout moves to a duplicate descriptor. The Go runtime ends the process
// for a write to a pipe whose reader is gone only on descriptors 1 and 2; on
// any other, the write fails with EPIPE and the command goes on to record
// what it did. No child process is given stdout.
//
// stderr stays on its descriptor, because the agent subprocess is given it
// directly (see dispatcher.Options.Stderr), and moving it would only move the
// broken pipe to that child, which a write to it would end part way through a
// transaction. When the reader is already gone, descriptor 2 is pointed at
// /dev/null instead, for this process and every child; nothing could read it.
// A stderr whose reader goes away after the start still ends the process at
// its next write, and so does one that shares its pipe with stdout (2>&1 |
// head) once that pipe's reader is gone.
func protectOutput() (restore func()) {
	if readerGone(os.Stderr) {
		if null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err == nil {
			_ = unix.Dup3(int(null.Fd()), int(os.Stderr.Fd()), 0)
			_ = null.Close()
		}
	}
	out := os.Stdout
	fd, err := unix.FcntlInt(out.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return func() {}
	}
	os.Stdout = os.NewFile(uintptr(fd), out.Name())
	return func() {
		moved := os.Stdout
		os.Stdout = out
		_ = moved.Close()
	}
}

// readerGone reports whether f is a pipe or socket no one can read any more.
func readerGone(f *os.File) bool {
	fds := []unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLOUT}}
	n, err := unix.Poll(fds, 0)
	return err == nil && n == 1 && fds[0].Revents&(unix.POLLERR|unix.POLLHUP) != 0
}
