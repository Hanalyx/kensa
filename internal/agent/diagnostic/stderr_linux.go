package diagnostic

import (
	"strconv"

	"golang.org/x/sys/unix"
)

func write(fd int, p []byte) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFCHR:
		// Only reopen terminal devices. Never acquire a controlling tty.
		if _, err := unix.IoctlGetTermios(fd, unix.TCGETS); err != nil {
			return
		}
		fallthrough
	case unix.S_IFIFO:
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if err != nil || flags&unix.O_ACCMODE == unix.O_RDONLY {
			return
		}
		// SetNonblock on stderr or a dup would change flags shared with
		// the parent. Reopen with a private file description.
		// Use write(2) directly so Go cannot poll and retry EAGAIN.
		out, err := unix.Open("/proc/self/fd/"+strconv.Itoa(fd), unix.O_WRONLY|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if err != nil {
			return
		}
		defer unix.Close(out)
		var dest unix.Stat_t
		if unix.Fstat(out, &dest) != nil || dest.Dev != st.Dev || dest.Ino != st.Ino {
			return
		}
		_, _ = unix.Write(out, p)
	case unix.S_IFSOCK:
		_ = unix.Send(fd, p, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
	case unix.S_IFREG:
		// Preserve the caller's offset and append semantics for log files.
		_, _ = unix.Write(fd, p)
	}
}
