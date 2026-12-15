package diagnostic

import (
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestDiagnosticBackpressure(t *testing.T) {
	for _, name := range []string{"pipe", "socket"} {
		t.Run(name, func(t *testing.T) {
			var pair [2]int
			var err error
			if name == "pipe" {
				err = unix.Pipe2(pair[:], unix.O_CLOEXEC)
			} else {
				pair, err = unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
			}
			if err != nil {
				t.Fatal(err)
			}
			r, w := pair[0], pair[1]
			defer unix.Close(r)
			defer unix.Close(w)

			write(w, []byte("ready"))
			if err := unix.SetNonblock(r, true); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4096)
			if n, err := unix.Read(r, buf); err != nil || n != 5 || string(buf[:n]) != "ready" {
				t.Fatalf("writable sink got %d bytes, err %v", n, err)
			}

			if err := unix.SetNonblock(w, true); err != nil {
				t.Fatal(err)
			}
			for {
				_, err := unix.Write(w, buf)
				if err == unix.EAGAIN {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := unix.SetNonblock(w, false); err != nil {
				t.Fatal(err)
			}

			count := func() int {
				files, err := os.ReadDir("/proc/self/fd")
				if err != nil {
					t.Fatal(err)
				}
				return len(files)
			}
			before := count()
			done := make(chan struct{})
			go func() {
				defer close(done)
				for range 128 {
					write(w, []byte("busy"))
				}
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("write stalled on undrained stderr")
			}
			if after := count(); after != before {
				t.Errorf("descriptor count changed from %d to %d", before, after)
			}
			flags, err := unix.FcntlInt(uintptr(w), unix.F_GETFL, 0)
			if err != nil || flags&unix.O_NONBLOCK != 0 {
				t.Errorf("shared descriptor flags %#x, error %v", flags, err)
			}
		})
	}
}
