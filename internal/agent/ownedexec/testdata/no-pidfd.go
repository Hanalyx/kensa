// Add one restriction to Docker's default seccomp profile before the Go
// test binary probes pidfd support. Its child processes inherit the filter.
package main

import (
	"log"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func main() {
	runtime.LockOSThread()
	if os.Geteuid() == 0 {
		log.Fatal("ownership tests require a non-root user")
	}
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS}, // seccomp_data.nr
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.SYS_PIDFD_OPEN, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, err := unix.Syscall6(unix.SYS_PRCTL, unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&program)), 0, 0, 0); err != 0 {
		log.Fatal(err)
	}
	runtime.KeepAlive(&program)
	test := "/fixture/ownedexec.test"
	if len(os.Args) == 2 && os.Args[1] == "systemd" {
		test = "/fixture/systemd.test"
	}
	log.Fatal(unix.Exec(test, []string{test, "-test.count=1", "-test.v", "-test.timeout=2m"}, os.Environ()))
}
